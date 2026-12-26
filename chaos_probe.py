#!/usr/bin/env python3
"""
chaos_probe.py — Zero-dependency Chaos & Reliability Fuzzer for live HTTP/HTTPS endpoints.
Tests baseline latency, burst concurrency, and edge-case/malformed inputs.
"""

import argparse
import concurrent.futures
import json
import math
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class ProbeResult:
    name: str
    method: str
    url: str
    status: int
    latency_ms: float
    error: Optional[str] = None
    body_snippet: str = ""


def _percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def send_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    timeout: float = 8.0,
    name: str = "req",
) -> ProbeResult:
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", "chaos-probe/1.0 (+https://github.com/TheMoonlightLabs)")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(512)
            dt = (time.perf_counter() - t0) * 1000.0
            return ProbeResult(
                name=name,
                method=method,
                url=url,
                status=resp.status,
                latency_ms=round(dt, 2),
                body_snippet=raw.decode("utf-8", errors="replace")[:160],
            )
    except urllib.error.HTTPError as e:
        dt = (time.perf_counter() - t0) * 1000.0
        raw = b""
        try:
            raw = e.read(512)
        except Exception:
            pass
        return ProbeResult(
            name=name,
            method=method,
            url=url,
            status=e.code,
            latency_ms=round(dt, 2),
            body_snippet=raw.decode("utf-8", errors="replace")[:160],
        )
    except Exception as e:
        dt = (time.perf_counter() - t0) * 1000.0
        return ProbeResult(
            name=name,
            method=method,
            url=url,
            status=0,
            latency_ms=round(dt, 2),
            error=f"{type(e).__name__}: {e}",
        )


def run_baseline(base_url: str, count: int = 10, timeout: float = 8.0) -> Dict[str, Any]:
    results = [send_request(base_url, "GET", timeout=timeout, name=f"baseline_{i}") for i in range(count)]
    latencies = sorted(r.latency_ms for r in results)
    statuses: Dict[int, int] = {}
    for r in results:
        statuses[r.status] = statuses.get(r.status, 0) + 1
    return {
        "count": count,
        "statuses": statuses,
        "p50_ms": round(_percentile(latencies, 50), 2),
        "p95_ms": round(_percentile(latencies, 95), 2),
        "p99_ms": round(_percentile(latencies, 99), 2),
        "errors": sum(1 for r in results if r.status == 0 or r.status >= 500),
    }


def run_burst(base_url: str, concurrency: int = 25, total: int = 50, timeout: float = 8.0) -> Dict[str, Any]:
    t0 = time.perf_counter()
    results: List[ProbeResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futs = [pool.submit(send_request, base_url, "GET", None, None, timeout, f"burst_{i}") for i in range(total)]
        for f in concurrent.futures.as_completed(futs):
            results.append(f.result())
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    latencies = sorted(r.latency_ms for r in results)
    statuses: Dict[int, int] = {}
    for r in results:
        statuses[r.status] = statuses.get(r.status, 0) + 1
    return {
        "total": total,
        "concurrency": concurrency,
        "wall_ms": wall_ms,
        "statuses": statuses,
        "p50_ms": round(_percentile(latencies, 50), 2),
        "p95_ms": round(_percentile(latencies, 95), 2),
        "errors_5xx_or_conn": sum(1 for r in results if r.status == 0 or r.status >= 500),
    }


def run_edge_fuzz(base_url: str, timeout: float = 8.0) -> List[Dict[str, Any]]:
    sep = "&" if "?" in base_url else "?"
    cases: List[Tuple[str, str, str, Optional[Dict[str, str]], Optional[bytes]]] = [
        ("malformed_json_post", "POST", base_url, {"Content-Type": "application/json"}, b'{"broken": [1, 2,'),
        ("empty_body_post", "POST", base_url, {"Content-Type": "application/json"}, b""),
        ("oversized_json_256kb", "POST", base_url, {"Content-Type": "application/json"}, json.dumps({"pad": "A" * 262144}).encode()),
        ("wrong_content_type", "POST", base_url, {"Content-Type": "text/plain"}, b"hello=world"),
        ("type_confusion_query", "GET", f"{base_url}{sep}limit=-999999&offset=NaN&q=%00%ff%fe", None, None),
        ("long_url_4kb", "GET", f"{base_url}{sep}q=" + ("x" * 4096), None, None),
        ("unsupported_method_delete", "DELETE", base_url, None, None),
        ("unsupported_method_put", "PUT", base_url, {"Content-Type": "application/json"}, b"{}"),
        ("forged_x_payment_128hex", "POST", base_url, {"Content-Type": "application/json", "X-Payment": "a" * 128}, b"{}"),
        ("forged_bearer_auth", "POST", base_url, {"Content-Type": "application/json", "Authorization": "Bearer " + ("deadbeef" * 8)}, b"{}"),
    ]
    out = []
    for name, method, url, headers, data in cases:
        res = send_request(url, method=method, headers=headers, data=data, timeout=timeout, name=name)
        out.append(asdict(res))
    return out


def evaluate_verdict(baseline: Dict[str, Any], burst: Dict[str, Any], fuzz: List[Dict[str, Any]]) -> str:
    fuzz_5xx = sum(1 for f in fuzz if f["status"] == 0 or f["status"] >= 500)
    if baseline["errors"] > 0 or burst["errors_5xx_or_conn"] > 2 or fuzz_5xx >= 2:
        return "FRAGILE"
    if burst["errors_5xx_or_conn"] > 0 or fuzz_5xx == 1:
        return "DEGRADED"
    return "RESILIENT"


def audit_endpoint(url: str, concurrency: int = 25, total_burst: int = 50, timeout: float = 8.0) -> Dict[str, Any]:
    baseline = run_baseline(url, count=10, timeout=timeout)
    burst = run_burst(url, concurrency=concurrency, total=total_burst, timeout=timeout)
    fuzz = run_edge_fuzz(url, timeout=timeout)
    verdict = evaluate_verdict(baseline, burst, fuzz)
    return {
        "target": url,
        "verdict": verdict,
        "baseline": baseline,
        "burst": burst,
        "fuzz": fuzz,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Chaos & Reliability Probe for live HTTP endpoints")
    parser.add_argument("url", help="Target HTTP/HTTPS URL")
    parser.add_argument("--concurrency", type=int, default=25)
    parser.add_argument("--burst", type=int, default=50)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--out", help="Optional JSON output path")
    args = parser.parse_args()

    report = audit_endpoint(args.url, concurrency=args.concurrency, total_burst=args.burst, timeout=args.timeout)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
