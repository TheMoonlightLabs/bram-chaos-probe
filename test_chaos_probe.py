import http.server
import json
import threading
import unittest

from chaos_probe import audit_endpoint


class FragileHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}')

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        try:
            json.loads(body.decode("utf-8"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
        except Exception:
            # Intentional bug: crashes with 500 on malformed/empty JSON
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b'Internal Server Error')


class TestChaosProbe(unittest.TestCase):
    def test_detects_fragile_endpoint(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FragileHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            report = audit_endpoint(f"http://127.0.0.1:{port}/", concurrency=10, total_burst=20, timeout=3.0)
            self.assertEqual(report["verdict"], "FRAGILE")
            self.assertEqual(report["baseline"]["errors"], 0)
            fuzz_5xx = [f for f in report["fuzz"] if f["status"] == 500]
            self.assertGreaterEqual(len(fuzz_5xx), 2)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
