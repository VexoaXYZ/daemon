import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fixture import Handler
from load import Load


class BrokenHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    status, body, requests = 503, b"unavailable", 0

    def do_GET(self):
        type(self).requests += 1
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_):
        pass


class LoadTests(unittest.TestCase):
    def exercise(self, handler, **options):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        load = Load(server.server_port, "scaling.serveros.test", workers=1, timeout=1, **options).start()
        try:
            time.sleep(0.4)
        finally:
            load.stop()
            server.shutdown()
            server.server_close()
            thread.join()
        self.assertGreater(len(load.samples), 1)
        return load

    def test_real_http_success_and_membership(self):
        load = self.exercise(Handler)
        self.assertEqual(load.report()["failed"], 0)
        self.assertEqual({s.version for s in load.samples}, {"v1"})
        self.assertTrue(all(s.instance for s in load.samples))
        self.assertEqual(load.samples, load.between(0, time.monotonic()))

    def test_every_non_200_is_counted_without_retry(self):
        BrokenHandler.requests = 0
        load = self.exercise(BrokenHandler)
        self.assertEqual(load.report()["failed"], len(load.samples))
        self.assertEqual(BrokenHandler.requests, len(load.samples))
        self.assertTrue(all("HTTP 503" in s.error for s in load.samples))

    def test_fresh_connections_are_explicit_not_retries(self):
        class Fresh(Handler):
            connections = []

            def do_GET(self):
                self.connections.append(self.headers.get("Connection"))
                super().do_GET()

        load = self.exercise(Fresh, keep_alive=False)
        self.assertEqual(load.report()["failed"], 0)
        self.assertEqual(Fresh.connections, ["close"] * len(load.samples))
        self.assertFalse(load.report()["keep_alive"])

    def test_malformed_success_is_not_a_success(self):
        class Malformed(BrokenHandler):
            status, body = 200, b"not json"

        load = self.exercise(Malformed)
        self.assertEqual(load.report()["failed"], len(load.samples))


if __name__ == "__main__":
    unittest.main()
