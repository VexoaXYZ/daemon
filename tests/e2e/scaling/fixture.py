import json
import os
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        query = parse_qs(urlsplit(self.path).query)
        instance = getattr(self, "instance", socket.gethostname())
        body = json.dumps({"version": getattr(self, "version", os.environ.get("VERSION", "v1")),
                           "instance": instance}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("X-Fixture-Instance", instance)
        self.end_headers()
        self.wfile.write(body[:1])
        self.wfile.flush()
        time.sleep(min(float(query.get("delay", [0])[0]), 30))
        self.wfile.write(body[1:])

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
