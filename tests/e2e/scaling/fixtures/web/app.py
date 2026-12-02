# A small web app for the scaling test. "/" answers with the app's version
# and the container that answered, after a little work, so requests take
# time and overlap a copy being stopped; /up is its health check.
import os
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = open("/version").read().strip()
NAME = socket.gethostname()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/up":
            body = b"ok"
        else:
            time.sleep(0.02)
            body = f"{VERSION} {NAME}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), Handler).serve_forever()
