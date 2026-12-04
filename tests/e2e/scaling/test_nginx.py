"""Optional real nginx reload proof; not a replacement for daemon/Docker E2E."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

from fixture import Handler
from load import Load

NGINX = os.environ.get("SCALING_NGINX") or shutil.which("nginx")


@unittest.skipUnless(NGINX, "set SCALING_NGINX to a real nginx binary for native reload verification")
class NginxDrainTests(unittest.TestCase):
    def test_long_response_survives_real_reload_and_old_workers_exit(self):
        class Old(Handler):
            version, instance = "v1", "old-backend"

        class New(Handler):
            version, instance = "v2", "new-backend"

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), handler) for handler in (Old, New)]
        threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
        for thread in threads:
            thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="scaling-nginx-") as directory:
                root = Path(directory)
                with socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    port = listener.getsockname()[1]
                config = root / "nginx.conf"

                def configure(backend):
                    config.write_text(f"""
worker_processes 2;
pid {root}/proxy.pid;
error_log stderr notice;
events {{ worker_connections 128; }}
http {{
    access_log off;
    client_body_temp_path {root}/body;
    proxy_temp_path {root}/proxy;
    fastcgi_temp_path {root}/fastcgi;
    uwsgi_temp_path {root}/uwsgi;
    scgi_temp_path {root}/scgi;
    server {{
        listen 127.0.0.1:{port};
        location / {{ proxy_pass http://127.0.0.1:{backend}; }}
    }}
}}
""")

                configure(servers[0].server_port)
                command = [NGINX, "-p", str(root), "-e", "stderr", "-c", str(config)]
                with (root / "nginx.log").open("w+") as log:
                    proxy = subprocess.Popen([*command, "-g", "daemon off;"], stdout=log, stderr=log)
                    load = None
                    try:
                        deadline = time.monotonic() + 5
                        while not (root / "proxy.pid").exists():
                            if proxy.poll() is not None or time.monotonic() > deadline:
                                log.seek(0)
                                self.fail(f"real nginx did not start: {log.read()}")
                            time.sleep(0.01)
                        master = int((root / "proxy.pid").read_text())
                        children = Path(f"/proc/{master}/task/{master}/children")
                        load = Load(port, "scaling.serveros.test", workers=1, timeout=10, delay=3, keep_alive=False).start()
                        load.wait_ready()
                        old_workers = set(children.read_text().split())
                        self.assertTrue(old_workers)
                        configure(servers[1].server_port)
                        before_reload = time.monotonic()
                        subprocess.run([*command, "-s", "reload"], check=True, capture_output=True)
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline and old_workers & set(children.read_text().split()):
                            time.sleep(0.02)
                        self.assertFalse(old_workers & set(children.read_text().split()), "nginx did not drain old workers")
                        subprocess.run([str(Path(__file__).with_name("systemctl")), "is-active", "--quiet", "nginx"],
                                       check=True, env={**os.environ, "SCALING_ROOT": str(root)})
                        generation = set(children.read_text().split())
                        subprocess.run([str(Path(__file__).with_name("systemctl")), "reload", "nginx"],
                                       check=True, env={**os.environ, "SCALING_ROOT": str(root)})
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline and not set(children.read_text().split()) - generation:
                            time.sleep(0.02)
                        self.assertTrue(set(children.read_text().split()) - generation,
                                        "service adapter did not HUP the real nginx master")
                        deadline = time.monotonic() + 2
                        while not load.snapshot() and time.monotonic() < deadline:
                            time.sleep(0.01)
                        self.assertTrue(any(s.instance == "old-backend" and s.first_byte_at < before_reload < s.ended
                                            for s in load.snapshot()), "old backend response did not span the actual reload")
                        deadline = time.monotonic() + 5
                        while time.monotonic() < deadline and not any(s.instance == "new-backend" for s in load.snapshot()):
                            time.sleep(0.02)
                        load.stop()
                        self.assertTrue(any(s.instance == "new-backend" for s in load.snapshot()))
                        self.assertEqual(load.report()["failed"], 0, load.report())
                    finally:
                        if load:
                            load.stop()
                        proxy.terminate()
                        try:
                            proxy.wait(5)
                        except subprocess.TimeoutExpired:
                            proxy.kill()
                            proxy.wait(5)
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(2)


if __name__ == "__main__":
    unittest.main()
