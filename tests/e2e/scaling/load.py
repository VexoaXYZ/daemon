"""Concurrent HTTP/1.1 requests, with no retry or failure suppression."""
import http.client
import json
import threading
import time
from dataclasses import asdict, dataclass


@dataclass
class Sample:
    started: float
    ended: float
    version: str = ""
    instance: str = ""
    error: str = ""


class Load:
    def __init__(self, port, host, workers=16, timeout=5):
        self.port, self.host = port, host
        self.workers, self.timeout = workers, timeout
        self.samples = []
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.threads = []

    def start(self):
        self.threads = [threading.Thread(target=self._worker, daemon=True)
                        for _ in range(self.workers)]
        for thread in self.threads:
            thread.start()
        return self

    def _worker(self):
        connection = None
        try:
            while not self.stopping.is_set():
                sample = Sample(time.monotonic(), 0)
                try:
                    if connection is None:
                        connection = http.client.HTTPConnection(
                            "127.0.0.1", self.port, timeout=self.timeout)
                    connection.request("GET", "/work?delay=0.08",
                                       headers={"Host": self.host})
                    response = connection.getresponse()
                    body = response.read()
                    if response.status != 200:
                        raise ValueError(f"HTTP {response.status}: {body[:120]!r}")
                    payload = json.loads(body)
                    if payload.get("version") not in ("v1", "v2") or not payload.get("instance"):
                        raise ValueError(f"invalid response: {payload!r}")
                    sample.version, sample.instance = payload["version"], payload["instance"]
                except Exception as error:
                    sample.error = f"{type(error).__name__}: {error}"
                    if connection:
                        connection.close()
                    connection = None
                sample.ended = time.monotonic()
                with self.lock:
                    self.samples.append(sample)
        finally:
            if connection:
                connection.close()

    def stop(self):
        self.stopping.set()
        for thread in self.threads:
            thread.join(self.timeout + 2)
        if any(thread.is_alive() for thread in self.threads):
            raise AssertionError("load workers did not stop")

    def between(self, started, ended):
        with self.lock:
            return [sample for sample in self.samples
                    if sample.started >= started and sample.ended <= ended]

    def report(self):
        with self.lock:
            samples = list(self.samples)
        return {"requests": len(samples),
                "failed": sum(bool(sample.error) for sample in samples),
                "max_latency_secs": max((s.ended - s.started for s in samples), default=0),
                "instances": sorted({s.instance for s in samples if s.instance}),
                "failures": [asdict(s) for s in samples if s.error]}
