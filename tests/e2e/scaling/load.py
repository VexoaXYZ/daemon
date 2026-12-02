#!/usr/bin/env python3
"""Steady load on a site through the machine's proxy, until a stop file
appears: WORKERS threads, each sending one request after another. Half
keep their connection open between requests, as browsers do; the other
half open a new connection for every request. Every answer is counted by
status and by the copy that gave it (the page names its container); a
request that gets no answer at all counts as status 0, a failure.

A kept-open connection the proxy closed while it was idle (it does that to
idle connections when it reloads) is retried once on a new connection, as
browsers and curl do for a GET that never got an answer. Those are counted
apart, as `retried`; a request on a new connection is never retried.
Writes a JSON summary when it stops.

    load.py HOST OUT STOPFILE [WORKERS]
"""
import http.client
import json
import os
import sys
import threading
import time
from collections import Counter

host, out, stop = sys.argv[1], sys.argv[2], sys.argv[3]
workers = int(sys.argv[4]) if len(sys.argv) > 4 else 16

lock = threading.Lock()
statuses = Counter()
copies = Counter()
versions = Counter()
failures = []
retried = 0
timeline = []  # (seconds since start, status) for failures only
started = time.time()


def send(conn):
    conn.request("GET", "/", headers={"Host": host})
    return conn.getresponse()


def worker(keep_alive):
    global retried
    conn = None
    while not os.path.exists(stop):
        reused = conn is not None
        sent = time.time()
        stage = "connect"
        try:
            if conn is None:
                conn = http.client.HTTPConnection("127.0.0.1", 80, timeout=15)
            try:
                stage = "send"
                res = send(conn)
            except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
                if not reused:
                    raise
                # Closed by the proxy while idle: no answer was started.
                conn.close()
                with lock:
                    retried += 1
                conn = http.client.HTTPConnection("127.0.0.1", 80, timeout=15)
                reused = False
                res = send(conn)
            # Once an answer has started, losing the rest of it is a failure,
            # never retried.
            stage = "body"
            body = res.read().decode(errors="replace").strip()
            status = res.status
            if not keep_alive or res.getheader("Connection", "").lower() == "close":
                conn.close()
                conn = None
        except Exception as e:  # no answer at all
            status, body = 0, f"{stage}{' on a kept-open connection' if reused else ''}: {e!r}"
            if conn is not None:
                conn.close()
            conn = None
        with lock:
            statuses[status] += 1
            if status == 200 and " " in body:
                version, copy = body.split(" ", 1)
                versions[version] += 1
                copies[copy] += 1
            elif len(failures) < 200:
                failures.append({"at": round(time.time() - started, 2), "sent": round(sent - started, 2), "status": status, "body": body[:200]})


threads = [threading.Thread(target=worker, args=(n % 2 == 0,), daemon=True) for n in range(workers)]
for t in threads:
    t.start()
for t in threads:
    t.join()

total = sum(statuses.values())
summary = {
    "requests": total,
    "ok": statuses.get(200, 0),
    "failed": total - statuses.get(200, 0),
    "retried": retried,
    "statuses": {str(k): v for k, v in statuses.items()},
    "copies": dict(copies),
    "versions": dict(versions),
    "failures": failures,
    "seconds": round(time.time() - started, 1),
    "started": started,
}
with open(out, "w") as f:
    json.dump(summary, f, indent=1)
