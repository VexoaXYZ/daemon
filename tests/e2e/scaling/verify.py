"""Exercise actual jobs while every proxy request remains independently counted."""
import json
import os
from pathlib import Path
import socket
import subprocess
import time

from load import Load

ROOT = Path(os.environ["SCALING_ROOT"])
SERVICE = os.environ["SCALING_SERVICE"]
PORT = int(os.environ["SCALING_PORT"])
HOST = "scaling.serveros.test"


def job(payload, name, succeeds=True):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(900)
        connection.connect(str(ROOT / "jobs.sock"))
        connection.sendall(json.dumps(payload).encode() + b"\n")
        with connection.makefile("rb") as stream:
            answer = json.loads(stream.readline())
    (ROOT / f"{name}.json").write_text(json.dumps(answer, indent=2))
    if (answer.get("state") == "succeeded") != succeeds:
        raise AssertionError(f"{name}: {json.dumps(answer)}")
    return answer


def deploy(version):
    return {"type": "deploy", "service": SERVICE, "commit": version * 40,
            "files": {"Dockerfile": "FROM python:3.12-alpine\nEXPOSE 8080\nCOPY fixture.py /app.py\nCMD [\"python3\", \"/app.py\"]\n",
                      "fixture.py": (ROOT / "fixture.py").read_text()},
            "port": 8080, "domains": [HOST], "https": False,
            "env": {"VERSION": f"v{version}"}, "snapshot_before": False,
            "build": {"method": "dockerfile"},
            "health": {"path": "/", "expected_status": 200,
                       "timeout_secs": 3, "retries": 10}}


def running_containers():
    ids = subprocess.check_output(
        ["docker", "ps", "-q", "--filter", f"label=com.serveros.app={SERVICE}"],
        text=True).split()
    if not ids:
        return {}
    containers = json.loads(subprocess.check_output(["docker", "inspect", *ids]))
    return {container["Name"].lstrip("/"): container["Config"]["Hostname"] for container in containers}


def steady(load, replicas, version, name):
    began = time.monotonic()
    time.sleep(3)
    ended = time.monotonic()
    samples = load.between(began, ended)
    assert len(samples) >= load.workers, "no sustained traffic in settled window"
    assert all(not s.error for s in samples), "request failed in settled window"
    instances = {s.instance for s in samples}
    status = job({"type": "scaling_status", "service": SERVICE}, f"status-{name}")["result"]
    inventory = status.get("inventory", status)
    active = {inventory["primary"]} | {r["container"] for r in inventory["replicas"] if r["phase"] == "active"}
    tracked = active | {r["container"] for r in inventory["replicas"] if r["phase"] == "draining"}
    running = running_containers()
    assert len(active) == replicas, f"expected {replicas} active Docker replicas, got {active}"
    assert active <= running.keys(), f"active replicas missing from Docker: {active - running.keys()}"
    assert running.keys() <= tracked, f"untracked running replicas: {running.keys() - tracked}"
    expected = {running[container] for container in active}
    assert instances == expected, f"proxy membership {instances} != active Docker replicas {expected}"
    assert inventory["desired_replicas"] == replicas, "operation changed desired replica count"
    assert {s.version for s in samples} == {version}, "stale or wrong release served after completion"
    return {"requests": len(samples), "instances": sorted(instances), "version": version}


def main():
    deadline = time.monotonic() + 30
    while not (ROOT / "jobs.sock").exists():
        if time.monotonic() >= deadline:
            raise AssertionError("real job harness did not start; see harness.log")
        time.sleep(0.1)
    job(deploy("1"), "initial-deploy")
    # Both manual and automatic scaling must explicitly opt in to statelessness.
    job({"type": "scaling_configure", "service": SERVICE,
         "settings": {"stateless": True, "memory_mb": 128, "policy": {"enabled": False, "min_replicas": 1, "max_replicas": 3,
                                  "replica_memory_mb": 128, "memory_reserve_mb": 256}}}, "configure")
    load = Load(PORT, HOST).start()
    phases = []
    try:
        steady(load, 1, "v1", "initial")
        for name, payload, replicas, version in [
            ("scale-up", {"type": "scale", "service": SERVICE, "replicas": 3}, 3, "v1"),
            ("deploy-under-load", deploy("2"), 3, "v2"),
            ("scale-down", {"type": "scale", "service": SERVICE, "replicas": 1}, 1, "v2"),
        ]:
            began = time.monotonic()
            job(payload, name)
            ended = time.monotonic()
            settled = steady(load, replicas, version, name)
            with load.lock:
                overlapping = [s for s in load.samples if s.started < ended and s.ended > began]
            assert overlapping, f"{name}: no requests overlapped the actual job"
            assert any(s.started < began < s.ended for s in overlapping), f"{name}: no in-flight request at job start"
            assert all(not s.error for s in overlapping), f"{name}: request failed during actual job"
            phases.append({"name": name, "duration_secs": ended - began,
                           "overlapping_requests": len(overlapping), "settled": settled})
    finally:
        load.stop()
        report = {**load.report(), "phases": phases}
        (ROOT / "load-results.json").write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2), flush=True)
    assert len(phases) == 3, "not all real operations completed"
    assert report["requests"] >= 100, "insufficient load"
    assert report["failed"] == 0, "zero-failed-request requirement violated; see load-results.json"


if __name__ == "__main__":
    main()
