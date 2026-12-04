"""Real daemon jobs, proxy generations, long responses, and Docker reclamation."""
from dataclasses import asdict
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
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


def identity(pid):
    try:
        return f"{pid}:{Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]}"
    except FileNotFoundError:
        return None


class Workers:
    def __init__(self):
        self.master = int((ROOT / "proxy.pid").read_text())
        self.events = []
        self.error = None
        self.stopping = threading.Event()
        self.initial = self.current()
        assert self.initial, "no actual nginx workers"
        self.thread = threading.Thread(target=self.watch, daemon=True)
        self.thread.start()

    def current(self):
        children = Path(f"/proc/{self.master}/task/{self.master}/children").read_text().split()
        return {value for pid in children if (value := identity(pid))}

    def watch(self):
        previous = self.initial
        try:
            while not self.stopping.wait(0.01):
                current = self.current()
                if current - previous:
                    self.events.append({"at": time.monotonic(), "workers": sorted(current)})
                previous = current
        except Exception as error:
            self.error = str(error)

    def stop(self):
        self.stopping.set()
        self.thread.join(2)
        assert not self.thread.is_alive(), "nginx worker monitor did not stop"
        assert not self.error, f"nginx worker monitoring failed: {self.error}"


def steady(load, replicas, version, name):
    began = time.monotonic()
    time.sleep(3)
    samples = load.between(began, time.monotonic())
    assert len(samples) >= load.workers, "no sustained traffic in settled window"
    assert all(not s.error for s in samples), "request failed in settled window"
    instances = {s.instance for s in samples}
    status = job({"type": "scaling_status", "service": SERVICE}, f"status-{name}")["result"]
    inventory = status.get("inventory", status)
    active = {inventory["primary"]} | {r["container"] for r in inventory["replicas"] if r["phase"] == "active"}
    running = running_containers()
    assert len(active) == replicas, f"expected {replicas} active Docker replicas, got {active}"
    assert running.keys() == active, f"Docker did not reclaim retired replicas: running={running.keys()}, active={active}"
    assert all(r["phase"] == "active" for r in inventory["replicas"]), "unreconciled starting/draining containers"
    expected = {running[container] for container in active}
    assert instances == expected, f"proxy membership {instances} != active Docker replicas {expected}"
    assert inventory["desired_replicas"] == replicas, "operation changed desired replica count"
    assert {s.version for s in samples} == {version}, "stale or wrong release served after completion"
    return {"requests": len(samples), "instances": sorted(instances), "version": version,
            "running_containers": sorted(running)}


def main():
    deadline = time.monotonic() + 30
    while not (ROOT / "jobs.sock").exists() or not (ROOT / "proxy.pid").exists():
        if time.monotonic() >= deadline:
            raise AssertionError("real proxy/job harness did not start; see logs")
        time.sleep(0.1)
    job(deploy("1"), "initial-deploy")
    job({"type": "scaling_configure", "service": SERVICE,
         "settings": {"stateless": True, "memory_mb": 128,
                      "policy": {"enabled": False, "min_replicas": 1, "max_replicas": 3,
                                 "replica_memory_mb": 128, "memory_reserve_mb": 256}}}, "configure")
    load = Load(PORT, HOST).start()
    long = Load(PORT, HOST, workers=8, timeout=15, delay=8).start()
    workers = Workers()
    phases = []
    try:
        load.wait_ready()
        long.wait_ready()
        steady(load, 1, "v1", "initial")
        job({"type": "autoscale", "service": SERVICE}, "automatic-disabled")
        steady(load, 1, "v1", "automatic-disabled")
        for name, payload, replicas, version in [
            ("scale-up", {"type": "scale", "service": SERVICE, "replicas": 3}, 3, "v1"),
            ("deploy-under-load", deploy("2"), 3, "v2"),
            ("scale-down", {"type": "scale", "service": SERVICE, "replicas": 1}, 1, "v2"),
        ]:
            previous_workers = workers.current()
            previous_containers = running_containers()
            began = time.monotonic()
            job(payload, name)
            ended = time.monotonic()
            settled = steady(load, replicas, version, name)
            overlapping = [s for s in load.snapshot() if s.started < ended and s.ended > began]
            assert overlapping, f"{name}: no requests overlapped the actual job"
            assert any(s.first_byte_at < began < s.ended for s in overlapping), f"{name}: no in-flight response at job start"
            assert all(not s.error for s in overlapping), f"{name}: request failed during actual job"
            reloads = [event for event in workers.events if began <= event["at"] <= ended]
            assert reloads, f"{name}: no real nginx worker generation replaced"
            deadline = time.monotonic() + long.timeout
            while previous_workers & workers.current() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not (previous_workers & workers.current()), f"{name}: old nginx workers remain alive"
            deadline = time.monotonic() + long.timeout
            while time.monotonic() < deadline:
                crossed = [s for s in long.snapshot() if s.first_byte_at and not s.error
                           and s.ended - s.first_byte_at >= 7
                           and any(s.first_byte_at < event["at"] < s.ended for event in reloads)]
                if crossed:
                    break
                time.sleep(0.05)
            assert crossed, f"{name}: no complete 8-second response survived the actual nginx reload"
            retired_instances = {instance for container, instance in previous_containers.items()
                                 if container not in settled["running_containers"]}
            if retired_instances:
                assert retired_instances & {s.instance for s in crossed}, f"{name}: no long response from a retired backend crossed reload"
            phases.append({"name": name, "duration_secs": ended - began,
                           "overlapping_requests": len(overlapping), "long_responses_crossing_reload": len(crossed),
                           "reloads": reloads, "settled": settled})
    finally:
        load.stop()
        long.stop()
        workers.stop()
        reports = {"short": load.report(), "long": long.report()}
        report = {"requests": sum(r["requests"] for r in reports.values()),
                  "failed": sum(r["failed"] for r in reports.values()),
                  "loads": reports, "phases": phases, "worker_generations": workers.events}
        (ROOT / "request-samples.jsonl").write_text("".join(
            json.dumps({"load": kind, **asdict(sample)}) + "\n"
            for kind, probe in (("short", load), ("long", long)) for sample in probe.snapshot()))
        (ROOT / "load-results.json").write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2), flush=True)
    assert len(phases) == 3, "not all real operations completed"
    assert report["requests"] >= 100, "insufficient load"
    assert report["failed"] == 0, "zero-failed-request requirement violated; see load-results.json"


if __name__ == "__main__":
    main()
