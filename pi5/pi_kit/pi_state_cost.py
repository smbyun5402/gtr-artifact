#!/usr/bin/env python3
"""Run the existing GT-R network endpoint twice on local TCP, with no sudo."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time


SCRIPTS = Path(__file__).resolve().parent.parent / "02_network_emulation" / "scripts"
ENDPOINT = SCRIPTS / "gtr_net_endpoint.py"
WRAPPER = """
import json, pathlib, resource, sys, time
script, memory, *args = sys.argv[1:]
sys.argv = [script, *args]
sys.path.insert(0, str(pathlib.Path(script).parent))
import gtr_net_endpoint as endpoint
storage = {}
original_persist = endpoint.persist_next_state
def measured_persist(path, *args):
    if not path:
        return original_persist(path, *args)
    fsync, replace = endpoint.os.fsync, endpoint.os.replace
    counts = {'fsync': 0, 'replace': 0}
    def counted_fsync(fd):
        result = fsync(fd)
        counts['fsync'] += 1
        return result
    def counted_replace(a, b):
        result = replace(a, b)
        counts['replace'] += 1
        return result
    start = time.monotonic_ns()
    endpoint.os.fsync, endpoint.os.replace = counted_fsync, counted_replace
    try:
        original_persist(path, *args)
    finally:
        endpoint.os.fsync, endpoint.os.replace = fsync, replace
    end = time.monotonic_ns()
    storage.update(bytes=pathlib.Path(path).stat().st_size, start_ns=start, end_ns=end,
                   elapsed_ms=(end - start) / 1e6, **counts)
endpoint.persist_next_state = measured_persist
try:
    raise SystemExit(endpoint.main())
finally:
    pathlib.Path(memory).write_text(json.dumps({
        'self_maxrss': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        'largest_child_maxrss': resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        'storage': storage,
    }))
"""


def optional_text(path):
    try:
        return Path(path).read_text().replace("\0", "").strip()
    except OSError:
        return None


def best_effort(*cmd):
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def snapshot():
    return {
        "loadavg": os.getloadavg(),
        "temperature": best_effort("vcgencmd", "measure_temp"),
        "throttled": best_effort("vcgencmd", "get_throttled"),
        "governor": optional_text("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
    }


def trial(config, out, ident, delta, scratch, store=False):
    results = {}
    with tempfile.TemporaryDirectory(prefix="trial-", dir=scratch) as tmp:
        wd = Path(tmp)
        ready = wd / "ready"
        with socket.socket() as port_probe:
            port_probe.bind(("127.0.0.1", 0))
            port = port_probe.getsockname()[1]

        def cmd(role):
            flags = ["--ready-file", str(ready)] if role == "responder" else []
            if store:
                flags += ["--state-out", str(wd / f"{role}.private-state.json")]
            return [sys.executable, "-B", "-c", WRAPPER, str(ENDPOINT),
                    str(wd / f"{role}.rss.json"), "--role", role,
                    "--address", "127.0.0.1", "--port", str(port),
                    "--config", str(config), "--result", str(wd / f"{role}.json"),
                    "--run-id", ident, "--timeout", "8", *flags]

        def read(log):
            path = wd / log
            return json.loads(path.read_text()) if path.exists() else {}

        def rss(role):
            readings = read(f"{role}.rss.json")
            scale = 1024 if platform.system() == "Darwin" else 1
            return {k: v / scale for k, v in readings.items() if k.endswith("maxrss")}

        with (wd / "responder.log").open("w+") as log:
            responder = subprocess.Popen(cmd("responder"), stdout=log, stderr=log)
            status = {"initiator": None, "responder": None}
            error = None
            try:
                deadline = time.monotonic() + 6
                while not ready.exists():
                    if responder.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("Responder did not open its loopback listener")
                    time.sleep(0.001)
                initiated = subprocess.run(cmd("initiator"), capture_output=True,
                                           text=True, timeout=12)
                status["initiator"] = initiated.returncode
                status["responder"] = responder.wait(timeout=10)
                if any(status.values()):
                    log.seek(0)
                    error = (initiated.stderr + log.read())[-3000:]
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                error = type(exc).__name__
            finally:
                if responder.poll() is None:
                    responder.terminate()
                    try:
                        responder.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        responder.kill()
                        responder.wait()

        for role in ("initiator", "responder"):
            results[role] = read(f"{role}.json")
            results[role]["rss_kib"] = rss(role)
            results[role]["state_write"] = read(f"{role}.rss.json").get("storage", {})
        a, b = results["initiator"], results["responder"]
        agree = all(a.get(k) and a[k] == b.get(k) for k in (
            "sid", "epochs", "next_chain_sha256", "session_sha256", "transcript_sha256"))
        ok = (status == {"initiator": 0, "responder": 0} and agree and
              all(e.get("ok") and e.get("adopted") and e.get("candidate_cleanup_verified")
                  for e in (a, b)) and b.get("protected_confirmation_verified") and
              b.get("adoption_ack_sent") and a.get("ttsc_ms", 0) > 0)
        if store:
            ok = ok and all(e["state_write"].get("fsync") == 1 and
                            e["state_write"].get("replace") == 1 and
                            e["state_write"].get("bytes", 0) > 0 for e in (a, b))
        end_ns = max(float(a.get("adopted_monotonic_ns", 0)),
                     a["state_write"].get("end_ns", 0), b["state_write"].get("end_ns", 0))
        row = {"run": ident, "delta": delta, "ok": bool(ok), "return_codes": status,
               "matching_execution_state_and_key": bool(agree), "error": error,
               "final_state_write_enabled": store,
               "adoption_and_state_write_ms": ((end_ns - a["started_monotonic_ns"]) / 1e6
                                               if ok else None),
               **results}
        out.write(json.dumps(row) + "\n")
        out.flush()
        return row


def describe(values):
    if not values:
        return None
    ordered = sorted(values)
    rank = (len(ordered) - 1) * .95
    lo, hi = int(rank), min(int(rank) + 1, len(ordered) - 1)
    return {"median": statistics.median(ordered), "p95": ordered[lo] +
            (rank - lo) * (ordered[hi] - ordered[lo]), "max": ordered[-1]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--smoke-local", action="store_true")
    args = parser.parse_args()
    board = optional_text("/proc/device-tree/model")
    if not args.smoke_local and not (board and "Raspberry Pi 5" in board
                                    and platform.machine() == "aarch64"):
        parser.error("Production measurements require a 64-bit Raspberry Pi 5")
    if not 1 <= args.runs <= 1000 or not 0 <= args.warmup <= 20:
        parser.error("Invalid sample count")
    args.out = args.out.resolve()
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    os.umask(0o077)
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.path.insert(0, str(SCRIPTS))
    import run_netns_experiment as original
    metadata = {
        "smoke_only": args.smoke_local, "model": board, "kernel": platform.release(),
        "arch": platform.machine(), "python": platform.python_version(),
        "os": [line for line in (optional_text("/etc/os-release") or "").splitlines()
               if line.startswith(("ID=", "VERSION_ID=", "PRETTY_NAME="))],
        "memory": (optional_text("/proc/meminfo") or "").splitlines()[:1],
        "openssl": original.openssl_environment()[1], "transport": "IPv4 TCP loopback",
        "fs_kem": True, "tpm": False, "energy_j": None,
        "before": snapshot(), "warmup_per_condition": args.warmup,
        "source_sha256": {str(p.relative_to(Path(__file__).resolve().parent)):
                          hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in (Path(__file__).resolve(), ENDPOINT,
                                    SCRIPTS / "reauth_demo.py",
                                    SCRIPTS / "run_netns_experiment.py",
                                    SCRIPTS.parent.parent / "gtr_revision_protocol.py")},
    }
    rows = {0: [], 5: []}
    with tempfile.TemporaryDirectory(prefix="gtr-private-", dir=args.out.parent) as temp:
        private = Path(temp)
        configs = {d: original.provision(private / f"delta-{d}", 0, d) for d in rows}
        with (args.out / "warmup.jsonl").open("w") as f:
            for index in range(1, args.warmup + 1):
                for delta in rows:
                    row = trial(configs[delta], f, f"warmup-{delta}-{index}", delta, private)
                    if not row["ok"]:
                        raise SystemExit("Warm-up did not complete; inspect warmup.jsonl")
        with (args.out / "trials.jsonl").open("w") as f:
            for index in range(1, args.runs + 1):
                order = (0, 5) if index % 2 else (5, 0)
                for delta in order:
                    rows[delta].append(trial(configs[delta], f, f"delta-{delta}-{index}", delta, private))
                if index % 25 == 0:
                    print(f"Completed {index}/{args.runs} per condition", flush=True)

    metadata["after"] = snapshot()
    report = {"metadata": metadata, "conditions": []}
    for delta, group in rows.items():
        done = [r for r in group if r["ok"]]
        report["conditions"].append({
            "delta": delta, "attempts": len(group), "bilateral_adoptions": len(done),
            "initiator_key_confirmation_ms": describe([r["initiator"]["initiator_key_confirmation_ms"] for r in done]),
            "ttsc_ms": describe([r["initiator"]["ttsc_ms"] for r in done]),
            "rss_kib": {role: {field: describe([r[role]["rss_kib"][field] for r in done
                                               if field in r[role]["rss_kib"]])
                               for field in ("self_maxrss", "largest_child_maxrss")}
                        for role in ("initiator", "responder")},
        })
    (args.out / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return int(any(not r["ok"] for group in rows.values() for r in group))


if __name__ == "__main__":
    raise SystemExit(main())
