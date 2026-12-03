#!/usr/bin/env python3
"""Check an authenticated experimental checkpoint against the live TPM counter."""

import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import counter_broker as broker
from pi_tpm_campaign import directory_sync, load, need


OPERATOR_UNPLUG_NOTE = "operator unplugged power for about 10 s after a clean shutdown"


def boot_digest():
    return hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest()


def durable_replace(path, data):
    tmp = path.with_suffix(".new")
    try:
        with tmp.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    directory_sync(path.parent)


def live(token):
    return {k: broker.request(token, "verify", k)["value"] for k in broker.HANDLES}


def inspect_loader(root, key, current):
    role = "initiator"
    active = root / "loader-active-test.json"
    current_bytes = (root / "main-50-initiator.json").read_bytes()
    older_bytes = (root / "main-49-initiator.json").read_bytes()
    durable_replace(active, current_bytes)
    current_result = load(active, key, role, current)
    durable_replace(active, older_bytes)
    stale_result = load(active, key, role, current)
    bad = json.loads(current_bytes)
    bad["state"]["epoch"] += 1
    durable_replace(active, json.dumps(bad).encode())
    wrong_mac = load(active, key, role, current)
    durable_replace(active, current_bytes)
    expected = ("accepted", "rejected_counter_mismatch", "rejected_authentication")
    need((current_result, stale_result, wrong_mac) == expected, "Checkpoint results differed from expectations")
    return dict(latest=current_result, stale=stale_result, tampered=wrong_mac)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["before-power", "after-power", "after-unplug"])
    parser.add_argument("--token", required=True)
    parser.add_argument("--checkpoints", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--operator-confirmed-unplug", action="store_true")
    args = parser.parse_args()
    need((args.phase == "after-unplug") == args.operator_confirmed_unplug,
         "Only use after-unplug with an operator-confirmed physical unplug")
    need(os.geteuid() != 0, "Loader test runs without sudo")
    os.umask(0o077)
    root = args.checkpoints.resolve()
    manifest = json.loads((root / "manifest.json").read_bytes())
    old, new = manifest["records"]
    need((old["id"], new["id"]) == ("main-49", "main-50"), "Unexpected checkpoint pair")
    for role in broker.HANDLES:
        need(new["counters"][role] == old["counters"][role] + 1, "Not consecutive checkpoint versions")
    need(manifest["end"]["attempts"] == 107, "Stage 3 accounting incomplete")
    key = (root / "fixture-auth.key").read_bytes()
    need(len(key) == 32, "Invalid experimental authentication key")
    start = live(args.token)
    status = broker.request(args.token, "status", "initiator")
    if args.phase == "before-power":
        need(status["mode"] == "prepare" and status["attempts"] == 107 and start == new["counters"],
             "Unexpected pre-crash counter values; no further writing")
        out = args.out / "before-power.json"
        need(not out.exists(), "Before-power log already exists")
        results = inspect_loader(root, key, start["initiator"])
        need(load(root / "main-50-responder.json", key, "responder", start["responder"]) == "accepted",
             "Responder's current image must load before the crash")
        # One controlled worker increments the isolated responder counter and
        # is terminated before a replacement image can be installed.
        code = ("import os,signal,sys; import counter_broker as b; "
                "b.request(sys.argv[1], 'increment', 'responder'); "
                "os.kill(os.getpid(), signal.SIGKILL)")
        worker = subprocess.run([sys.executable, "-B", "-c", code, args.token], cwd=Path(__file__).parent)
        need(worker.returncode == -signal.SIGKILL, "Crash worker did not reach controlled SIGKILL; do not rerun")
        end = live(args.token)
        need(end == dict(initiator=start["initiator"], responder=start["responder"] + 1),
             "Wrong counter movement after forced worker exit")
        crash = load(root / "main-50-responder.json", key, "responder", end["responder"])
        need(crash == "rejected_counter_mismatch", "Crash-left checkpoint loaded unexpectedly")
        stopped = broker.request(args.token, "stop", "initiator")
        # This statement is about attempted NV increment commands, not total
        # device physical writes or endurance.
        need(stopped["attempts"] == 108 and not stopped["failed"], "Unexpected final write count")
        report = dict(phase=args.phase, boot_digest=boot_digest(), checkpoint_checks=results,
                      before_crash=start, after_crash=end, crash_exit=worker.returncode,
                      after_crash_same_image=crash, stage3_and_crash_increment_attempts=stopped["attempts"],
                      cumulative_increment_attempts=151 + stopped["attempts"])
    else:
        unplugged = args.phase == "after-unplug"
        out = args.out / ("after-power-off.json" if unplugged else "after-power.json")
        need(not out.exists(), "After-power log already exists")
        before = json.loads((args.out / "before-power.json").read_bytes())
        fresh_boot = boot_digest()
        need(fresh_boot != before["boot_digest"], "Kernel boot ID did not change")
        need(status["mode"] == "resume" and status["attempts"] == 0, "Post-power broker must be read-only")
        need(start == before["after_crash"], "Counter values did not persist")
        if unplugged:
            reboot_only = json.loads((args.out / "after-power.json").read_bytes())
            need(reboot_only["phase"] == "after-power" and reboot_only["no_increment_attempts"],
                 "Expected the previous OS-only reboot record")
            need(reboot_only["new_boot_digest"] != fresh_boot,
                 "The current boot is the same as the previous OS-only reboot")
            need(start == reboot_only["counters"], "Counter values changed since the prior verification")
        results = inspect_loader(root, key, start["initiator"])
        crash = load(root / "main-50-responder.json", key, "responder", start["responder"])
        need(crash == "rejected_counter_mismatch", "Crash-left checkpoint unexpectedly became loadable")
        stopped = broker.request(args.token, "stop", "initiator")
        need(stopped["attempts"] == 0 and stopped["values"] == start and not stopped["failed"],
             "Read-only broker did not finish with the same counters and zero attempts")
        report = dict(phase=args.phase, new_boot_digest=fresh_boot, counters=start,
                      checkpoint_checks=results, crash_image=crash,
                      no_increment_attempts=True, increment_attempts=stopped["attempts"],
                      method="new boot verified; physical power disconnection requires operator record")
        if unplugged:
            report.update(power_condition="physical power disconnected after a clean shutdown",
                          operator_statement=OPERATOR_UNPLUG_NOTE,
                          previous_os_reboot_digest=reboot_only["new_boot_digest"],
                          method="new boot independently verified; physical disconnection and duration are operator-reported",
                          verifier_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    with out.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    directory_sync(out.parent)
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    main()
