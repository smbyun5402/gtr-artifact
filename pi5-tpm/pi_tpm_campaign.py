#!/usr/bin/env python3
"""Reuse the corrected six-flight GT-R workers with matched Linux counter backends."""

import argparse
import hashlib
import hmac
import json
import math
import multiprocessing as mp
import os
import platform
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import counter_broker as broker


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def canonical(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


def authenticated(state, key):
    return dict(state=state, mac=hmac.digest(key, b"gtr-pi-checkpoint-v1\0" + canonical(state), "sha256").hex())


def load(path, key, role, current):
    image = json.loads(path.read_bytes())
    state = image["state"]
    if not hmac.compare_digest(image["mac"], authenticated(state, key)["mac"]):
        return "rejected_authentication"
    if state["role"] != role or state["state"] != "active":
        return "rejected_binding"
    if state["tpm_counter"] != current:
        return "rejected_counter_mismatch"
    return "accepted"


def directory_sync(path):
    dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def distribution(values):
    ordered = sorted(values)
    return {"n": len(ordered), "median_ms": statistics.median(ordered),
            "p95_ms": ordered[math.ceil(.95 * len(ordered)) - 1]}


def wilson(s, n):
    z = 1.959963984540054
    den, p = 1 + z*z/n, s/n
    mid, width = (p + z*z/(2*n))/den, z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/den
    return [max(0, mid-width), min(1, mid+width)]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def connect(token, role):
    return broker.request(token, "verify", role)["value"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--hardware-token")
    parser.add_argument("--checkpoints", type=Path, help="Keep private checkpoint fixtures, not part of results")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    need(os.geteuid() != 0, "The GT-R worker and OpenSSL must not run as root")
    board = Path("/proc/device-tree/model").read_bytes().rstrip(b"\x00").decode()
    need("Raspberry Pi 5" in board and platform.machine() == "aarch64", "Expected the original 64-bit Pi 5")
    os.umask(0o077)
    args.results = args.results.resolve()
    args.results.mkdir(mode=0o700)
    fs = subprocess.check_output(["findmnt", "-n", "-T", str(args.results), "-o", "FSTYPE"], text=True).strip()
    need(fs == "ext4", f"Expected ext4 for both conditions, not {fs}")
    sys.path.insert(0, str(args.source.resolve()))
    import reauth_physical_tpm_e2e_corrected as original
    shared, core = original.shared, original.core
    ok, version = core.openssl_ok()
    need(ok and version.startswith("OpenSSL 4.0.2 "), f"OpenSSL 4.0.2 required: {version}")
    need(core.CRYPTO_BACKEND == "openssl-cli", "Comparison uses the same CLI crypto path in both conditions")
    mp.set_start_method("fork")
    checkpoint_key = secrets.token_bytes(32)
    pending_chain = None
    schedule = core.revision.final_schedule
    writer = shared.atomic_write_json

    def capture(*args, **kwargs):
        nonlocal pending_chain
        result = schedule(*args, **kwargs)
        pending_chain = result[1]
        return result

    def write(path, data):
        if path.name == "committed-state.json":
            need(isinstance(pending_chain, bytes) and len(pending_chain) == 32,
                 "Final schedule did not provide a chain value")
            data = authenticated(dict(data, next_chain=pending_chain.hex()), checkpoint_key)
        writer(path, data)
        directory_sync(path.parent)

    def counter(token, operation, opt, role):
        need(opt == "--handle" and operation in {"read", "increment"}, "Unexpected counter use")
        return broker.request(token, operation, role)

    original.core.revision.final_schedule = capture
    shared.atomic_write_json = write
    shared.run_helper_json = counter

    def write_json(path, data):
        with path.open("x", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")

    write_json(args.results / "environment.json", dict(
        board=board, kernel=platform.release(), arch=platform.machine(), openssl=version, fs=fs,
        profile="FS-KEM, delta 0, IPv4 TCP loopback, no injected RTT, independent enrollment per trial",
        mode="software verification only" if args.verify_only else "matched campaign",
        source_hashes={str(p.name): sha(p) for p in (
            Path(__file__), Path(broker.__file__), Path(core.__file__), Path(core.revision.__file__),
            Path(original.__file__), Path(shared.__file__), Path(original.socket_bench.__file__))},
        ttsc_scope="before initiator fork through parent receipt of initiator completion report; both conditions use the same authenticated file writes and counter IPC; diagnostics inside TTSC use cached values; live counter checks bracket trials outside TTSC",
        checkpoint_scope="authenticates the committed experimental checkpoint; not hardware-bound sealing or full restart of the GT-R endpoint"))

    software_token = secrets.token_hex(16)
    software = mp.Process(target=broker.serve, args=(software_token, os.getuid(), "software"), daemon=True)
    software.start()
    for _ in range(40):
        try:
            broker.request(software_token, "status", "initiator")
            break
        except OSError:
            time.sleep(.05)
    else:
        raise RuntimeError("Software counter server did not open")
    tokens = {"software": software_token}
    if not args.verify_only:
        need(args.hardware_token and args.checkpoints, "Hardware token and private checkpoint directory required")
        tokens["tpm"] = args.hardware_token
        args.checkpoints.mkdir(mode=0o700, exist_ok=False)
        (args.checkpoints / "fixture-auth.key").write_bytes(checkpoint_key)
    expected = {original.NORMAL: (1, 1), original.DROP_ALL_M4: (0, 0),
                original.DROP_CONF_I: (0, 0), original.DROP_ACK_R: (0, 1),
                original.DUPLICATE_CONF_I: (1, 1)}
    roles = tuple(broker.HANDLES)
    start = {k: broker.request(token, "status", "initiator") for k, token in tokens.items()}
    retained = []

    def trial(kind, ident, mode, retain=False):
        token = tokens[kind]
        before = {role: connect(token, role) for role in roles}
        with tempfile.TemporaryDirectory(prefix="private-gtr-work-", dir=args.results.parent) as work:
            result = original.execute_case(ident, mode, token, *roles, 0., 0, 0, Path(work), 12.)
            after = {role: connect(token, role) for role in roles}
            changes = tuple(after[r] - before[r] for r in roles)
            statuses = {}
            for r, delta in zip(roles, expected[mode]):
                matches = list((Path(work) / ident).glob(f"{r}-*/committed-state.json"))
                if matches and len(matches) == 1:
                    statuses[r] = load(matches[0], checkpoint_key, r, after[r])
                    if retain and statuses[r] == "accepted":
                        (args.checkpoints / f"{ident}-{r}.json").write_bytes(matches[0].read_bytes())
                else:
                    statuses[r] = "absent" if not matches else "multiple"
            result.update(condition=kind, counter_before=before, counter_after=after,
                          counter_delta=dict(zip(roles, changes)), checkpoint_load=statuses)
            result["success"] &= changes == expected[mode] and all(
                statuses[r] == ("accepted" if d else "absent") for r, d in zip(roles, expected[mode]))
            log.write(json.dumps(result, sort_keys=True) + "\n")
            log.flush()
            need(result["success"], f"Case failed: {kind} {ident}; do not restart automatically")
            if retain:
                retained.append(dict(id=ident, counters=after))
        return result

    rows = {k: [] for k in tokens}
    with (args.results / "trials.jsonl").open("x", encoding="utf-8") as log:
        for k in tokens:
            for mode in original.PRECHECK_MODES:
                trial(k, "boundary-" + mode, mode)
                time.sleep(1)
                if mode == original.DROP_ALL_M4:
                    trial(k, "fresh-after-m4-loss", original.NORMAL)
                    time.sleep(1)
        for i in range(1, (2 if args.verify_only else 50) + 1):
            if i % 2:
                order = tuple(tokens)
            else:
                order = tuple(reversed(tokens))
            for k in order:
                rows[k].append(trial(k, f"main-{i:02d}", original.NORMAL, k == "tpm" and i in (49, 50)))
                time.sleep(1)
            if i % 10 == 0:
                print(f"MAIN_COMPLETED_PER_CONDITION={i}", flush=True)
    end = {k: broker.request(token, "status", "initiator") for k, token in tokens.items()}
    if "tpm" in tokens:
        need(end["tpm"]["attempts"] - start["tpm"]["attempts"] == 105,
             "Unexpected number of TPM increment attempts")
        need(end["tpm"]["attempts"] == 107, "Unexpected initialization or prior writes")
        write_json(args.checkpoints / "manifest.json", dict(records=retained, end=end["tpm"]))
        directory_sync(args.checkpoints)
    report = {k: dict(successes=len(group), total=len(group), wilson_95=wilson(len(group), len(group)),
                      ttsc=distribution([r["ttsc_ms"] for r in group]),
                      observed_loopback_rtt=distribution([r["observed_rtt_ms"] for r in group]),
                      **{f"{role}_increment": distribution([r[role]["tpm_commit"]["increment_ms"] for r in group])
                         for role in roles}) for k, group in rows.items()}
    if "tpm" in rows:
        diffs = [a["ttsc_ms"] - b["ttsc_ms"] for a, b in zip(rows["tpm"], rows["software"])]
        report["paired_tpm_minus_baseline_ms"] = distribution(diffs)
    write_json(args.results / "summary.json", dict(results=report, initial=start, final=end,
                                                   checkpoint_records=retained, hardware_executed="tpm" in tokens))
    broker.request(software_token, "stop", "initiator")
    software.join(timeout=3)
    print("CAMPAIGN_COMPLETE", flush=True)


if __name__ == "__main__":
    main()
