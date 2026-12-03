"""Run positive-path GT-R storage and matched PMIC campaigns without privileges."""
import argparse
import csv
import io
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import threading
import time

from pi_state_cost import SCRIPTS, describe, snapshot, trial
from pmic_sample import read_pmic


def write_json(path, payload):
    path.write_text(json.dumps(payload, indent=2) + "\n")


def boot_rss():
    code = ("import resource,sys; sys.path.insert(0,sys.argv[1]); "
            "import gtr_net_endpoint; "
            "print(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)")
    return [int(subprocess.check_output([sys.executable, "-B", "-c", code, str(SCRIPTS)]))
            for _ in range(10)]


def storage(args, config, scratch):
    out = args.out
    before = snapshot()
    groups = {False: [], True: []}
    with (out / "warmups.jsonl").open("w") as log:
        for i in range(3):
            for save in groups:
                if not trial(config, log, f"warm-{int(save)}-{i}", 0, scratch, save)["ok"]:
                    raise SystemExit("Warm-up failed; inspect warmups.jsonl")
    with (out / "storage_trials.jsonl").open("w") as log:
        for i in range(args.n):
            for save in ([False, True] if i % 2 == 0 else [True, False]):
                groups[save].append(trial(config, log, f"storage-{int(save)}-{i}", 0, scratch, save))
    report = {"transport": "same-device TCP loopback; no injected delay; delta=0",
              "filesystem": subprocess.check_output(["findmnt", "-n", "-T", str(scratch),
                                                     "-o", "FSTYPE"], text=True).strip(),
              "last_state_file_only": True, "tpm_or_sealing": False,
              "synchronization": "file fsync then atomic replace; no directory fsync",
              "with_and_without": {}, "before": before, "after": snapshot(),
              "python_endpoint_import_baseline_rss_kib": describe(boot_rss())}
    for save, group in groups.items():
        complete = [r for r in group if r["ok"]]
        label = "with_final_state_file" if save else "without_final_state_file"
        report["with_and_without"][label] = {
            "attempts": len(group), "successes": len(complete),
            "adoption_and_state_write_ms": describe([r["adoption_and_state_write_ms"] for r in complete]),
            "role": {},
        }
        for role in ("initiator", "responder"):
            side = [r[role] for r in complete]
            entry = {"process_maxrss_kib": describe([x["rss_kib"]["self_maxrss"] for x in side])}
            if save:
                entry.update({"size_bytes": sorted({x["state_write"]["bytes"] for x in side}),
                              "file_fsyncs": sorted({x["state_write"]["fsync"] for x in side}),
                              "atomic_replaces": sorted({x["state_write"]["replace"] for x in side}),
                              "local_state_write_ms": describe([x["state_write"]["elapsed_ms"] for x in side])})
            report["with_and_without"][label]["role"][role] = entry
    write_json(out / "storage_summary.json", report)
    print(json.dumps(report, indent=2), flush=True)
    return int(any(not x["ok"] for group in groups.values() for x in group))


def rail_sampler(stop, rows, errors):
    while not stop.is_set():
        started = time.monotonic()
        try:
            amps, volts, _ = read_pmic()
            ended = time.monotonic()
            a, v = amps["VDD_CORE"], volts["VDD_CORE"]
            if not math.isfinite(a) or not math.isfinite(v) or a <= 0 or v <= 0:
                raise ValueError("invalid core-rail sample")
            rows.append(((started + ended) / 2, a, v, a * v, ended - started))
        except Exception as e:
            errors.append(type(e).__name__)
        stop.wait(max(0, .20 - (time.monotonic() - started)))


def integrate(rows, lower, upper):
    if not rows or rows[0][0] > lower or rows[-1][0] < upper:
        return None, None
    energy, largest_gap = 0., 0.
    for left, right in zip(rows, rows[1:]):
        t0, t1 = left[0], right[0]
        a, b = max(t0, lower), min(t1, upper)
        if a >= b:
            continue
        largest_gap = max(largest_gap, t1 - t0)
        slope = (right[3] - left[3]) / (t1 - t0)
        watts_a, watts_b = left[3] + slope * (a - t0), left[3] + slope * (b - t0)
        energy += (watts_a + watts_b) * (b - a) / 2.
    return energy, largest_gap


def energy_window(args, label, config, scratch):
    rows, errors, trial_times = [], [], []
    stop = threading.Event()
    before = snapshot()
    monitor = threading.Thread(target=rail_sampler, args=(stop, rows, errors), daemon=True)
    monitor.start()
    try:
        time.sleep(.65)
        start = time.monotonic()
        if label.endswith("idle"):
            time.sleep(args.seconds)
        else:
            with (args.out / (label + ".trials.jsonl")).open("w") as log:
                while time.monotonic() < start + args.seconds:
                    trial_start = time.monotonic()
                    row = trial(config, log, f"{label}-{len(trial_times)}", 0, scratch)
                    trial_times.append((trial_start, time.monotonic(), row["ok"]))
        end = time.monotonic()
        time.sleep(.65)
    finally:
        stop.set()
        monitor.join(3.)
    with (args.out / (label + ".pmic.csv")).open("w") as fh:
        writer = csv.writer(fh)
        writer.writerow(["monotonic_s", "core_a", "core_v", "core_w", "adc_call_s"])
        writer.writerows(rows)
    total, largest_gap = integrate(rows, start, end)
    after = snapshot()
    return {"label": label, "start_monotonic_s": start, "end_monotonic_s": end,
            "elapsed_s": end - start, "integrated_core_rail_j": total,
            "average_core_w": total / (end - start) if total is not None else None,
            "samples_in_window": sum(start <= v[0] <= end for v in rows),
            "max_integration_gap_s": largest_gap, "adc_errors": errors,
            "successes": sum(v[2] for v in trial_times),
            "failures": sum(not v[2] for v in trial_times),
            "before": before, "after": after,
            "valid": not errors and not monitor.is_alive() and total is not None and
                     largest_gap <= 1.0 and before["throttled"] == after["throttled"] == "throttled=0x0"}


def energy(args, config, scratch):
    for i in range(4):
        if not trial(config, io.StringIO(), f"energy-warm-{i}", 0, scratch)["ok"]:
            raise SystemExit("PMIC campaign warm-up did not complete")
    batches = []
    for j in range(args.reps):
        both = {}
        for mode in (["idle", "load"] if j % 2 == 0 else ["load", "idle"]):
            print(f"PMIC pair {j+1}/{args.reps}: {mode}", flush=True)
            both[mode] = energy_window(args, f"pair-{j+1}-{mode}", config, scratch)
            write_json(args.out / "energy_partial.json", batches + [both])
            time.sleep(4.)
        idle, load = both["idle"], both["load"]
        valid = all(r["valid"] for r in both.values()) and load["failures"] == 0 and load["successes"] > 0
        delta_w = load["average_core_w"] - idle["average_core_w"] if valid else None
        batches.append({**both, "valid": valid, "delta_core_w": delta_w,
                        "incremental_core_mj_per_success": 1000. * delta_w * load["elapsed_s"] / load["successes"]
                        if valid else None})
    values = [r["incremental_core_mj_per_success"] for r in batches if r["valid"]]
    floors = [r["idle"]["average_core_w"] for r in batches if r["valid"]]
    drift = max(floors) - min(floors) if floors else None
    signal = len(values) >= 3 and min(r["delta_core_w"] for r in batches if r["valid"]) > drift
    report = {"scope": "PMIC VDD_CORE rail only; estimated, not calibrated and not whole board",
              "workload": "two Python/OpenSSL-CLI endpoints on the same Pi, repeated TCP loopback; no final state file",
              "sample_period_target_s": .20, "duration_target_s": args.seconds,
              "pairs": batches, "valid_pairs": len(values), "idle_span_w": drift,
              "positive_delta_exceeds_observed_idle_span_in_every_valid_pair": signal,
              "incremental_core_mj_per_success_mean": statistics.mean(values) if signal else None,
              "incremental_core_mj_per_success_sd": statistics.stdev(values) if signal else None}
    write_json(args.out / "energy_summary.json", report)
    print(json.dumps(report, indent=2), flush=True)
    return 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("suite", choices=("storage", "energy"))
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--n", type=int, default=100)
    p.add_argument("--seconds", type=float, default=30)
    p.add_argument("--reps", type=int, default=3)
    args = p.parse_args()
    sys.path.insert(0, str(SCRIPTS))
    import run_netns_experiment as original
    if not 1 <= args.n <= 200 or not 5 <= args.seconds <= 60 or not 1 <= args.reps <= 6:
        p.error("Invalid size")
    args.out = args.out.resolve()
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="private-", dir=args.out.parent) as name:
        scratch = Path(name)
        config = original.provision(scratch, 0, 0)
        return (storage if args.suite == "storage" else energy)(args, config, scratch)


if __name__ == "__main__":
    raise SystemExit(main())
