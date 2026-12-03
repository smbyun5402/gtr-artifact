"""Measure incremental Pi VDD_CORE energy for sustained native crypto loops."""
import argparse
import csv
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import threading
import time

from measure_supplement import integrate, rail_sampler, write_json
from pi_state_cost import snapshot


OPS = ("mlkem_keygen", "mlkem_encaps", "mlkem_decaps", "mldsa_sign",
       "mldsa_verify", "hkdf32", "hmac_sha256", "ff8")


def window(args, label, op):
    rows, errors = [], []
    stop = threading.Event()
    before = snapshot()
    monitor = threading.Thread(target=rail_sampler, args=(stop, rows, errors), daemon=True)
    monitor.start()
    try:
        time.sleep(.65)
        start = time.monotonic()
        n = 0
        work = None
        if op is None:
            time.sleep(args.seconds)
            end = time.monotonic()
        else:
            cmd = ["taskset", "-c", str(args.core), str(args.benchmark),
                   "loop", op, str(args.seconds), "ML-DSA-65"]
            work = json.loads(subprocess.check_output(cmd, text=True, timeout=args.seconds + 12))
            returned = time.monotonic()
            n = work["iters"]
            c_start = work["start_monotonic_ns"] / 1e9
            end = c_start + work["elapsed_s"]
            if work["op"] != op or not (start <= c_start <= end <= returned + .001) or n < 1:
                raise RuntimeError("invalid native benchmark result or clock window")
            start = c_start
        time.sleep(.65)
    finally:
        stop.set()
        monitor.join(5.)
    after = snapshot()
    total, gap = integrate(rows, start, end)
    with (args.out / f"{label}.pmic.csv").open("w") as f:
        w = csv.writer(f)
        w.writerow(["monotonic_s", "core_a", "core_v", "core_w", "adc_call_s"])
        w.writerows(rows)
    return {"label": label, "op": op, "before": before, "after": after,
            "start_monotonic_s": start, "end_monotonic_s": end,
            "elapsed_s": end - start, "iterations": n, "native_loop": work,
            "samples_in_window": sum(start <= row[0] <= end for row in rows),
            "largest_sample_gap_s": gap, "adc_errors": errors,
            "integrated_core_j": total,
            "mean_core_w": total / (end - start) if total is not None else None,
            "valid": not errors and not monitor.is_alive() and total is not None and
                     gap is not None and gap <= 1.0 and
                     before["throttled"] == after["throttled"] == "throttled=0x0"}


def analyze(pairs):
    rows = {op: [] for op in OPS}
    for pair in pairs:
        a, b = pair["idle_before"], pair["idle_after"]
        for run in pair["ops"]:
            valid = a["valid"] and b["valid"] and run["valid"]
            row = {"batch": pair["batch"], "core_w": run["mean_core_w"],
                   "iterations": run["iterations"], "valid": valid}
            if valid:
                idle = (a["mean_core_w"] + b["mean_core_w"]) / 2
                span = abs(a["mean_core_w"] - b["mean_core_w"])
                delta = run["mean_core_w"] - idle
                row.update(idle_w=idle, bracket_idle_span_w=span, delta_w=delta,
                           incremental_uj=1e6 * delta * run["elapsed_s"] / run["iterations"],
                           signal_exceeds_idle_span=delta > span)
            rows[run["op"]].append(row)
    out = {}
    for op, vals in rows.items():
        accepted = [r for r in vals if r["valid"]]
        coherent = len(accepted) >= 3 and all(r["signal_exceeds_idle_span"] for r in accepted)
        samples = [r["incremental_uj"] for r in accepted]
        out[op] = {"batches": vals, "valid_batches": len(accepted),
                   "reported": coherent,
                   "mean_incremental_core_uj": statistics.mean(samples) if coherent else None,
                   "sample_sd_incremental_core_uj": statistics.stdev(samples) if coherent else None}
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--benchmark", required=True, type=Path)
    p.add_argument("--seconds", default=30., type=float)
    p.add_argument("--reps", default=3, type=int)
    p.add_argument("--core", default=3, type=int)
    args = p.parse_args()
    if not 2 <= args.seconds <= 90 or not 1 <= args.reps <= 6:
        p.error("invalid window or replicate count")
    if args.core not in os.sched_getaffinity(0):
        p.error("requested benchmark CPU is not available")
    version = subprocess.check_output([os.environ["OPENSSL"], "version"], text=True).strip()
    if not version.startswith("OpenSSL 4.0.2 "):
        p.error("requires an explicit OpenSSL 4.0.2 runtime")
    args.benchmark = args.benchmark.resolve()
    args.out.mkdir(parents=True, exist_ok=False)
    os.umask(0o077)
    report = {"scope": "PMIC VDD_CORE, not board input or calibrated energy",
              "runtime": version, "core": args.core, "window_target_s": args.seconds,
              "sampler_target_period_s": .20, "setup_excluded": True,
              "method": "trapezoidal integration in C monotonic window, idle offset from bracketing measurements",
              "reporting_rule": "at least 3 valid batches; each valid load increment exceeds its idle bracket span",
              "batches": []}
    for i in range(args.reps):
        shift = (3 * i) % len(OPS)
        order = OPS[shift:] + OPS[:shift]
        if i % 2:
            order = order[::-1]
        batch = {"batch": i + 1, "order": list(order), "ops": []}
        report["batches"].append(batch)
        for phase, op in [("idle-before", None), *[(op, op) for op in order], ("idle-after", None)]:
            print(f"Primitive energy {i+1}/{args.reps}: {phase}", flush=True)
            rec = window(args, f"b{i+1}-{phase}", op)
            if op is None:
                batch[phase.replace("-", "_")] = rec
            else:
                batch["ops"].append(rec)
            write_json(args.out / "partial.json", report)
            time.sleep(2.)
    report["primitives"] = analyze(report["batches"])
    write_json(args.out / "primitive_energy_summary.json", report)
    return int(any(not r["reported"] for r in report["primitives"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
