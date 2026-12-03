"""Portable numeric replay of the released GT-R observation archive."""
import argparse
import csv
import json
import math
from pathlib import Path
import random
import statistics as st
import sys


def percentile(xs, nearest=False):
    xs = sorted(xs)
    if nearest:
        return xs[(95 * len(xs) + 99) // 100 - 1]
    r = (len(xs) - 1) * .95
    i = int(r)
    return xs[i] + (xs[math.ceil(r)] - xs[i]) * (r - i)


def read_data(root):
    out = {}
    for path in sorted((root / "data").glob("*.csv")):
        with path.open(newline="", encoding="utf-8") as file:
            for row in csv.DictReader(file):
                key = (path.stem, row["condition"], row["metric"])
                ordinal, val = int(row["ordinal"]), float(row["value"])
                series = out.setdefault(key, {})
                if ordinal in series or not math.isfinite(val):
                    raise ValueError(f"duplicate ordinal or invalid value: {key} {ordinal}")
                series[ordinal] = val
    return out


def controlled_gtr(samples):
    """Replay the calibrated GT-R model; preceding profiles preserve RNG state."""
    profiles = [(sizes, tuple([0.0] * n)) for sizes, n in
                (((42,58,34,42,42),1000), ((100,100,100),1000), ((1250,6000,1100,1048),100))]
    profiles.append(((3200,4400,1600,100,365,364), tuple(samples)))
    rng = random.Random(20260922)
    for i, (sizes, cpu) in enumerate(profiles):
        serialization = sum(sizes) * .0008
        for rtt in (10., 50., 100., 200.):
            times = [rng.choice(cpu)+len(sizes)*rtt/2+serialization for _ in range(1000)]
            if i == 3 and rtt == 100.:
                zero = times
    rng = random.Random(20260923)
    for i, (sizes, cpu) in enumerate(profiles):
        for loss in (0.,.05,.10,.20):
            times = []
            for _ in range(1000):
                elapsed = rng.choice(cpu)
                for b in sizes:
                    for _ in range(4):
                        elapsed += b * .0008
                        if rng.random() >= loss:
                            elapsed += 50
                            break
                        elapsed += 100
                    else:
                        break
                else:
                    times.append(elapsed)
            if i == 3 and loss == .20:
                drop = times
    return {"zero_median":st.median(zero), "zero_p95":percentile(zero),
            "loss_median":st.median(drop), "loss_p95":percentile(drop), "loss_successes":len(drop)}


def evaluate(data, checks):
    def values(group, metric):
        return data[(*group.split("/", 1), metric)]

    def stat(group, metric, label):
        xs = list(values(group, metric).values())
        return {"n": len, "sum": sum, "min": min, "max": max, "mean": st.mean,
                "sd": st.stdev, "median": st.median, "p95": percentile,
                "p95_nr": lambda v: percentile(v, True)}[label](xs)

    def aligned(groups):
        rows = [values(g, m) for g, m in groups]
        if any(row.keys() != rows[0].keys() for row in rows[1:]):
            raise ValueError(f"unmatched trial ordinals: {groups}")
        return zip(*(list(row[i] for i in sorted(row)) for row in rows))

    modeled = None
    for check in checks:
        name, exp, tol, op, args = check
        if op == "stat":
            actual = stat(*args)
        elif op == "paired_median":
            actual = st.median(a-b for a, b in aligned(args))
        elif op == "median_aligned_sum":
            actual = st.median(sum(parts) for parts in aligned(args))
        elif op == "weights":
            actual = sum(stat(g, m, s) * w for g, m, s, w in args)
        elif op == "energy":
            group, label, mode = args
            if mode == "primitive":
                obs = [(load-(a+b)/2)*seconds*1e6/n for load,a,b,seconds,n in
                       aligned([(group, k) for k in ("load_W", "idle_before_W", "idle_after_W", "duration_s", "iterations")])]
            elif mode == "handshake":
                obs = [(load-idle)*seconds*1e3/n for load,idle,seconds,n in
                       aligned([(group, k) for k in ("load_W", "idle_W", "duration_s", "success")])]
            else:
                raise ValueError(mode)
            actual = {"mean": st.mean, "sd": st.stdev}[label](obs)
        elif op == "weighted_energy":
            actual = 0
            for g, weight in args:
                batch = [(load-(a+b)/2)*seconds*1e3/n for load,a,b,seconds,n in
                         aligned([(g, k) for k in ("load_W", "idle_before_W", "idle_after_W", "duration_s", "iterations")])]
                actual += st.mean(batch)*weight
        elif op == "external":
            if modeled is None:
                ordered = values("wsl2_tcp/gtr_10", "local_residual_ms")
                modeled = controlled_gtr([ordered[i] for i in sorted(ordered)])
            actual = modeled[args]
        else:
            raise ValueError(op)
        yield (name, exp, actual, tol, abs(actual-exp) <= tol)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="write the complete checks to a CSV file")
    parser.add_argument("--verbose", action="store_true", help="show passing checks as well")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    data = read_data(root)
    checks = json.loads((root / "checks.json").read_text(encoding="utf-8"))
    results = list(evaluate(data, checks))
    if args.report:
        with args.report.open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["check", "expected", "recomputed", "abs_tolerance", "pass"])
            writer.writerows(results)
    for key, expected, actual, tol, passed in results:
        if not passed or args.verbose:
            print(f"{'PASS' if passed else 'FAIL'} {key}: {actual:.10g} (expected {expected:g}, tol {tol:g})")
    failures = sum(not r[-1] for r in results)
    print(f"{len(results)-failures}/{len(results)} checks passed; {sum(len(v) for v in data.values()):,} numeric observations; {len(data)} series.")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
