#!/usr/bin/env python3
"""Sample Raspberry Pi 5 PMIC rail telemetry via `vcgencmd pmic_read_adc`.

Writes one CSV row per sample:
  t_monotonic_s, core_w, rails_sum_w, ext5v_v, <rail>_a..., <rail>_v...

core_w      = VDD_CORE_A * VDD_CORE_V (CPU core rail)
rails_sum_w = sum over rails that report both a current (*_A) and a voltage (*_V)

These are PMIC-reported estimates, not a calibrated external measurement,
and they do not cover the whole board (e.g. USB, Ethernet PHY, external devices).

Usage:
  python3 pmic_sample.py --out idle.csv --duration 60 --interval 0.1
  python3 pmic_sample.py --out run.csv --interval 0.1 --stop-file /tmp/stop_pmic
"""
import argparse
import csv
import os
import re
import subprocess
import sys
import time

LINE = re.compile(r"^\s*(\S+?)_([AV])\s+(current|volt)\(\d+\)=\s*([-\d.]+)\s*[AV]\s*$")


def read_pmic():
    out = subprocess.run(["vcgencmd", "pmic_read_adc"], capture_output=True,
                         text=True, check=True).stdout
    amps, volts = {}, {}
    for line in out.splitlines():
        m = LINE.match(line)
        if not m:
            continue
        rail, kind, _, value = m.group(1), m.group(2), m.group(3), float(m.group(4))
        (amps if kind == "A" else volts)[rail] = value
    return amps, volts, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--interval", type=float, default=0.1)
    ap.add_argument("--duration", type=float, default=0.0,
                    help="seconds; 0 means run until --stop-file appears")
    ap.add_argument("--stop-file", default="")
    ap.add_argument("--dump-raw", action="store_true",
                    help="print one raw pmic_read_adc output and exit")
    a = ap.parse_args()

    amps, volts, raw = read_pmic()
    if a.dump_raw:
        print(raw)
        return 0
    if "VDD_CORE" not in amps or "VDD_CORE" not in volts:
        print("warning: VDD_CORE current/voltage not found; core_w will be empty. "
              "Run with --dump-raw and check rail names.", file=sys.stderr)
    paired = sorted(set(amps) & set(volts))
    header = ["t_monotonic_s", "core_w", "rails_sum_w", "ext5v_v"] + \
             [f"{r}_a" for r in paired] + [f"{r}_v" for r in paired]

    t_end = time.monotonic() + a.duration if a.duration > 0 else None
    with open(a.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        next_t = time.monotonic()
        while True:
            now = time.monotonic()
            if t_end is not None and now >= t_end:
                break
            if a.stop_file and os.path.exists(a.stop_file):
                break
            amps, volts, _ = read_pmic()
            core = amps.get("VDD_CORE", 0.0) * volts.get("VDD_CORE", 0.0) \
                if "VDD_CORE" in amps and "VDD_CORE" in volts else ""
            rails = sum(amps[r] * volts[r] for r in paired if r in amps and r in volts)
            row = [f"{time.monotonic():.6f}", core if core == "" else f"{core:.6f}",
                   f"{rails:.6f}", volts.get("EXT5V", "")]
            row += [amps.get(r, "") for r in paired] + [volts.get(r, "") for r in paired]
            w.writerow(row)
            fh.flush()
            next_t += a.interval
            sleep = next_t - time.monotonic()
            if sleep > 0:
                time.sleep(sleep)
            else:
                next_t = time.monotonic()
    return 0


if __name__ == "__main__":
    sys.exit(main())
