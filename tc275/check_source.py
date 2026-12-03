"""Check that a separately obtained TC275 project matches key as-run files."""
import argparse
import hashlib
import json
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("firmware_project", type=Path)
    args = p.parse_args()
    root = args.firmware_project.resolve()
    if not root.is_dir():
        p.error("pass the ADS firmware project directory")
    cfg = json.loads(Path(__file__).with_name("as-run.json").read_text())
    ok = True
    for name, expected in cfg["expected_firmware_source_sha256"].items():
        candidates = [x for x in root.rglob(name) if x.is_file() and x.resolve().is_relative_to(root)]
        if len(candidates) != 1:
            print(f"{name}: expected one file; found {len(candidates)}")
            ok = False
            continue
        match = hashlib.sha256(candidates[0].read_bytes()).hexdigest() == expected
        print(f"{name}: {'matches' if match else 'differs from as-run SHA-256'}")
        ok &= match
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
