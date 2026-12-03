"""Check distributed TC275 project files against the original firmware manifest."""

import csv
import hashlib
import json
from pathlib import Path, PurePosixPath


def verify(root):
    provenance = root / "provenance" / "original-FIRMWARE_SOURCE_MANIFEST.json"
    project = root / "GTR_MLKEM768_TC275_SB"
    entries = json.loads(provenance.read_text(encoding="utf-8"))
    with (root / "SDK-REQUIRED-FILES.csv").open(newline="", encoding="utf-8") as f:
        declared_sdk = list(csv.DictReader(f))
    with (root / "VENDOR-REQUIRED-FILES.csv").open(newline="", encoding="utf-8") as f:
        vendor_rows = list(csv.DictReader(f))
    vendor = {row["path"]: row["sha256"].lower() for row in vendor_rows}
    manifest = {row["path"]: row["sha256"].lower() for row in entries}
    sdk = {row["path"]: row["sha256"].lower() for row in declared_sdk}
    if len(entries) != len(manifest) or len(declared_sdk) != len(sdk) or set(sdk) - set(manifest):
        raise ValueError("duplicate or unknown manifest path")
    if len(vendor_rows) != len(vendor) or set(vendor) - set(manifest) or set(vendor) & set(sdk):
        raise ValueError("invalid vendor dependency manifest")
    included = 0
    for name, expected in manifest.items():
        rel = PurePosixPath(name)
        if rel.is_absolute() or ".." in rel.parts or "\\" in name:
            raise ValueError(f"unsafe manifest path: {name}")
        if name in sdk:
            if not name.startswith("Libraries/") or expected != sdk[name]:
                raise ValueError(f"SDK fingerprint mismatch: {name}")
            continue
        if name in vendor:
            if vendor[name] != expected or (project / rel).exists():
                raise ValueError(f"invalid withheld vendor file: {name}")
            continue
        payload = project / rel
        if payload.is_symlink() or hashlib.sha256(payload.read_bytes()).hexdigest() != expected:
            raise ValueError(f"project fingerprint mismatch: {name}")
        included += 1
    return {"as_run_manifest_files": len(manifest), "included_as_run_files_verified": included,
            "sdk_files_not_distributed_fingerprints_reconciled": len(sdk),
            "additional_vendor_files_not_distributed_fingerprints_reconciled": len(vendor),
            "as_run_manifest_sha256": hashlib.sha256(provenance.read_bytes()).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(__file__).resolve().parent), indent=2, sort_keys=True))
