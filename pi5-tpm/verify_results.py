#!/usr/bin/env python3
"""Independently cross-check the exported matched raw data and checkpoints log."""

import argparse
import json
import math
import statistics
from pathlib import Path


def verify(root):
    rows = [json.loads(line) for line in (root / "trials.jsonl").read_text().splitlines()]
    summary = json.loads((root / "summary.json").read_bytes())
    env = json.loads((root / "environment.json").read_bytes())
    assert len(rows) == 110 and summary["hardware_executed"]
    assert env["openssl"].startswith("OpenSSL 4.0.2 ") and env["fs"] == "ext4"
    roles = ("initiator", "responder")
    changes = {"normal": (1, 1), "drop_all_m4": (0, 0), "drop_conf_i": (0, 0),
               "drop_ack_r": (0, 1), "duplicate_conf_i": (1, 1)}
    boundary = {"boundary-" + k for k in changes if k != "normal"} | {"fresh-after-m4-loss"}
    ttsc, metrics = {}, {}

    def measure(xs):
        return {"n": len(xs), "median_ms": statistics.median(xs),
                "p95_ms": sorted(xs)[math.ceil(.95 * len(xs)) - 1]}

    for cond in ("software", "tpm"):
        group = [r for r in rows if r["condition"] == cond]
        assert len(group) == 55
        assert {r["case_id"] for r in group[:5]} == boundary
        assert [r["case_id"] for r in group[5:]] == [f"main-{i:02d}" for i in range(1, 51)]
        previous = summary["initial"][cond]["values"]
        for r in group:
            assert r["success"] and not r["conflicting_adoption"]
            assert r["counter_before"] == previous
            for role, expected in zip(roles, changes[r["mode"]]):
                assert r["counter_delta"][role] == expected
                assert r["counter_after"][role] - previous[role] == expected
                assert r["checkpoint_load"][role] == ("accepted" if expected else "absent")
                assert r[role]["tpm_start"]["value"] == previous[role]
                assert r[role]["tpm_end"]["value"] == r["counter_after"][role]
            previous = r["counter_after"]
            if r["mode"] in {"normal", "duplicate_conf_i"}:
                assert r["evaluation"]["state_hashes_and_epoch_match"] and r["committed_epoch"] == 1
        assert previous == summary["final"][cond]["values"]
        assert summary["final"][cond]["attempts"] - summary["initial"][cond]["attempts"] == 105
        assert summary["results"][cond]["successes"] == summary["results"][cond]["total"] == 50
        ttsc[cond] = [r["ttsc_ms"] for r in group[5:]]
        metrics[cond] = {"ttsc": measure(ttsc[cond])}
        for role in roles:
            metrics[cond][role + "_increment"] = measure([r[role]["tpm_commit"]["increment_ms"] for r in group[5:]])
        assert all(value == summary["results"][cond][name] for name, value in metrics[cond].items())
    metrics["paired_delta"] = measure([a-b for a, b in zip(ttsc["tpm"], ttsc["software"])])
    assert metrics["paired_delta"] == summary["results"]["paired_tpm_minus_baseline_ms"]
    assert summary["final"]["tpm"]["attempts"] == 107 and not summary["final"]["tpm"]["failed"]

    pre = root / "before-power.json"
    if pre.is_file():
        x = json.loads(pre.read_bytes())
        assert x["before_crash"] == summary["final"]["tpm"]["values"]
        assert x["after_crash"] == dict(x["before_crash"], responder=x["before_crash"]["responder"]+1)
        assert x["crash_exit"] == -9 and x["after_crash_same_image"] == "rejected_counter_mismatch"
        assert x["cumulative_increment_attempts"] == 259
        assert x["checkpoint_checks"] == {"latest":"accepted", "stale":"rejected_counter_mismatch",
                                          "tampered":"rejected_authentication"}
        metrics["checkpoint_loader_before_power"] = x["checkpoint_checks"]
        metrics["crash_rejected"] = x["after_crash_same_image"]
        post = root / "after-power.json"
        if post.is_file():
            y = json.loads(post.read_bytes())
            assert y["new_boot_digest"] != x["boot_digest"] and y["counters"] == x["after_crash"]
            assert y["checkpoint_checks"] == x["checkpoint_checks"] and y["no_increment_attempts"]
            metrics["post_boot_persistence"] = "verified"
            power_off = root / "after-power-off.json"
            if power_off.is_file():
                z = json.loads(power_off.read_bytes())
                assert y["power_condition"] == "OS reboot only" and z["phase"] == "after-unplug"
                assert z["operator_statement"] == "operator unplugged power for about 10 s after a clean shutdown"
                assert z["previous_os_reboot_digest"] == y["new_boot_digest"]
                assert z["new_boot_digest"] not in (x["boot_digest"], y["new_boot_digest"])
                assert z["counters"] == y["counters"] == {"initiator": 204, "responder": 207}
                assert z["checkpoint_checks"] == y["checkpoint_checks"]
                assert z["crash_image"] == x["after_crash_same_image"]
                assert z["no_increment_attempts"] and z["increment_attempts"] == 0
                metrics["post_physical_unplug_persistence"] = "verified"
    return metrics


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("results", type=Path)
    print(json.dumps(verify(p.parse_args().results), indent=2))
