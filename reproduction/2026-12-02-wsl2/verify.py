"""Recompute the deposited Windows/WSL2 results without running the experiments."""

import argparse
import csv
import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path

DEC = {"smoke": (33, 33, 0), "netem-quick": (13, 13, 11),
       "paper": (3040, 2800, 11), "gtr-udp": (1200, 1200, 11)}
NOV = {"m4-loss": (100, 1), "ack-blackout": (100, 1), "ack-expiry": (1000, 1),
       "udp": (1200, 12), "gtr-rtt": (600, 6), "fresh-pq-tls": (600, 6)}
DEC_METRICS = ("elapsed_ms", "post_connect_ms", "state_write_ms", "client_bytes", "server_bytes")
NOV_METRICS = ("ttsc_ms", "initiator_key_confirmation_ms", "recovery_after_restore_ms",
               "handshake_total_ms", "actual_blackout_ms", "fresh_reconnect_ttsc_ms",
               "retry_exhausted_ms")


def need(ok, context):
    if not ok:
        raise ValueError(context)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def trials(path):
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def groups(rows, key):
    out = defaultdict(list)
    for row in rows:
        out[key(row)].append(row)
    return out


def stats(values, nearest):
    xs = sorted(values)
    if not xs:
        return 0, None, None
    if nearest:
        tail = xs[(95 * len(xs) + 99) // 100 - 1]
    else:
        pos = .95 * (len(xs) - 1)
        left = math.floor(pos)
        tail = xs[left] + (xs[math.ceil(pos)] - xs[left]) * (pos - left)
    return len(xs), statistics.median(xs), tail


def status(row):
    if "status" in row:
        return row["status"]
    return "ok" if row["success"] else row.get("failure_category") or "failed"


def summaries(grouped, metrics, nearest):
    result = []
    for label, group in sorted(grouped.items()):
        good = [row for row in group if status(row) == "ok"]
        result.append({
            "condition": label, "attempts": len(group), "successes": len(good),
            "failures": len(group) - len(good), "counts": dict(Counter(map(status, group))),
            "p95_method": "nearest-rank" if nearest else "interpolated",
            **{f"{metric}_{key}": v
               for metric in metrics
               for key, v in zip(("n", "median", "p95"),
                                 stats([row[metric] for row in good
                                        if type(row.get(metric)) in (float, int)], nearest))},
        })
    return result


def csv_string(value):
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"))
    return "" if value is None else str(value)


def check_csv(path, rows):
    with path.open(newline="", encoding="utf-8") as f:
        table = csv.DictReader(f)
        need(set(table.fieldnames or ()) == set().union(*(row.keys() for row in rows)), path.name)
        def equal(actual, expected):
            if isinstance(expected, (dict, list)):
                return json.loads(actual) == expected
            return actual == csv_string(expected)
        for index, (actual, expected) in enumerate(zip(table, rows, strict=True), 1):
            need(all(equal(actual[key], expected.get(key)) for key in actual), (str(path), index))


def check_dec_success(row):
    protocol, mode = row["protocol"], row["mode"]
    if protocol.startswith("gtr-"):
        need(all(row[k] for k in ("client_adopted", "server_adopted",
                                  "matching_session_transcript_epoch")), row["cell"])
        return
    for role in ("client", "server"):
        endpoint = row[role]
        need(endpoint["ok"] and endpoint["final_sh"] == 1 and endpoint["verify_result"] == 0
             and endpoint["runtime"].startswith("OpenSSL 4.1.0 ")
             and endpoint["version_number"] == {"tls": 0x304, "dtls": 0xfefc}[protocol],
             (row["cell"], role, "version or status"))
        if mode == "full":
            valid = (not endpoint["reused"] and not endpoint["final_sh_psk"]
                     and endpoint["group"] == "MLKEM768" and endpoint["signature_code"] == 0x905
                     and endpoint["certificate_verify_messages"] == 2)
        else:
            need(mode in ("dhe", "ke"), mode)
            valid = (endpoint["reused"] and endpoint["final_sh_psk"]
                     and not endpoint["certificate_messages"]
                     and not endpoint["certificate_verify_messages"]
                     and bool(endpoint["final_sh_keyshare"]) == (mode == "dhe")
                     and (mode == "ke" or endpoint["group"] == "MLKEM768"))
        need(valid, (row["cell"], role, "authentication mode"))
        if protocol == "dtls":
            need(endpoint["mtu_set_return"] == endpoint["no_query_mtu"] == 1
                 and endpoint["max_bio_write_B"] <= 1472 and not endpoint["wire_event_overflow"]
                 and (not row["timer_150"] or 150000 in endpoint["timer_next_us"]),
                 (row["cell"], role, "DTLS settings"))


def decimal_campaign(folder):
    name = folder.name
    planned_n, main_n, preflight_n = DEC[name]
    rows, plan = trials(folder / "trials.jsonl"), read(folder / "plan.json")
    by_stage = groups(rows, lambda r: r["stage"])
    need(set(by_stage) <= {"main", "preflight", "calibration"}, name)
    preflight = by_stage.get("preflight", [])
    scheduled = [r for r in rows if r["stage"] != "preflight"]
    need(len(scheduled) == len(plan) == planned_n and len(preflight) == preflight_n, name)
    fields = ("cell", "stage", "index", "protocol", "mode", "rtt_ms", "loss_pct", "timer_150")
    def identity(row):
        return tuple(row[k] for k in fields)
    keys = Counter(map(identity, scheduled))
    need(len(keys) == planned_n and keys == Counter(map(identity, plan)), (name, "plan"))
    need(read(folder / "environment.json")["openssl_cli"].startswith("OpenSSL 4.1.0 "), name)
    check_csv(folder / "trials.csv", rows)
    metrics = DEC_METRICS
    main = by_stage["main"]
    need(len(main) == main_n, name)
    main_summary = summaries(groups(main, lambda r: r["cell"]), metrics, True)
    if name in ("paper", "gtr-udp"):
        need(len(main_summary) == {"paper": 28, "gtr-udp": 12}[name]
             and all(r["attempts"] == 100 for r in main_summary), name)
    need(read(folder / "summary-main.json") == main_summary, (name, "JSON summary"))
    check_csv(folder / "summary-main.csv", main_summary)
    for stage in ("preflight", "calibration"):
        if stage in by_stage:
            check_csv(folder / f"summary-{stage}.csv",
                      summaries(groups(by_stage[stage], lambda r: r["cell"]), metrics, True))
    all_groups = groups(rows, lambda r: (r["cell"], r["stage"]))
    original_summary = []
    for row in read(folder / "summary.json"):
        key = row["cell"], row["stage"]
        group = all_groups.pop(key)
        flat, = summaries({key: group}, metrics, True)
        expected = {field: flat[field] for field in ("attempts", "successes", "counts")}
        expected.update(cell=key[0], stage=key[1])
        for metric in metrics:
            expected[metric] = ({"median": flat[f"{metric}_median"],
                                 "p95_nearest_rank": flat[f"{metric}_p95"]}
                                if flat[f"{metric}_n"] else None)
        need(row == expected, (name, key, "runner summary"))
        original_summary.append(row)
    need(not all_groups, (name, "unaccounted runner-summary group"))
    if name == "paper":
        for stem, select in (("tcp100", lambda r: r["protocol"] != "dtls"),
                             ("dtls-default", lambda r: r["protocol"] == "dtls" and not r["timer_150"]),
                             ("dtls-timer150", lambda r: r["protocol"] == "dtls" and r["timer_150"])):
            check_csv(folder / f"{stem}.csv",
                      summaries(groups(filter(select, main), lambda r: r["cell"]), metrics, True))
    for row in rows:
        if row["status"] == "ok":
            check_dec_success(row)
    return {"scheduled": len(scheduled), "preflight": preflight_n,
            "stage_counts": {k: dict(Counter(r["status"] for r in v))
                             for k, v in sorted(by_stage.items())},
            "harness_termination_failures_among_gtr_adoption_successes":
                sum(r["status"] == "ok" and r["protocol"].startswith("gtr-")
                    and r.get("harness_termination_ok") is False for r in rows),
            "main_conditions": len(main_summary), "runner_summary_groups": len(original_summary)}


def bilateral(row):
    left, right = row["initiator"], row["responder"]
    def epoch(endpoint):
        return endpoint.get("converged_epoch", endpoint.get("epochs", {}).get("converged"))
    return (all(r.get("ok") and r.get("adopted") for r in (left, right))
            and row.get("bilateral_equality", {}).get("session_matches") is True
            and row.get("bilateral_equality", {}).get("transcript_matches") is True
            and epoch(left) is not None and epoch(left) == epoch(right))


def november_campaign(folder):
    name = folder.name
    attempted, condition_count = NOV[name]
    rows = trials(folder / "trials.jsonl")
    def label(row):
        return row.get("condition", {}).get("id", name)
    counts = Counter(map(label, rows))
    need(len(rows) == len({(label(r), r["trial"]) for r in rows}) == attempted
         and len(counts) == condition_count, (name, "trial IDs"))
    if condition_count > 1:
        need(set(counts.values()) == {100}, name)
    manifest = read(folder / "manifest.json")
    need(manifest["openssl"].startswith("OpenSSL 4.0.2 "), name)
    if "conditions" in manifest:
        need(counts == Counter({r["id"]: r["repetitions"] for r in manifest["conditions"]}),
             (name, "manifest denominators"))
    copied_summary = summaries(groups(rows, label), NOV_METRICS, False)
    need(read(folder / "summary.json") == copied_summary, (name, "JSON summary"))
    check_csv(folder / "summary.csv", copied_summary)
    check_csv(folder / "trials.csv", rows)
    for row in rows:
        if not row["success"]:
            continue
        if name in ("ack-blackout", "udp", "gtr-rtt"):
            valid = bilateral(row)
        elif name == "fresh-pq-tls":
            valid = row["client_exit_code"] == row["server_exit_code"] == 0
        elif name == "ack-expiry":
            valid = (row["responder_commit_count"] == 1 and not row["pending_candidate_after_expiry"]
                     and not row["completion_record_after_expiry"] and row["delayed_ack_authentic"]
                     and not row["delayed_ack_promoted"] and row["r2_required"])
        elif name == "m4-loss":
            failed = row["failed_attempt"]
            valid = (row["all_m4_attempts_lost"]
                     and not row["failed_phase_protocol_success"]
                     and all(failed[role]["adopted"] is False for role in ("initiator", "responder"))
                     and bool(failed["blackout_start_monotonic_ns"])
                     and failed["actual_blackout_ms"] >= 700
                     and row["recovery_phase_protocol_success"] and bilateral(row["recovery_attempt"]))
        need(valid, (name, row["trial"], "success evidence"))
    return {"attempted": attempted, "successes": sum(r["success"] for r in rows),
            "conditions": condition_count}


def verify(root):
    return {
        "december": {name: decimal_campaign(root / "december" / name) for name in DEC},
        "november": {name: november_campaign(root / "november" / name) for name in NOV},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results_dir", type=Path, nargs="?", default=Path(__file__).resolve().parent)
    print(json.dumps(verify(parser.parse_args().results_dir), indent=2, sort_keys=True))
