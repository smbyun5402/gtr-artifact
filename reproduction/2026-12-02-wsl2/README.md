# Separate WSL2 reruns, 2–3 December 2026

These are separate follow-up runs; they do not replace the original
paper data in `results-replay/`. The JSONL files contain sanitized
per-attempt observations. CSV exports, plans, summaries, and environment
records are included. Outcome and timing differences were retained,
not merged or averaged with the paper data. For example, at 40% loss,
default-timer DTLS PSK-only completed 81/100 attempts in this rerun
versus 73/100 in the paper. Session and transcript equality are
Boolean evidence; no key, transcript or candidate digest is included.
To regenerate the experiment rather than just
check the observations, use the maintained source and instructions in
[`network/`](../../network/README.md) and
[`november-wsl/`](../../november-wsl/README.md).

From the archive root:

    python3 -B reproduction/2026-12-02-wsl2/verify.py

The checker reconciles planned attempts (where a plan exists), validates
the recorded success conditions, and recomputes count, median, and p95.
Failures remain in attempt denominators and are omitted from the latency
summaries. December p95 is nearest rank; November p95 is linearly
interpolated. The checker audits the deposited observations; it does not
rerun the network stack or independently observe packets.

| Batch | Main outcome | Separate checks |
| --- | --- | --- |
| December paper | 2,604/2,800 successes across 28 cells | 240 DTLS calibration attempts and 11 preflight attempts; the 150-ms initial timer is a separate sensitivity profile, not the default |
| December GT-R UDP | 1,011/1,200 bilateral adoptions across 12 cells | 11 preflight attempts; one adoption succeeded even though the harness did not collect a clean termination |
| December software checks | 33/33 loopback and 13/13 shaped quick trials | 11 additional quick preflight attempts |
| November | Six profiles with 3,600 total trial records | M4 loss has 100 paired trials (each with an intentional failed phase and a fresh reconnect); the 1,000 ACK-expiry trials use logical time |

The December GT-R endpoint is verified ACK_R, with state-write time
separate. November GT-R RTT measures a different interval (controller
start to bilateral adoption); its fresh PQ-TLS endpoint extends to the
protected HTTP response and process completion. At 20% loss, the December
raw/selective UDP results were 72/100 and 100/100; November yielded
73/100 and 100/100. The runs are not pooled.

The December runs used OpenSSL 4.1.0 and verified DTLS MTU at the BIO
boundary; no new independent packet capture is included. The November
runs used OpenSSL 4.0.2. In the originating root-only WSL2 environment,
an approved local copy relaxed only the controller's effective-UID
guard. The archive keeps the ordinary-user wrapper unchanged. The
local exception, raw logs, and private runtime materials are not included.
