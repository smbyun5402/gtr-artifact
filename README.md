# GT-R research artifact

**GT-R: Verifier-Less Re-Authentication and State Reconciliation for DDIL Networks** (Internet of Things submission).

This single archive separates original measurements, runnable experiments,
and formal models. Start with the short software checks. It is not an
assertion that every hardware experiment has been rerun.

    shasum -a 256 -c SHA256SUMS.txt
    python3 -B results-replay/reproduce.py
    python3 -B reproduction/2026-12-02-wsl2/verify.py
    python3 -B tc275/verify_project.py

Use Python 3.10 or later for the added WSL2 audit.

## Experiment index

| Experiment | Start here | Verification completed for this archive |
| --- | --- | --- |
| December GT-R/TLS/DTLS (§6.5) | [network/README.md](network/README.md) | 22/22 actual unshaped loopback attempts across 11 conditions, covering GT-R TCP/UDP/selective and full/resumed TLS/DTLS; all three GT-R transports reached bilateral adoption with matching session, transcript and epoch. The 3,040-attempt corrected follow-up schedule matches the recorded plan. An additional Windows-hosted WSL2 rerun, including the shaped cells, is deposited and independently audited under [reproduction/2026-12-02-wsl2/](reproduction/2026-12-02-wsl2/README.md). |
| November WSL2 results (§§6.3–6.4) | [november-wsl/README.md](november-wsl/README.md) | 1,000/1,000 logical ACK-expiry attempts repeated; a separate Windows-hosted WSL2 run covering M4 loss/ACK blackout and RTT/loss sweeps is included under [reproduction/2026-12-02-wsl2/](reproduction/2026-12-02-wsl2/README.md). |
| Windows firmware TPM (§6.3) | [windows-tpm/README.md](windows-tpm/README.md) | Buildable-in-principle source and lab instructions; Windows toolchain/physical TPM rerun not verified here. |
| Pi 5 primitives, TCP, ext4 and core rail (§6.6) | [pi5/README.md](pi5/README.md) | Native primitive smoke and both TCP loopback profiles passed on Mac with OpenSSL 4.1.0. These do not measure Pi performance. The original Pi campaign uses OpenSSL 4.0.2; its Pi power and ext4 results were not repeated here. |
| Pi 5 SPI TPM and restart (§6.3) | [pi5-tpm/README.md](pi5-tpm/README.md) | Board-gated source and procedure; physical TPM timing, OS reboot and clean-shutdown/unplug experiment not repeated here. |
| TC275 ML-KEM (§6.6) | [tc275/README.md](tc275/README.md) | 9,000 recorded measurements are checked by the results replay. The recovered ADS measurement source and project settings are checked against the as-run manifest. The SDK, toolchain and three vendor files are excluded. The firmware was not rebuilt or rerun. |
| Symbolic verification (§5.2) | [tamarin/README.md](tamarin/README.md) | 5/5 core lemmas and 9/9 adoption lemmas reverified on Tamarin 1.12.0 and Maude 3.5.1; no composition proof. |
| Earlier policy simulations | [simulation/README.md](simulation/README.md) | Four abstract decision-guard tests repeated. Full historical sweeps not repeated. |
| Recorded numbers and controlled GT-R comparison row | [results-replay/README.md](results-replay/README.md) | 465/465 checks passed across 61,175 recorded numeric observations. The recalibrated GT-R model row is deterministic; the other reconstructed reference CPU profiles are not measured again. |

## Running and publishing

- The loopback and results-replay checks are independent of the hardware
  campaigns. Use the specified software version and platform to compare
  measurements. Do not label a smoke test as a replication of latency or
  energy on another machine.
- Run experiments that require root, physical NV writes, a reboot or
  firmware flashing only on dedicated and authorized lab equipment.
  The archive does not automate platform changes or require online services
  to check its recorded observations.
- No nested older ZIP, Fig. 6 generation script, manuscript artwork, private
  keys, TLS tickets, raw packets, original checkpoints, or third-party
  executables/SDKs are included. Source and test dependencies are listed
  by experiment. This package does not establish a project-wide reuse license.
- See [rights and third-party material](RIGHTS.md), [citation metadata](CITATION.cff),
  and [export changes](verification/REDACTIONS.md).

The review smoke summaries are in the verification/ directory. These are
outputs of the new local runs, not inputs to the experimental scripts.
