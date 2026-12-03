# GT-R artifact v2 — 2026-12-02

This archive supplements the previously public GT-R artifact with data for
the later experiments. It lets readers recalculate reported numbers from
released observations. It does not re-run the experiments on hardware.

## Quick start

From the extracted archive directory, with Python 3.10 or newer:

    shasum -a 256 -c SHA256SUMS.txt
    python3 reproduce.py --report checks-recomputed.csv

On systems without shasum, use a SHA-256 checker such as sha256sum -c.
No network, administrator privileges, third-party Python packages, keys, or
TPM are needed for this replay. A numerical mismatch makes the script exit
nonzero.

## What is included

- **Windows/WSL2, November 23 (§§6.3–6.4):** trial-level TCP and UDP measurements,
  fresh PQ-TLS (not re-use), recovery/blackout outcomes, logical-time ACK expiry,
  firmware-TPM timings and boundary flags, and a two-process loopback timing
  sample. Endpoint adoption totals are recorded result metadata.
- **Raspberry Pi 5, November 27 (§§6.3, 6.6):** trial-level matched software and
  SPI-TPM times (aligned by pair), NV command timings, loopback, and ext4
  file-write tests. Checkpoint outcomes are released as recorded flags and
  counter values, not actual checkpoint records. OS reboot and physical
  power removal are distinct conditions. For the latter, the operator
  unplugged power for about 10 s after a clean shutdown. This is not a
  sudden power-failure experiment or full GT-R restoration of TPM-sealed state.
  OpenSSL primitive timings are the reported statistics across three batch
  medians/p95 values, not a pooled quantile over 3,000 calls. Energy is
  recalculated from recorded batch-level power estimates, not from a fresh
  PMIC trace integration: the primitive idle baseline is the mean of the two
  bracketing idle windows, and the full prototype uses its paired idle
  window. Neither estimate includes whole-board or SPI-TPM energy.
- **AURIX TC275, November 27 (§6.6):** 9,000 operation-level timing/cycle/stack
  observations, with time from a 100-MHz timer. Firmware footprint is recorded
  inspection metadata; the 6,440-B RAM number uses the physical-memory map.
  These are operation benchmarks, not GT-R handshake timings or energy.
- **TLS/DTLS, December 1 (§6.5):** 4 corrected TCP conditions at configured
  100-ms RTT, 18 default-timer DTLS conditions with explicit link MTU, and 6
  separate 150-ms initial-timer sensitivity conditions. The same section's
  GT-R UDP and selective results are from the original December batch; its
  older DTLS latency rows are not mixed with the corrected comparisons.
  ClientHello and MTU diagnostics contain lengths and flags only. The
  5,712-B ticket identity length is not a ticket or certificate disclosure.
  In the corrected TCP comparison, GT-R ends at verified ACK_R;
  comparison_post_connect excludes connection setup and persist_ms measures
  the file write separately. For UDP, successful attempts contribute to
  latency statistics; failed attempts still contribute to the denominator.
- **Controlled comparison (§6.5):** the recalibrated GT-R row is replayed
  deterministically from the November WSL2 endpoint-local 10-ms measurements:
  subtract 40 ms, use the six-flight approximate serialization profile on a
  10-Mbit/s link and the original seeds and retry rules. Reference profile
  sample positions preserve the random sequence for the GT-R calculation;
  this replay does not re-estimate the three reference CPU profiles. The
  unchanged reference tables and original code are in the public v1 archive.
- **Communication (§6.2):** modeled and prototype per-flight byte accounting,
  cross-checked against the aggregate per-trial GT-R application byte counts.
- **Symbolic models (§5.2):** two original Tamarin models, recorded results, and
  commands in tamarin/README.md. Read that file for proof scope. These models
  are separate and do not establish a composed proof.

## Data format and scope

Each file in data/ contains condition, ordinal, metric, and value. Ordinals
are local to each condition; the software/SPI ordinals preserve the original
pairing. A missing metric has no observation (do not treat it as zero).
Values are numeric; success flags use 1 and 0. Timing suffixes indicate units.
Checks distinguish interpolated p95 (Windows/WSL2, Pi loopback and modeled
comparison) and nearest-rank p95 (Pi TPM, TC275 and December TLS/DTLS). Expected
values are the manuscript's displayed precision, except the all-cell December
checks, which retain the shipped summary precision. A half-last-digit
tolerance accommodates displayed rounding.

The new supplement does not ship raw network captures, credentials, tickets,
key logs, state records, SDK/debugger binaries, or a runnable installation
of the new hardware and network harnesses. Board setup and independent
measurement collection are outside the scope of the numeric replay.

## Previously public baseline

The original [public ZIP](https://github.com/smbyun5402/gtr-artifact/tree/3a26363cb0c52858e40c65eed28acdcec7d216e0)
remains a separate download for its documents, code, and earlier data. Its
Git blob is 032e3421d5997eeec7f06e80268ac255f10516e1 and its SHA-256 is
81308d003ec888319b466d7a4c4dd1880596647b0901d91b63794982a2f549a5.
The quick-start replay does not require that ZIP and does not repeat all v1
experiments. This archive does not select a new project-wide license. See
the v1 rights and dependency notices for the older material.
