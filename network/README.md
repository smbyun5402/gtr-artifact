# GT-R §6.5: runnable GT-R / TLS 1.3 / DTLS 1.3 comparison

This review package creates **new measurements** by compiling and running
the final OpenSSL peer programs from the December follow-up. It is separate
from the public historical ZIP and the v2 recorded-data replay. Neither ZIP
is an input to this harness. Start with the short loopback verification.

## Requirements

- Python 3.9 or later, a C compiler/toolchain, and an OpenSSL **4.1.0**
  installation with development headers and shared libraries. This is the
  version used in the paper, not a version recommendation for deployment.
- macOS or Linux for the unprivileged loopback verification.
- For shaped runs, use a disposable Linux VM or WSL2 distribution as root,
  with veth/network namespace support, iproute2 (ip and tc), sysctl, and a
  kernel with sch_netem. Do not use a shared or production host. The runner
  creates and tears down three uniquely named namespaces and two veth pairs.
  It does not enable forwarding or apply a qdisc on the host's interfaces.
  A host without the required capabilities, including typical
  unprivileged containers, cannot execute these profiles.

If no suitable OpenSSL is installed, download the official tarball (not the
automatically generated “Source code” archive) and build a local prefix.
This requires Perl, make, a compiler toolchain, and tar. The build script
refuses an existing prefix, verifies the published SHA-256, and leaves the
system libraries in place. Fetching and building third-party software is
separate from running the experiment.

    curl -fL -o openssl-4.1.0.tar.gz \
      https://github.com/openssl/openssl/releases/download/openssl-4.1.0/openssl-4.1.0.tar.gz
    sh build-openssl.sh openssl-4.1.0.tar.gz "$PWD/openssl-4.1.0-local"

Set FULL_OPENSSL_TESTS=1 if you also want the upstream test suite during
the build. OpenSSL's [4.1.0 release announcement](https://github.com/openssl/openssl/releases/tag/openssl-4.1.0)
documents known DTLS issues. This is an isolated research benchmark for the
pinned version. An alert alone is not evidence of a specific OpenSSL issue.

## Run from the extracted directory

    PREFIX="$PWD/openssl-4.1.0-local"
    python3 -B -m unittest -v test_runner
    python3 -B run.py --profile smoke --openssl-prefix "$PREFIX" --out smoke-results

The smoke profile runs TLS and DTLS full, PSK+ML-KEM, and PSK-only at zero
injected delay/loss, plus two DTLS resumption checks with a 150 ms initial
timer and three GT-R R1 transports (TCP, UDP, and selective UDP). It uses
127.0.0.1 and needs no administrator privileges. For an
existing 4.1.0 installation, substitute its absolute path for PREFIX.

In a disposable Linux VM or WSL2 distribution, verify shaping before
starting the full schedule:

    sudo python3 -B run.py --profile netem-quick --openssl-prefix "$PREFIX" --out netem-results
    sudo python3 -B run.py --profile paper --openssl-prefix "$PREFIX" --out paper-results
    sudo python3 -B run.py --profile gtr-udp --openssl-prefix "$PREFIX" --out gtr-udp-results

The short shaped run checks 100 ms RTT at zero injected loss and exercises
two 20% DTLS cells. One attempt per cell does not estimate a success rate.
The corrected comparison generates 28 conditions: 4 TCP cells (GT-R and
three TLS modes) at 100 ms RTT and zero loss; 18 default-timer DTLS cells at 100 ms RTT and
0/5/10/20/30/40% loss; and 6 DTLS resumption sensitivity cells at 10/20/40%
loss with a 150 ms initial timer. Each condition has 100 measurement attempts;
each DTLS condition has 10 additional calibration attempts. There are 11
separate unshaped preflight attempts before the shaped schedule. If a
preflight mode does not pass, no shaped results are reported. Ticket
preparation is unshaped, uses the same server context, and is outside the
measurement window. No 0-RTT data is sent.

    python3 -B run.py --profile paper --plan-only --out schedule

The paper run is long: 3,040 scheduled attempts plus preflight, with up to
20 s allowed per measured handshake and separate ticket preparation. To
inspect the pipeline first, use netem-quick or reduce the counts via
--trials and --calibration. Reduced counts are not the paper experiment.
Use a new output directory each time.
The separate gtr-udp profile runs 1,200 main attempts for the independent
December GT-R UDP comparison (raw and selective, 100 attempts per each of
six loss rates, RTT 100 ms). It repeats its settings, not any original
packet-loss realization. It is not the separate November UDP sweep.

## Outputs and success criteria

- plan.json is the schedule; environment.json records the Python, machine,
  and OpenSSL versions, the original source hash, and test certificate sizes.
- trials.jsonl contains newly observed per-attempt metadata: TLS/DTLS version,
  final ServerHello mode, bilateral PSK reuse, group and signature code,
  latencies, application-independent wire-byte accounting, and failure labels.
- summary.json keeps the original attempt denominator, while median and
  nearest-rank p95 use successful attempts only. Preflight and calibration
  are separate from the main results. Fallback to a full handshake counts
  as failed resumption.

The full mode requires bilateral certificate verification and ML-DSA-65
CertificateVerify with ML-KEM-768. Resumption requires reuse at both ends
and PSK selection in the final ServerHello, with ML-KEM-768 key share in
psk_dhe_ke and without key share in psk_ke. DTLS uses the explicit 1,500-byte
link MTU, disables querying it automatically, and checks the BIO datagram
length limit. The 150 ms sensitivity run checks that both peers chose that
initial timer. DTLS timer values are set using the [OpenSSL callback](https://docs.openssl.org/4.1/man3/DTLS_set_timer_cb/).
The original independent packet-capture/MTU diagnostics and ClientHello
ticket-contents diagnostics are not part of this package.

TLS/DTLS latency includes native processing and ends when both peers have
completed. For GT-R it ends at initiator ACK_R verification, with mutual
adoption and matching session, transcript, and epoch required for success.
The GT-R state-file write duration is reported separately from that
latency. TCP also reports the interval after connect.
Byte counts cover the measured window, excluding TCP/UDP/IP headers.
The paper's exact latencies and loss percentages are not assertions for
another computer, kernel, or random loss realization. No network addresses
outside the isolated testbed are accepted by the Python runner.

## Scope and provenance

The included tls_peer.c is byte-identical to the final follow-up peer
(SHA-256 afc04c6607c9d92e70ebfc7a11293a7bab3cf41117497fc4d1e2656392e41456).
The controller and local build script replace the original fixed-path
wrappers. The paper profile preserves the order of the 3,040 recorded
December follow-up attempts. The older full RTT sweep and the November
network experiments are separate from this profile. This runner does not
re-run Pi/TPM, TC275, or Tamarin experiments.

Trial-only ML-DSA keys, session tickets, and detailed endpoint logs are
confined to a private temporary directory during execution. Only allowlisted
observations and summaries are persisted. No certificates, keys, raw packet
captures, private state, binaries, or third-party libraries are shipped.
The package does not grant a new project-wide license. Retain OpenSSL's
upstream license notices for that separate dependency.
