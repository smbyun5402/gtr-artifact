# Raspberry Pi 5: OpenSSL primitives, loopback, storage, and core-rail energy

These are the recorded OpenSSL 4.0.2 campaign sources. Use a dedicated
64-bit Raspberry Pi 5 with Linux, an ext4 workspace, a C build toolchain,
Python, vcgencmd and the performance/affinity tools used by the script.
The required OpenSSL 4.0.2 headers, binary, and shared libraries must be
installed in a separate prefix obtained from the official release. The
4.1.0 TLS/DTLS build is not the paper's Pi measurement environment.

Make a private working copy of this folder, then run:

    bash run_campaign.sh /absolute/path/to/openssl-4.0.2

It refuses an existing results directory. It checks an eight-tick test
vector against the Python code, runs the native operation timings, memory
and epoch-key schedule measurements, then runs TCP loopback and ext4
storage, and samples the CPU core rail for the two energy experiments.
Use the same governor/core setting described in the paper; inspect
environment output and note thermal throttling. Do not change other lab
users' settings. The two energy results are not whole-board power or
energy for the SPI TPM. Treat non-Pi, non-ext4, or alternate OpenSSL runs
as functionality checks rather than paper measurements.

These as-run drivers create disposable keys and may emit detailed local
endpoint results. Keep the full raw run directory private. Share only
reviewed numeric results or aggregates. The packaged recorded observations
are already sanitized. The simulation/network provisioner under
02_network_emulation is an import dependency, not the launch command.
The independent SPI TPM experiment and power checks are in pi5-tpm/.
