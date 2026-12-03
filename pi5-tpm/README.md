# Raspberry Pi 5: SPI TPM counters, protected adoption, and restart checks

The scripts are the original, board-gated campaign. The matched runner
uses the Windows-package GT-R workers but replaces the counter helper with
a local IPC broker using Linux ESAPI for hardware. The trial interval
includes matching authenticated state writes. The only intended treatment
difference is the counter backend. The checkpoint test is not full
implementation restart with TPM-sealed state.

Use a dedicated 64-bit Pi 5 with the SLB9672, a configured SPI TPM driver
and /dev/tpmrm0, Debian tpm2-tools/TSS2 ESAPI libs, an ext4 directory,
and OpenSSL 4.0.2. Before any writes, read the NV handle inventory and
device capabilities independently. These scripts intentionally refuse other
factory handle sets, initialized values, model identifiers, or authorization
settings. Do not suppress their gates. On a different hardware fixture,
port and validate the counter setup first rather than reusing unrelated IDs.

Start with a zero-TPM-write software check as the ordinary Pi bench user,
from the archive root:

    export OPENSSL=/absolute/path/to/openssl-4.0.2/bin/openssl
    export OPENSSL_CONF=/dev/null GTR_CRYPTO_BACKEND=openssl-cli
    export LD_LIBRARY_PATH=/absolute/path/to/openssl-4.0.2/lib
    python3 -B pi5-tpm/pi_tpm_campaign.py --source windows-tpm/impl/testbed --results /new/ext4/software-check --verify-only

The as-run NV timing stage assumes a separately authorized, newly created
owner NV counter 0x01804752 (8 bytes, ownerread/ownerwrite/counter), which
must have read back 1 after the one-increment smoke test. No benchmark
script allocates this initial fixture. If the counter does not exist or
was already used, the lab operator must prepare a matching dedicated
fixture before running the following. The audit without --measure
makes no NV changes; never use it as authorization to run a write test:

    sudo /usr/bin/python3 -B pi5-tpm/nv_stage2.py
    sudo /usr/bin/python3 -B pi5-tpm/nv_stage2.py --measure

The measurement is 150 increments and 100 reads; the next stage requires
the original ending value 151. Generate a disposable local token with
`python3 -c 'import secrets; print(secrets.token_hex(16))'`. In one
terminal launch the broker as sudo from the bench account:

    sudo /usr/bin/python3 -B pi5-tpm/counter_broker.py prepare TOKEN

In another terminal, setting the same OpenSSL environment while remaining
the ordinary user:

    python3 -B pi5-tpm/pi_tpm_campaign.py --source windows-tpm/impl/testbed --results /new/ext4/matched --checkpoints /new/ext4/private-checkpoints --hardware-token TOKEN
    python3 -B pi5-tpm/checkpoint_checks.py before-power --token TOKEN --checkpoints /new/ext4/private-checkpoints --out /new/ext4/matched

Use matching paths, valid existing parents and a fresh private fixture.
Stage 3 uses 107 TPM increments including initialization; the deliberate
worker-exit fixture adds one. Do not retry a partial run without auditing
the same indices. Following a separately authorized OS reboot, reapply
only the approved temporary TPM overlay as needed and run the broker
again in read-only resume mode. Run checkpoint_checks.py after-power
with the same checkpoint directory and output directory. For
the separate clean-shutdown/unplug experiment repeat with phase
after-unplug and --operator-confirmed-unplug; the script creates
after-power-off.json in that directory. Do not reboot or power-cycle a shared machine without its
operator; the reported historical power-off was a clean shutdown
followed by roughly ten seconds unplugged, not a sudden crash.

Use verify_results.py on the completed local result directory. Keep
checkpoint images, fixture key, logs and credentials private. Cleanup
should be performed by the lab operator only after all evidence has been
saved, limited to the exact owned fixture indices; never clear the TPM.
The hardware and post-restart runs were not re-executed on the Mac.
