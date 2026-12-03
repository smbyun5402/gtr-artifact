# November GT-R network and fresh PQ-TLS campaigns

These experiment drivers are from the November paper refresh. The wrapper
removes author-specific paths. The two namespace controllers now refuse
collisions and only remove namespaces successfully created in that process.
Use a dedicated Linux VM or WSL2 distribution with iproute2/netem and its
standard tools, OpenSSL 4.0.2 and Python. Run as an ordinary user with
authorized sudo in that isolated VM. Do not run on a shared or production
host. The runner needs noninteractive sudo during the experiment. Keep
outputs private: the original scripts retain enrollment fixtures locally.

    bash run_campaign.sh /absolute/openssl-4.0.2 /new/path/november

This covers the full-M4-loss recovery, 0.75 second ACK blackout, logical
ACK expiry, raw/selective UDP loss sweep, GT-R RTT sweep and fresh PQ-TLS
RTT sweep. The latter uses full handshakes; it is not the December TLS
resumption baseline.

The ACK expiry test alone requires no Linux namespaces. To run it in a
fresh private directory with OPENSSL set, use:

    python3 -B 02_network_emulation/scripts/run_ack_expiry_experiment.py --repetitions 1000 --retention-ms 5000 --retry-waits-ms 250,500,1000,2000 --output /new/private/logical-expiry

The 3,750 ms reported by that test is logical time, not hardware timing.
A separate WSL2 batch of the six profiles is recorded in [the separate WSL2 rerun](../reproduction/2026-12-02-wsl2/README.md). The local root-only controller exception used for that batch is described there and does not alter this wrapper.
