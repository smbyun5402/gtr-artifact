#!/usr/bin/env bash
# November profiles; run only in a disposable WSL2 distribution/Linux VM.
set -euo pipefail
umask 077
if [[ "$#" != 2 || "$(uname -s)" != Linux || "$EUID" == 0 ]]; then
    echo "Usage (ordinary user inside the test VM): bash run_campaign.sh OPENSSL_4_0_2_PREFIX NEW_RESULTS_DIR" >&2
    exit 2
fi
prefix=$(cd "$1" && pwd -P)
out=$(cd "$(dirname "$2")" && pwd -P)/$(basename "$2")
here=$(cd "$(dirname "$0")" && pwd -P)
export OPENSSL="$prefix/bin/openssl" LD_LIBRARY_PATH="$prefix/lib64:$prefix/lib" OPENSSL_CONF=/dev/null
unset SSLKEYLOGFILE
[[ "$("$OPENSSL" version)" == 'OpenSSL 4.0.2 '* ]]
command -v ip >/dev/null
command -v tc >/dev/null
sudo -n true
safe_names() {
    names=$(ip netns list)
    links=$(ip -o link show)
    if awk '$1 ~ /^gtr_(eval_[irj]|cmp_[irjv])$/ {found=1} END {exit !found}' <<<"$names" ||
       awk '$2 ~ /^(vi0|vri0|vj0|vrj0|ci0|cri0|cj0|crj0|cv0|crv0)(:|@)/ {found=1} END {exit !found}' <<<"$links"; then
        echo "A test namespace or link already exists. Nothing was removed." >&2
        exit 1
    fi
}
safe_names
mkdir -- "$out"
scripts="$here/02_network_emulation/scripts"
run() {
    local label=$1 file=$2
    shift 2
    safe_names
    python3 -B "$scripts/$file" "$@" --output "$out/$label"
    safe_names
}
run m4-loss run_m4_loss_recovery_experiment.py --rtt-ms 10 --repetitions 100
run ack-blackout run_blackout_experiment.py --rtt-ms 100 --durations 0.75 --triggers before_ack_r --repetitions 100 --no-pcap
run ack-expiry run_ack_expiry_experiment.py --repetitions 1000 --retention-ms 5000 --retry-waits-ms 250,500,1000,2000
run udp run_udp_experiment.py --rtt-ms 100 --losses 0,5,10,20,30,40 --modes raw,selective-fragment --fragment-bytes 900 --max-retries 5 --repetitions 100
run gtr-rtt run_netns_experiment.py --suite rtt --repetitions 100 --no-pcap
run fresh-pq-tls run_pq_tls_peer_baseline.py --repetitions 100
