#!/usr/bin/env bash
# Run all Raspberry Pi campaigns against one explicitly isolated runtime.
set -euo pipefail
umask 077
here=$(cd "$(dirname -- "$0")" && pwd)
prefix=${1:?isolated OpenSSL prefix required}
results="$here/results"
mkdir -- "$results"
export OPENSSL="$prefix/bin/openssl" OPENSSL_CONF=/dev/null PYTHONDONTWRITEBYTECODE=1
export LD_LIBRARY_PATH="$prefix/lib"
version=$("$OPENSSL" version)
[[ "$version" == 'OpenSSL 4.0.2 '* ]]

capture_env() {
    date -Is
    uname -smr
    tr -d '\000' </proc/device-tree/model; printf '\n'
    grep '^PRETTY_NAME=' /etc/os-release
    python3 --version
    "$OPENSSL" version
    env -u LD_LIBRARY_PATH /usr/bin/openssl version
    findmnt -n -T "$here" -o SOURCE,FSTYPE
    cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
    vcgencmd measure_temp; vcgencmd get_throttled; vcgencmd measure_clock arm
}

capture_env > "$results/environment.txt"
env -u LD_LIBRARY_PATH /usr/bin/openssl version > "$results/system-openssl.txt"
"$OPENSSL" list -kem-algorithms > "$results/kem-algorithms.txt"
grep -q ML-KEM-768 "$results/kem-algorithms.txt"
"$OPENSSL" list -signature-algorithms > "$results/signature-algorithms.txt"
grep -q ML-DSA-65 "$results/signature-algorithms.txt"

printf 'Building the native benchmark with OpenSSL 4.0.2\n'
make -C "$here/pi_kit" OPENSSL_PREFIX="$prefix" > "$results/native-build.txt"
bench="$here/pi_kit/gtr_pi_bench"
ldd "$bench" > "$results/native-linkage.txt"
grep -Fq "$prefix/lib/libcrypto.so.4" "$results/native-linkage.txt"

export TMPDIR="$here"
PYTHONPATH="$here/02_network_emulation/scripts" python3 -B -c 'from reauth_demo import chain_fast_forward; print(chain_fast_forward(bytes(range(32)), 0, 8)[0].hex())' > "$results/tick-python.txt"
"$bench" tick-vector > "$results/tick-c.txt"
cmp "$results/tick-c.txt" "$results/tick-python.txt"

thermal() {
    vcgencmd measure_temp
    vcgencmd get_throttled
    vcgencmd measure_clock arm
}

printf 'Repeating native timing, memory, and the 256-key FS-KEM schedule\n'
"$bench" micro 10 2 > "$results/native-smoke.json"
for i in 1 2 3; do
    thermal > "$results/micro_${i}_before.txt"
    taskset -c 3 "$bench" micro 1000 100 > "$results/micro_${i}.json"
    thermal > "$results/micro_${i}_after.txt"
done
python3 -B -c 'import json,subprocess,resource,sys; subprocess.run([sys.argv[1],"micro","100","10"], stdout=subprocess.DEVNULL,check=True); print(json.dumps(dict(method="RUSAGE_CHILDREN on Linux; one completed C benchmark subprocess",max_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)))' "$bench" > "$results/micro_rss.json"
scratch="$here/private-schedule-keys"
cleanup_schedule() {
    if [[ -d "$scratch" && ! -L "$scratch" ]]; then
        rm -f -- "$scratch/fskem_sk_expanded.bin" "$scratch/fskem_pk.bin" "$scratch/fskem_sk_seed.bin"
        rmdir -- "$scratch"
    fi
}
trap cleanup_schedule EXIT
"$bench" schedule 256 "$scratch" > "$results/schedule.json"
wc -c "$scratch"/*.bin | sed "s|$scratch/||" > "$results/schedule_sizes.txt"
cleanup_schedule
trap - EXIT
printf 'Repeating the throughput-based ML-KEM reference benchmark\n'
for i in 1 2 3 4 5; do
    printf 'RUN %s\n' "$i"
    "$OPENSSL" speed -kem-algorithms -elapsed -mr -seconds 3 ML-KEM-768
done > "$results/mlkem-speed-raw.txt" 2>&1

printf 'Repeating original loopback, memory, and adoption on tmpfs\n'
TMPDIR=/tmp python3 -B "$here/pi_loopback.py" --out "$results/loopback" --runs 100 --warmup 5
printf 'Repeating final-state storage comparison on ext4\n'
python3 -B "$here/pi_kit/measure_supplement.py" storage --out "$results/storage" --n 100
printf 'Repeating same-host handshake core-rail energy on ext4\n'
python3 -B "$here/pi_kit/measure_supplement.py" energy --out "$results/handshake-energy" --seconds 30 --reps 3
printf 'Measuring native primitive core-rail energy (three 30-s trials per workload)\n'
set +e
python3 -B "$here/pi_kit/measure_primitive_energy.py" --out "$results/primitive-energy" --benchmark "$bench" --seconds 30 --reps 3
primitive_rc=$?
set -e
printf '%s\n' "$primitive_rc" > "$results/primitive-energy-exit-status.txt"
capture_env > "$results/environment-after.txt"
[[ "$primitive_rc" == 0 ]] || test -f "$results/primitive-energy/primitive_energy_summary.json"
test ! -e "$scratch"
printf 'All measurements finished; SSH is not closed by this script.\n'
