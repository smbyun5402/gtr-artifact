#!/usr/bin/env python3
"""Time the already-created GT-R test NV counter; by default, audit only."""

import argparse
import ctypes as ct
import json
import math
import platform
import re
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


INDEX = 0x01804752
ORIGINAL = {0x01C00002, 0x01C0000A, 0x01C00016}
ATTRIBUTES = 0x20020012  # owner write/read, NV counter, written
START_VALUE = 1  # known value from the one-increment smoke test
INCREMENTS, READS, SPACING_SECONDS = 150, 100, 1.0
DEVICE = "device:/dev/tpmrm0"
LIBDIR = Path("/usr/lib/aarch64-linux-gnu")
OWNER, PASSWORD, NONE = 0x101, 0x0FF, 0xFFF


def record(event, **data):
    print(json.dumps({"event": event, **data}, sort_keys=True), flush=True)


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def command(tool, *args):
    return subprocess.run(
        [f"/usr/bin/{tool}", *args], capture_output=True, text=True,
        check=True, timeout=15,
    ).stdout


def capability(name):
    return command("tpm2_getcap", "-T", DEVICE, name)


def handles(name):
    result = capability(name)
    values = set()
    for line in result.splitlines():
        if line.strip():
            match = re.fullmatch(r"\s*-\s+(0x[0-9A-Fa-f]+)\s*", line)
            require(match is not None, f"Unexpected output for {name}: {line}")
            values.add(int(match.group(1), 16))
    return values


def verify_public(output):
    match = re.search(
        r"^\s{2}attributes:\s*\n[ \t]+friendly:[^\n]*\n"
        r"[ \t]+value:[ \t]+(0x[0-9a-f]+)[ \t]*$", output, re.I | re.M,
    )
    require(match is not None and int(match.group(1), 16) == ATTRIBUTES,
            "Unexpected public attributes on the test counter")
    require(re.search(r"^  size: +8[ \t]*$", output, re.M) is not None,
            "The test counter does not report an eight-byte payload")


def audit():
    require(platform.machine() == "aarch64", "Expected an aarch64 Raspberry Pi")
    board = Path("/sys/firmware/devicetree/base/model").read_bytes().rstrip(b"\x00").decode()
    require("Raspberry Pi 5" in board, "Expected a Raspberry Pi 5")
    fixed = capability("properties-fixed")
    for name, val in (("MANUFACTURER", "IFX"), ("VENDOR_STRING_1", "SLB9"), ("VENDOR_STRING_2", "672")):
        require(re.search(rf'^TPM2_PT_{name}:\s*\n[ \t]+raw:[^\n]+\n[ \t]+value: "{val}"$',
                          fixed, re.M) is not None, f"Unexpected TPM property: {name}")
    variables = capability("properties-variable")
    require(re.search(r"^\s+ownerAuthSet:\s+0\s*$", variables, re.M) is not None,
            "Owner authorization state changed")
    require(re.search(r"^\s+shEnable:\s+1\s*$", variables, re.M) is not None,
            "Storage hierarchy is not enabled")
    nv = handles("handles-nv-index")
    require(nv == ORIGINAL | {INDEX}, "NV handle list differs from the recorded smoke-test list")
    persistent = handles("handles-persistent")
    public = command("tpm2_nvreadpublic", "-T", DEVICE, hex(INDEX))
    verify_public(public)
    record("environment", utc=datetime.now(timezone.utc).isoformat(), board=board,
           kernel=platform.release(), tcti=DEVICE, test_index=hex(INDEX),
           packages=command("dpkg-query", "-W", "tpm2-tools", "libtss2-esys-3.0.2-0t64",
                            "libtss2-tctildr0t64").splitlines(),
           fixed=fixed, variable=variables, test_counter_public=public,
           nv_handles=sorted(map(hex, nv)), persistent_handles=sorted(map(hex, persistent)))
    return nv, persistent


class ESAPI:
    def __init__(self):
        ptr, u32, u16 = ct.c_void_p, ct.c_uint32, ct.c_uint16
        ref = ct.POINTER(ptr)
        self.tcti, self.ctx = ptr(), ptr()
        esys = ct.CDLL(str(LIBDIR / "libtss2-esys.so.0"))
        loader = ct.CDLL(str(LIBDIR / "libtss2-tctildr.so.0"))

        def bind(lib, name, result, *args):
            func = getattr(lib, name)
            func.restype, func.argtypes = result, args
            return func

        self.init_loader = bind(loader, "Tss2_TctiLdr_Initialize", u32, ct.c_char_p, ref)
        self.end_loader = bind(loader, "Tss2_TctiLdr_Finalize", None, ref)
        self.init_esys = bind(esys, "Esys_Initialize", u32, ref, ptr, ptr)
        self.end_esys = bind(esys, "Esys_Finalize", None, ref)
        self.load_public = bind(esys, "Esys_TR_FromTPMPublic", u32,
                                ptr, u32, u32, u32, u32, ct.POINTER(u32))
        self.increment_call = bind(esys, "Esys_NV_Increment", u32, ptr, u32, u32, u32, u32, u32)
        self.read_call = bind(esys, "Esys_NV_Read", u32, ptr, u32, u32, u32, u32, u32, u16, u16, ref)
        self.free = bind(esys, "Esys_Free", None, ptr)

    def __enter__(self):
        try:
            self.check(self.init_loader(DEVICE.encode(), ct.byref(self.tcti)), "TCTI init")
            self.check(self.init_esys(ct.byref(self.ctx), self.tcti, None), "ESAPI init")
            nv = ct.c_uint32()
            self.check(self.load_public(self.ctx, INDEX, NONE, NONE, NONE, ct.byref(nv)), "Load NV public")
            self.args = self.ctx, OWNER, nv.value, PASSWORD, NONE, NONE
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        if self.ctx:
            self.end_esys(ct.byref(self.ctx))
        if self.tcti:
            self.end_loader(ct.byref(self.tcti))

    @staticmethod
    def check(rc, name):
        require(rc == 0, f"{name} failed: TSS2_RC=0x{rc:08x}")

    def increment(self):
        started = time.perf_counter_ns()
        rc = self.increment_call(*self.args)
        return time.perf_counter_ns() - started, rc

    def read(self):
        data = ct.c_void_p()
        ref = ct.byref(data)
        started = time.perf_counter_ns()
        rc = self.read_call(*self.args, 8, 0, ref)
        elapsed = time.perf_counter_ns() - started
        try:
            value = None
            if rc == 0 and data and ct.c_uint16.from_address(data.value).value == 8:
                value = int.from_bytes(ct.string_at(data.value + 2, 8), "big")
            return elapsed, rc, value
        finally:
            if data:
                self.free(data)


def distribution(values):
    ordered = sorted(values)
    return dict(n=len(ordered), median=statistics.median(ordered),
                p95=ordered[math.ceil(len(ordered) * 0.95) - 1],
                minimum=ordered[0], maximum=ordered[-1])


def measure(tpm, write_enabled):
    _, rc, start = tpm.read()
    tpm.check(rc, "Initial read")
    record("starting_value", value=start)
    if not write_enabled:
        return
    require(start == START_VALUE, "Counter value differs from the smoke test; not writing")
    increment_times, read_times = [], []
    for i in range(1, INCREMENTS + 1):
        if i > 1:
            time.sleep(SPACING_SECONDS)
        record("increment_attempt", ordinal=i)
        elapsed, rc = tpm.increment()
        record("sample", operation="increment", ordinal=i, elapsed_ns=elapsed, rc=rc)
        tpm.check(rc, f"Increment {i}; do not automatically rerun")
        increment_times.append(elapsed)
    for i in range(1, READS + 1):
        elapsed, rc, value = tpm.read()
        record("sample", operation="read", ordinal=i, elapsed_ns=elapsed, rc=rc, value=value)
        tpm.check(rc, f"Read {i}")
        require(value == start + INCREMENTS, "Unexpected TPM counter readback")
        read_times.append(elapsed)
    return dict(start_value=start, final_value=value, increment=distribution(increment_times),
                read=distribution(read_times), unit="ns", inter_increment_wait_s=SPACING_SECONDS,
                p95_method="nearest rank", timing_scope="in-process Python/ESAPI + Linux/SPI")


def paste_block():
    program = Path(__file__).read_text(encoding="utf-8")
    print('''(
umask 077
gtr_result_dir=$(mktemp -d "$HOME/gtr-pi5-tpm-stage2.XXXXXX") || exit 1
printf 'PI_RESULT_DIR=%s\\n' "$gtr_result_dir"
sudo -v || exit 1
sudo -- /usr/bin/python3 -I -B - --measure >"$gtr_result_dir/stage2.jsonl" 2>"$gtr_result_dir/stage2.stderr.txt" <<'GTR_STAGE2_PY' ''')
    print(program, end="")
    print('''GTR_STAGE2_PY
gtr_stage2_rc=$?
tail -n 1 "$gtr_result_dir/stage2.jsonl"
printf 'PI_RESULT_DIR=%s\\nEXIT=%s\\n' "$gtr_result_dir" "$gtr_stage2_rc"
)''')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--measure", action="store_true")
    options.add_argument("--print-paste", action="store_true")
    args = parser.parse_args()
    if args.print_paste:
        paste_block()
        return 0
    try:
        before = audit()
        with ESAPI() as tpm:
            result = measure(tpm, args.measure)
        after = handles("handles-nv-index"), handles("handles-persistent")
        require(after == before, "TPM handles changed during the run")
        record("summary", audit_only=not args.measure, handle_lists_unchanged=True, result=result)
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        record("stopped", error=str(exc), stderr=getattr(exc, "stderr", None), do_not_rerun=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
