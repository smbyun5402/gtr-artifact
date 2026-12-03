#!/usr/bin/env python3
"""Allow one local bench UID to access only two newly allocated test counters."""

import argparse
import ctypes as ct
import json
import os
import re
import socket
import struct
import subprocess
import time
from contextlib import ExitStack

HANDLES = {"initiator": 0x01804753, "responder": 0x01804754}
BEFORE = {0x01804752, 0x01C00002, 0x01C0000A, 0x01C00016}
PATH = "device:/dev/tpmrm0"
LIB = "/usr/lib/aarch64-linux-gnu/"
CAP = 115  # includes the two initialization attempts; cumulative cap 151+115


def need(check, message):
    if not check:
        raise RuntimeError(message)


def cli(tool, *args):
    return subprocess.run([f"/usr/bin/tpm2_{tool}", "-T", PATH, *args],
                          timeout=15, check=True, capture_output=True, text=True).stdout


def listed(kind):
    text = cli("getcap", kind)
    result = set()
    for line in text.splitlines():
        if line.strip():
            match = re.fullmatch(r"\s*-\s+(0x[0-9a-fA-F]+)\s*", line)
            need(match, f"Unknown {kind} output")
            result.add(int(match[1], 16))
    return result


class Context:
    def __enter__(self):
        self.tc, self.es = ct.c_void_p(), ct.c_void_p()
        tcti = ct.CDLL(LIB + "libtss2-tctildr.so.0")
        esys = ct.CDLL(LIB + "libtss2-esys.so.0")
        p, u, s = ct.c_void_p, ct.c_uint32, ct.c_uint16
        ref = ct.POINTER(p)

        def fn(lib, name, result, *types):
            f = getattr(lib, name)
            f.argtypes, f.restype = types, result
            return f

        self.tcti_end = fn(tcti, "Tss2_TctiLdr_Finalize", None, ref)
        self.esys_end = fn(esys, "Esys_Finalize", None, ref)
        self.lookup = fn(esys, "Esys_TR_FromTPMPublic", u, p, u, u, u, u, ct.POINTER(u))
        self.read_call = fn(esys, "Esys_NV_Read", u, p, u, u, u, u, u, s, s, ref)
        self.inc_call = fn(esys, "Esys_NV_Increment", u, p, u, u, u, u, u)
        self.free = fn(esys, "Esys_Free", None, p)
        try:
            self.check(fn(tcti, "Tss2_TctiLdr_Initialize", u, ct.c_char_p, ref)(
                PATH.encode(), ct.byref(self.tc)))
            self.check(fn(esys, "Esys_Initialize", u, ref, p, p)(ct.byref(self.es), self.tc, None))
        except Exception:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        if self.es:
            self.esys_end(ct.byref(self.es))
        if self.tc:
            self.tcti_end(ct.byref(self.tc))

    def params(self, index):
        handle = ct.c_uint32()
        self.check(self.lookup(self.es, index, 0xfff, 0xfff, 0xfff, ct.byref(handle)))
        return self.es, 0x101, handle.value, 0xff, 0xfff, 0xfff

    @staticmethod
    def check(rc):
        need(rc == 0, f"ESAPI error 0x{rc:08x}; do not retry")

    def read(self, params):
        data = ct.c_void_p()
        rc = self.read_call(*params, 8, 0, ct.byref(data))
        try:
            self.check(rc)
            need(data and ct.c_uint16.from_address(data.value).value == 8, "Bad counter readback")
            return int.from_bytes(ct.string_at(data.value + 2, 8), "big")
        finally:
            if data:
                self.free(data)


def request(token, operation, role):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(15)
        s.connect("\0gtr-nv-" + token)
        s.sendall(f"{operation} {role}\n".encode())
        with s.makefile("rb") as stream:
            response = json.loads(stream.readline(2048))
    need(response.get("ok"), response.get("error", "Broker rejected request"))
    return response


def serve(token, uid, mode):
    parent_test = 0x01804752
    after = BEFORE | set(HANDLES.values())
    attempts, failed = 0, False
    with ExitStack() as stack:
        server = stack.enter_context(socket.socket(socket.AF_UNIX))
        server.bind("\0gtr-nv-" + token)
        server.listen(8)
        server.settimeout(600)
        hw = mode != "software"
        fixed_persistent = None
        if hw:
            need(os.geteuid() == 0 and uid > 0, "Need sudo from the Pi bench account")
            need(listed("handles-nv-index") == (BEFORE if mode == "prepare" else after),
                 "Unexpected NV handles; nothing allocated")
            fixed_persistent = listed("handles-persistent")
            variables = cli("getcap", "properties-variable")
            need(re.search(r"^\s+ownerAuthSet:\s+0\s*$", variables, re.M), "Owner authorization changed")
            fixed = cli("getcap", "properties-fixed")
            need('value: "IFX"' in fixed and 'value: "SLB9"' in fixed and 'value: "672"' in fixed,
                 "Unexpected TPM model")
            ctx = stack.enter_context(Context())
            need(ctx.read(ctx.params(parent_test)) == 151, "Stage 2 counter changed")
            if mode == "prepare":
                for index in HANDLES.values():
                    cli("nvdefine", "-C", "o", "-s", "8", "-a", "ownerread|ownerwrite|nt=1", hex(index))
                for index in HANDLES.values():
                    attempts += 1
                    print(f"INIT_ATTEMPT={attempts} INDEX={index:#x}", flush=True)
                    cli("nvincrement", "-C", "o", hex(index))
                    time.sleep(1)
            need(listed("handles-nv-index") == after, "Unplanned change in NV handle set")
            params = {}
            for role, index in HANDLES.items():
                public = cli("nvreadpublic", hex(index))
                need(re.search(r"^  attributes:\s*\n[ \t]+friendly:[^\n]*\n[ \t]+value: 0x20020012$",
                               public, re.I | re.M), "Unexpected test-index attributes")
                params[role] = ctx.params(index)
            value = {role: ctx.read(params[role]) for role in HANDLES}
        else:
            value = dict.fromkeys(HANDLES, 1)
        initial = dict(value)
        print(json.dumps(dict(status="ready", mode=mode, initial=initial, init_attempts=attempts)), flush=True)
        while True:
            try:
                client, _ = server.accept()
            except TimeoutError:
                print("BROKER_IDLE_TIMEOUT", flush=True)
                break
            with client:
                client.settimeout(2)
                _, peer_uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if peer_uid != uid:
                    continue
                op = None
                try:
                    with client.makefile("rb") as stream:
                        op, role = stream.readline(80).decode("ascii").split()
                    need(role in HANDLES, "Invalid role")
                    current = value[role]
                    if op == "increment":
                        need(mode != "resume" and not failed and attempts < CAP, "Write not allowed")
                        attempts += 1
                        start = time.perf_counter_ns()
                        rc = ctx.inc_call(*params[role]) if hw else 0
                        elapsed = time.perf_counter_ns() - start
                        Context.check(rc)
                        value[role] = current + 1
                        result = dict(before=current, after=value[role], increment_ms=elapsed / 1e6,
                                      attempt=attempts)
                    elif op in {"read", "verify", "status", "stop"}:
                        if op in {"verify", "status", "stop"} and hw:
                            for name in HANDLES if op in {"status", "stop"} else [role]:
                                need(ctx.read(params[name]) == value[name], "Live counter does not match its tracked value")
                        if op in {"status", "stop"}:
                            if hw:
                                need(listed("handles-nv-index") == after, "NV handle set changed")
                                need(listed("handles-persistent") == fixed_persistent, "Persistent handle set changed")
                            result = dict(initial=initial, values=dict(value), attempts=attempts, failed=failed, mode=mode)
                        else:
                            result = dict(initialized=True, value=current)
                    else:
                        raise RuntimeError("Unknown operation")
                    response = dict(ok=True, **result)
                except Exception as exc:
                    if op in {"increment", "verify", "status", "stop"}:
                        failed = True
                    response = dict(ok=False, error=str(exc), attempts=attempts)
                try:
                    client.sendall(json.dumps(response).encode() + b"\n")
                except OSError:
                    pass
                if op == "stop" and response["ok"]:
                    print(json.dumps(dict(status="stopped", **result)), flush=True)
                    break


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["prepare", "resume", "software"])
    p.add_argument("token")
    args = p.parse_args()
    need(re.fullmatch(r"[0-9a-f]{32}", args.token), "Invalid socket token")
    uid = os.getuid() if args.mode == "software" else int(os.environ["SUDO_UID"])
    serve(args.token, uid, args.mode)


if __name__ == "__main__":
    main()
