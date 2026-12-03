#!/usr/bin/env python3
"""GT-R Major 7 TLS/DTLS baseline runner. Dedicated lab peers only."""
import argparse
from collections import Counter, defaultdict
from contextlib import AbstractContextManager
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import secrets
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
CFG = json.loads((HERE / "profiles.json").read_text())
MODES = ("full", "dhe", "ke")
META = ("ok", "version_number", "version", "runtime", "reused", "verify_result",
        "final_sh", "final_sh_psk", "final_sh_keyshare", "final_sh_group_code",
        "group", "hrr", "certificate_messages", "certificate_verify_messages",
        "signature_code", "sent_datagrams", "alert_code", "error_code")


def cmd(args, env, **kw):
    return subprocess.run([str(a) for a in args], env=env, check=True,
                          capture_output=True, **kw)


def save(path, obj):
    with path.open("x") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")


def prepare(work, prefix, compiler, env):
    peer, cli = HERE / "tls_peer.c", prefix / "bin/openssl"
    digest = hashlib.sha256(peer.read_bytes()).hexdigest()
    if digest != CFG["peer_source_sha256"]:
        raise RuntimeError("Peer source does not match the follow-up source digest.")
    if not cli.is_file() or not (prefix / "include/openssl/ssl.h").is_file():
        raise RuntimeError("--openssl-prefix must include bin/openssl, headers and shared libraries.")
    lib = next((p for p in (prefix / "lib", prefix / "lib64")
                if (p / "libssl.so").exists() or (p / "libssl.dylib").exists()), None)
    if lib is None:
        raise RuntimeError("No linkable OpenSSL shared libraries under lib/ or lib64/.")
    system = platform.system()
    env["DYLD_LIBRARY_PATH" if system == "Darwin" else "LD_LIBRARY_PATH"] = str(lib)
    version = cmd([cli, "version"], env, text=True).stdout.strip()
    if not version.startswith("OpenSSL "+CFG["openssl"]+" "):
        raise RuntimeError(f"Expected OpenSSL {CFG['openssl']}; got {version!r}.")
    flags = ["-D_DARWIN_C_SOURCE"] if system == "Darwin" else ["-ldl"]
    binary = work / "tls_peer"
    cmd([compiler, "-O2", "-I"+str(prefix/"include"), peer, "-L"+str(lib),
         "-Wl,-rpath,"+str(lib), "-lssl", "-lcrypto", *flags, "-o", binary], env)
    cert = work / "cert"
    cert.mkdir(mode=0o700)
    ext = cert / "extensions.cnf"
    ext.write_text("".join(f"[{role}]\nsubjectAltName=DNS:major7-{role}\n"
                          "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                          f"extendedKeyUsage={role}Auth\n" for role in ("server","client")))
    cmd([cli, "genpkey", "-algorithm", "ML-DSA-65", "-out", cert/"ca.key"], env)
    cmd([cli, "req", "-new", "-x509", "-key", cert/"ca.key", "-out", cert/"ca.pem",
         "-subj", "/CN=Major7-Test-CA", "-days", "2", "-addext",
         "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"], env)
    cert_sizes = {}
    for role, serial in (("server",1), ("client",2)):
        key, csr, pem = (cert / (role+extn) for extn in (".key",".csr",".pem"))
        cmd([cli, "genpkey", "-algorithm", "ML-DSA-65", "-out", key], env)
        cmd([cli, "req", "-new", "-key", key, "-out", csr, "-subj", "/CN=major7-"+role], env)
        cmd([cli, "x509", "-req", "-in", csr, "-CA", cert/"ca.pem", "-CAkey", cert/"ca.key",
             "-set_serial", serial, "-out", pem, "-days", "2", "-extfile", ext,
             "-extensions", role], env)
        cert_sizes[role] = len(cmd([cli, "x509", "-in", pem, "-outform", "DER"], env).stdout)
    return binary, cert, {"openssl_cli":version, "leaf_der_bytes":cert_sizes,
                          "peer_source_sha256":digest, "os":system, "machine":platform.machine(),
                          "python":platform.python_version()}


class Loopback(AbstractContextManager):
    address = "127.0.0.1"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def wrap(self, role, args):
        return args

    def shape(self, rtt, loss):
        if rtt or loss:
            raise RuntimeError("Loopback smoke does not emulate a network.")


class Netem(AbstractContextManager):
    """Three freshly named namespaces and two links, as in the follow-up."""
    address = "10.72.2.2"

    def __init__(self, env):
        self.env = env
        token = "gm7" + secrets.token_hex(4)
        self.ns = {k:token+k for k in ("client","router","server")}
        self.dev = {k:token+k for k in ("i","ri","j","rj")}
        self.created = []
        self.root_links = set()

    def run(self, args):
        return cmd(["ip",*args], self.env)

    def wrap(self, role, args):
        return ["ip","netns","exec",self.ns[role],*args]

    def inside(self, role, args):
        return cmd(self.wrap(role,args), self.env)

    def __enter__(self):
        try:
            for name in self.ns.values():
                self.run(["netns","add",name])
                self.created.append(name)
                self.run(["-n",name,"link","set","lo","up"])
            for role, left, right, subnet in (("client","i","ri",1),("server","j","rj",2)):
                a, b = self.dev[left], self.dev[right]
                self.run(["link","add",a,"type","veth","peer","name",b])
                self.root_links.update((a,b))
                for owner, dev, octet in ((role,a,2),("router",b,1)):
                    name = self.ns[owner]
                    self.run(["link","set",dev,"netns",name])
                    self.root_links.remove(dev)
                    self.run(["-n",name,"addr","add",f"10.72.{subnet}.{octet}/24","dev",dev])
                    self.run(["-n",name,"link","set",dev,"mtu",CFG["link_mtu"],"up"])
                self.run(["-n",self.ns[role],"route","add","default","via",f"10.72.{subnet}.1"])
            self.inside("router",["sysctl","-w","net.ipv4.ip_forward=1"])
            self.shape(0,0)
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def shape(self, rtt, loss):
        for role in ("ri","rj"):
            self.inside("router",["tc","qdisc","replace","dev",self.dev[role],"root",
                        "netem","delay",f"{rtt/2:g}ms","loss",f"{loss}%"])

    def __exit__(self, *exc):
        # Never remove anything we did not successfully create.
        errors = []
        for name in reversed(self.created):
            p = subprocess.run(["ip","netns","del",name], env=self.env, capture_output=True, text=True)
            if p.returncode:
                errors.append(f"netns {name}: {p.stderr.strip()}")
        for dev in sorted(self.root_links):
            p = subprocess.run(["ip","link","show","dev",dev], env=self.env, capture_output=True)
            if p.returncode == 0:
                p = subprocess.run(["ip","link","del","dev",dev], env=self.env, capture_output=True, text=True)
                if p.returncode:
                    errors.append(f"link {dev}: {p.stderr.strip()}")
        if errors:
            raise RuntimeError("Cleanup needs attention: "+"; ".join(errors))
        return False


def pick_port(proto):
    # Probe both measured/mint ports where both processes share loopback.
    kind = socket.SOCK_DGRAM if proto == "dtls" else socket.SOCK_STREAM
    for _ in range(32):
        try:
            with socket.socket(socket.AF_INET, kind) as one, socket.socket(socket.AF_INET, kind) as two:
                one.bind(("127.0.0.1",0))
                port = one.getsockname()[1]
                if port == 65535:
                    continue
                two.bind(("127.0.0.1",port+1))
                return port
        except OSError as e:
            if e.errno != errno.EADDRINUSE:
                raise
    raise RuntimeError("No free consecutive loopback ports found.")


def wait_files(paths, procs, seconds):
    end = time.monotonic()+seconds
    while not all(p.exists() for p in paths):
        if time.monotonic() >= end or any(p.poll() not in (None,0) for p in procs):
            return False
        time.sleep(.002)
    return True


def stop(procs):
    for p in procs:
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    for p in procs:
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()


def prepare_gtr(work, prefix, env):
    d = work/"gtr"
    shutil.copytree(HERE/"source",d/"source")
    shutil.copyfile(HERE/"gtr_peer.py", d/"gtr_peer.py")
    g_env = dict(env, OPENSSL=str(prefix/"bin/openssl"), GTR_WORK=str(d/"work"),
                 PYTHONDONTWRITEBYTECODE="1")
    scripts = d/"source/02_network_emulation/scripts"
    cmd([sys.executable, "-B", "-c",
         "import sys; from pathlib import Path; "
         "sys.path.insert(0,sys.argv[1]); import run_netns_experiment as a; "
         "a.provision(Path(sys.argv[2]),0,5)", scripts, d/"provision"],g_env)
    return d,g_env


def gtr_trial(c, gtr, net, work):
    d,g_env = gtr
    proto = c["protocol"]
    tcp = proto=="gtr-tcp"
    port = pick_port("tls" if tcp else "dtls") if isinstance(net,Loopback) else 48907
    with tempfile.TemporaryDirectory(prefix="r1",dir=work) as folder:
        wd = Path(folder)
        ready = wd/"ready"
        env = dict(g_env, GTR_WORK=str(wd/"primitives"))
        args = [sys.executable, "-B", d/"gtr_peer.py",("tcp" if tcp else "udp"),
                "--port",port,"--config",d/"provision/provision.json","--run-id",
                f"{c['stage']}-{c['index']}"]
        if tcp:
            args += ["--timeout","15.0"]
        else:
            args += ["--transport-mode",("raw" if proto=="gtr-udp" else "selective-fragment"),
                     "--fragment-bytes","900","--base-timeout","0.15","--max-timeout","0.6",
                     "--max-retries","5","--overall-timeout","8.0"]
        iaddr = "127.0.0.1" if isinstance(net,Loopback) else "10.72.1.2"
        procs = []
        net.shape(c["rtt_ms"],c["loss_pct"])
        with (wd/"private.log").open("x") as log:
            try:
                for role, peer in (("server","responder"),("client","initiator")):
                    result = wd/(role+".json")
                    local = net.address if tcp or role=="server" else iaddr
                    ep = args+["--address",local,"--role",peer,"--result",result]
                    if role=="server":
                        ep += ["--ready-file",ready]
                    elif not tcp:
                        ep += ["--peer-address",net.address]
                    if tcp:
                        ep += ["--state-out",wd/(role+".private-state.json")]
                    procs.append(subprocess.Popen(list(map(str,net.wrap(role,ep))),env=env,
                                 stdout=log,stderr=log,start_new_session=True))
                    if role=="server" and not wait_files([ready],procs,5):
                        break
                marker = wd/"client.json.start"
                started = len(procs)==2 and wait_files([marker],procs,5)
                end = int(marker.read_text())/1e9+CFG["peer_deadline_seconds"] if started else time.monotonic()+1
                for p in procs:
                    try:
                        p.wait(timeout=max(.01,end-time.monotonic()))
                    except subprocess.TimeoutExpired:
                        break
            finally:
                stop(procs)
        def read(name):
            p = wd/(name+".json")
            return json.loads(p.read_text()) if p.is_file() else {}
        i,r = read("client"),read("server")
        mi,mr = i.get("major7",{}),r.get("major7",{})
        adopted,digests,times = [],[],[]
        for x,m in ((i,mi),(r,mr)):
            proof = m.get("adoption_proof",{})
            adopted.append(bool(proof or x.get("ok") and x.get("adopted")))
            digests.append(tuple(proof.get(k,x.get(k)) for k in ("session_sha256","transcript_sha256"))
                           +(proof.get("converged_epoch",x.get("converged_epoch",x.get("epochs",{}).get("converged"))),))
            times.append(proof.get("stamp",x.get("adopted_monotonic_ns",0)))
        t0,ack = mi.get("t0_ns",0),times[0]
        match = all(a is not None and a==b for a,b in zip(*digests))
        ok = all(adopted) and match and ack>=t0>0
        conn,ps,pe = (mi.get(k) for k in ("connect_after_ns","persist_start_ns","persist_done_ns"))
        def bytes_for(m, receipt):
            return sum(x["wire_bytes"] for k,x in m.get("messages",{}).items()
                       if k.startswith("ACK_RECEIPT")==receipt)
        return {**c,"status":"ok" if ok else "other","process_exit_codes":[p.returncode for p in procs],
                "matching_session_transcript_epoch":match,"client_adopted":adopted[0],
                "server_adopted":adopted[1],"harness_termination_ok":bool(i.get("ok") and r.get("ok")),
                "elapsed_ms":(ack-t0)/1e6 if ok else None,
                "post_connect_ms":(ack-conn)/1e6 if ok and conn and ack>=conn else None,
                "client_bytes":bytes_for(mi,False) if ok else None,
                "server_bytes":bytes_for(mr,False) if ok else None,
                "termination_receipt_bytes":sum(bytes_for(m,True) for m in (mi,mr)),
                "state_write_ms":(pe-ps)/1e6 if ps and pe and pe>=ps else None,
                "epoch":digests[0][-1] if match else None}


def classify(i, r, cell, prepared, deadline, runtime):
    mode, proto = cell["mode"], cell["protocol"]
    if not prepared:
        return "preparation_failed"
    if not i.get("ok") or not r.get("ok"):
        if any(d.get("alert_code") for d in (i,r)):
            return "alert"
        if not i or not r or any(d.get("t0_ns") and
                                d["recorded_ns"]-d["t0_ns"] >= (deadline-.1)*1e9 for d in (i,r)):
            return "timeout"
        return "other"
    if mode != "full" and any(not d["reused"] for d in (i,r)):
        return "fallback_full"
    for d in (i,r):
        if (d["version_number"] != {"tls":0x0304,"dtls":0xfefc}[proto]
                or not d["runtime"].startswith(runtime) or d["final_sh"] != 1 or d["verify_result"] != 0):
            return "invalid_profile"
        if mode == "full":
            if (d["reused"] or d["final_sh_psk"] or not d["final_sh_keyshare"]
                    or d["group"] != "MLKEM768" or d["certificate_messages"] != 2
                    or d["certificate_verify_messages"] != 2 or d["signature_code"] != 0x0905):
                return "invalid_profile"
        else:
            if not d["final_sh_psk"] or d["certificate_messages"] or d["certificate_verify_messages"]:
                return "invalid_profile"
            if mode == "dhe" and (not d["final_sh_keyshare"] or d["group"] != "MLKEM768"):
                return "invalid_profile"
            if mode == "ke" and d["final_sh_keyshare"]:
                return "invalid_profile"
        if proto == "dtls":
            m = d["logical"]
            if m.get("no_query_mtu") != 1 or m.get("mtu_rc") != 1 or d["wire_event_overflow"]:
                return "invalid_profile"
            if any(wr and size > CFG["link_mtu"]-28 for _,wr,size in d["wire_events"]):
                return "invalid_profile"
            if cell["timer_150"] and not any(a == 0 and b == CFG["initial_timer_us"]
                                             for _,a,b in m["timer_events"]):
                return "invalid_profile"
    return "ok"


def peer_metadata(d):
    if not d:
        return {}
    extra = d["logical"]
    return {**{k:d[k] for k in META}, "cpu_ms":d["cpu_ns"]/1e6,
            "no_query_mtu":extra["no_query_mtu"], "mtu_set_return":extra["mtu_rc"],
            "clienthello_B":extra["ch_total"], "ticket_identity_B":extra["ch_ticket_bytes"],
            "timer_callbacks":extra["timer_calls"], "timer_next_us":[b for _,_,b in extra["timer_events"]],
            "max_bio_write_B":max((size for _,wr,size in d["wire_events"] if wr),default=0),
            "wire_event_overflow":d["wire_event_overflow"]}


def trial(cell, binary, cert, net, work, env):
    proto, mode = cell["protocol"],cell["mode"]
    deadline = CFG["peer_deadline_seconds"]
    port = pick_port(proto) if type(net) is Loopback else 48907
    tenv = dict(env, FOLLOW_EXPLICIT_MTU="1", FOLLOW_TIMER150=str(int(cell["timer_150"])))
    runtime = "OpenSSL "+CFG["openssl"]+" "
    with tempfile.TemporaryDirectory(prefix="t",dir=work) as folder:
        folder = Path(folder)
        base = folder/"control"
        pth = lambda suffix: folder/("control."+suffix)
        procs = []
        prepared = False
        net.shape(0,0)
        with (folder/"peer.log").open("x") as private_log:
            try:
                for role in ("server","client"):
                    args = [binary,role,proto,mode,net.address,port,cert,base]
                    procs.append(subprocess.Popen(list(map(str,net.wrap(role,args))),env=tenv,
                                 stdout=private_log,stderr=private_log,start_new_session=True))
                    if role == "server" and not wait_files([pth("ready")],procs,5):
                        break
                if len(procs) == 2:
                    prepared = wait_files([pth("prepared"),pth("prepared_r")],procs,22)
                if prepared:
                    net.shape(cell["rtt_ms"],cell["loss_pct"])
                    pth("go").touch(exist_ok=False)
                    end = time.monotonic()+deadline+.1
                    if proto == "dtls":
                        wait_files([pth("i.handshake.json"),pth("r.handshake.json")],procs,deadline)
                        pth("release").touch(exist_ok=False)
                    for p in procs:
                        try:
                            p.wait(timeout=max(.01,end-time.monotonic()))
                        except subprocess.TimeoutExpired:
                            break
            finally:
                stop(procs)
        def read(suffix):
            f = pth(suffix+".json")
            try:
                return json.loads(f.read_text()) if f.is_file() else {}
            except json.JSONDecodeError:
                return {}
        i, r, mint_i, mint_r = map(read, ("i","r","mint_i","mint_r"))
        result = classify(i,r,cell,prepared,deadline,runtime)
        preparation = prepared and (mode=="full" or (classify(mint_i,mint_r,
                      dict(cell,mode="full"),True,deadline,runtime)=="ok"
                      and pth("ticket_ready").is_file()))
        if result == "ok" and not preparation:
            result = "invalid_profile"
        if result == "ok" and any(p.returncode for p in procs):
            result = "other"
        t0, end = i.get("t0_ns",0),max(i.get("done_ns",0),r.get("done_ns",0))
        after = i.get("connect_after_ns",0)
        def volume(d):
            return sum(n for stamp,wr,n in d.get("wire_events",[]) if wr and t0 <= stamp <= end)
        return {**cell,"status":result,"process_exit_codes":[p.returncode for p in procs],
                "ticket_prepared":bool(preparation) if mode!="full" else None,
                "elapsed_ms":(end-t0)/1e6 if result=="ok" and end>=t0>0 else None,
                "post_connect_ms":(end-after)/1e6 if result=="ok" and proto=="tls" and end>=after>0 else None,
                "client_bytes":volume(i) if result=="ok" else None,
                "server_bytes":volume(r) if result=="ok" else None,
                "client":peer_metadata(i),"server":peer_metadata(r)}


def cell(proto, mode, rtt, loss, timer=False):
    return dict(cell=f"{proto}-{mode}-rtt{rtt}-l{loss}"+("-timer150" if timer else ""),
                protocol=proto,mode=mode,rtt_ms=rtt,loss_pct=loss,timer_150=timer)


def make_plan(profile, main, cal):
    if profile in ("smoke","netem-quick"):
        rtt = 0 if profile=="smoke" else CFG["target_rtt_ms"]
        a = [cell(p,m,rtt,0) for p in ("tls","dtls") for m in MODES]
        a += [cell("dtls",m,rtt,0,True) for m in ("dhe","ke")]
        a += [cell(p,"R1",rtt,0) for p in ("gtr-tcp","gtr-udp","gtr-selective")]
        if profile == "netem-quick":
            a += [cell("dtls","dhe",rtt,20),cell("dtls","dhe",rtt,20,True)]
        return [dict(c, stage="main", index=n) for n in range(main) for c in a]
    if profile=="gtr-udp":
        rtt = CFG["target_rtt_ms"]
        return [dict(cell(p,"R1",rtt,l),stage="main",index=n) for p in ("gtr-udp","gtr-selective")
                for l in CFG["default_loss_pct"] for n in range(main)]
    rng, rtt = random.Random(CFG["seed"]),CFG["target_rtt_ms"]
    a = [cell("dtls",m,rtt,l) for m in MODES for l in CFG["default_loss_pct"]]
    b = [cell("dtls",m,rtt,l,True) for m in ("dhe","ke") for l in CFG["sensitivity_loss_pct"]]
    rng.shuffle(a)
    rng.shuffle(b)
    plan = [dict(c,stage=stage,index=n) for c in a+b for stage,k in (("calibration",cal),("main",main))
            for n in rng.sample(range(k),k)]
    for n in range(main):
        modes = ["gtr",*MODES]
        rng.shuffle(modes)
        plan.extend(dict(cell("gtr-tcp","R1",rtt,0) if m=="gtr" else cell("tls",m,rtt,0),
                         stage="main",index=n,block=n) for m in modes)
    return plan


def summarize(rows):
    groups = defaultdict(list)
    for r in rows:
        groups[r["cell"],r["stage"]].append(r)
    def stat(seq):
        v = sorted(y for y in seq if y is not None)
        return dict(median=statistics.median(v),p95_nearest_rank=v[math.ceil(.95*len(v))-1]) if v else None
    return [dict(cell=k,stage=s,attempts=len(v),successes=sum(r["status"]=="ok" for r in v),
                 counts=dict(Counter(r["status"] for r in v)),
                 **{n:stat(r.get(n) for r in v) for n in ("elapsed_ms","post_connect_ms",
                                                       "client_bytes","server_bytes","state_write_ms")})
            for (k,s),v in sorted(groups.items())]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("smoke","netem-quick","paper","gtr-udp"),default="smoke")
    parser.add_argument("--openssl-prefix",type=Path)
    parser.add_argument("--out",required=True,type=Path,help="new directory; never overwritten")
    parser.add_argument("--plan-only",action="store_true",help="write the schedule without starting peers")
    parser.add_argument("--trials",type=int,help="override attempts per cell")
    parser.add_argument("--calibration",type=int,help="override DTLS calibration count (paper only)")
    parser.add_argument("--cc",default="cc")
    args = parser.parse_args()
    if not args.plan_only and args.openssl_prefix is None:
        parser.error("--openssl-prefix is required for a run")
    if not args.plan_only and args.profile != "smoke" and (platform.system() != "Linux" or os.geteuid() != 0):
        parser.error("shaped profiles require Linux root in a disposable VM or WSL2")
    if args.calibration is not None and args.profile != "paper":
        parser.error("--calibration applies only to the paper profile")
    default = {"smoke":CFG["smoke_per_cell"],"netem-quick":1,"paper":CFG["paper_main_per_cell"],"gtr-udp":100}
    main_count = default[args.profile] if args.trials is None else args.trials
    cal = CFG["paper_dtls_calibration_per_cell"] if args.calibration is None else args.calibration
    if not 1 <= main_count <= 10000 or not 0 <= cal <= 10000:
        parser.error("invalid trial or calibration count")
    def interrupted(sig, _):
        raise KeyboardInterrupt(f"signal {sig}")
    signal.signal(signal.SIGTERM,interrupted)
    os.umask(0o077)
    args.out.mkdir(parents=True,exist_ok=False)
    plan = make_plan(args.profile,main_count,cal)
    save(args.out/"plan.json",plan)
    if args.plan_only:
        print(f"{len(plan)} scheduled attempts; no network or peers started.")
        return 0
    observed = []
    try:
        with tempfile.TemporaryDirectory(prefix="gtr-m7-",dir="/tmp") as wd:
            root = Path(wd)
            env = {"PATH":"/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                   "HOME":str(root),"TMPDIR":str(root),"LC_ALL":"C","OPENSSL_CONF":"/dev/null"}
            binary, cert, info = prepare(root,args.openssl_prefix.resolve(),args.cc,env)
            gtr = prepare_gtr(root,args.openssl_prefix.resolve(),env)
            save(args.out/"environment.json",info)
            net = Loopback() if args.profile=="smoke" else Netem(env)
            def execute(c):
                return (gtr_trial(c,gtr,net,root) if c["protocol"].startswith("gtr-")
                        else trial(c,binary,cert,net,root,env))
            with net, (args.out/"trials.jsonl").open("x") as stream:
                # Gate shaped measurements on actual unshaped successful mode checks.
                if args.profile != "smoke":
                    gate = [cell(p,m,0,0) for p in ("tls","dtls") for m in MODES]
                    gate += [cell("dtls",m,0,0,True) for m in ("dhe","ke")]
                    gate += [cell(p,"R1",0,0) for p in ("gtr-tcp","gtr-udp","gtr-selective")]
                    for c in gate:
                        row = execute(dict(c,stage="preflight",index=0))
                        observed.append(row)
                        stream.write(json.dumps(row)+"\n")
                        stream.flush()
                    if any(r["status"] != "ok" for r in observed):
                        raise RuntimeError("At least one unshaped protocol/mode preflight did not pass.")
                for c in plan:
                    row = execute(c)
                    observed.append(row)
                    stream.write(json.dumps(row)+"\n")
                    stream.flush()
                    if len(observed)%50 == 0:
                        print(f"{len(observed)} observations written",flush=True)
    except subprocess.CalledProcessError as e:
        err = e.stderr.decode(errors="replace") if isinstance(e.stderr,bytes) else e.stderr
        raise SystemExit(f"Build/setup command failed (exit {e.returncode}): {(err or '').strip()[:1600]}") from None
    finally:
        save(args.out/"summary.json",summarize(observed))
    successes = sum(r["status"]=="ok" for r in observed)
    print(f"{successes}/{len(observed)} successful, with all attempt outcomes in {args.out}/summary.json")
    if args.profile=="smoke" and successes != len(observed):
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
