#!/usr/bin/env python3
"""Metadata-only instrumentation; original cryptography, messages and retries unchanged."""
import collections, hashlib, importlib, json, os, resource, socket, sys, time
from pathlib import Path

root=Path(__file__).resolve().parent
sys.path.insert(0,str(root/'source'/'02_network_emulation'/'scripts'))
transport=sys.argv.pop(1)
mod=importlib.import_module('gtr_net_endpoint' if transport=='tcp' else 'gtr_udp_endpoint')
base=mod if transport=='tcp' else mod.base
meta={}; sizes=collections.defaultdict(lambda:{'logical_bytes':0,'wire_bytes':0,'sends':0})
def cpu():
    a=resource.getrusage(resource.RUSAGE_SELF);b=resource.getrusage(resource.RUSAGE_CHILDREN)
    return [a.ru_utime+a.ru_stime,b.ru_utime+b.ru_stime]
def measure(fn):
    def inner(*a,**kw):
        meta['t0_ns']=time.monotonic_ns();c=cpu();meta['cpu_base']=c
        if a[0].role=='initiator':
            tmp=Path(a[0].result+'.start.tmp');tmp.write_text(str(meta['t0_ns']));os.replace(tmp,Path(a[0].result+'.start'))
        try:return fn(*a,**kw)
        finally:
            e=cpu();meta['function_return_ns']=time.monotonic_ns()
            meta['own_cpu_ns']=round((e[0]-c[0])*1e9);meta['child_cpu_ns']=round((e[1]-c[1])*1e9)
    return inner
for name in ['run_initiator','run_responder','run_initiator_fragmented','run_responder_fragmented']:
    if hasattr(mod,name):setattr(mod,name,measure(getattr(mod,name)))
orig_connect=socket.create_connection
def connect(*a,**k):
    meta['connect_before_ns']=time.monotonic_ns();s=orig_connect(*a,**k);meta['connect_after_ns']=time.monotonic_ns();return s
socket.create_connection=connect
orig_persist=base.persist_next_state
def persist(path,*a,**k):
    meta['persist_start_ns']=time.monotonic_ns() if path else None
    value=orig_persist(path,*a,**k)
    meta['persist_done_ns']=time.monotonic_ns() if path else None
    return value
base.persist_next_state=persist
if transport=='tcp':
    orig_send=mod.send_flight
    def send(s,flight,value,trace):
        count=orig_send(s,flight,value,trace);v=sizes[flight];v['logical_bytes']=count-4;v['wire_bytes']+=count;v['sends']+=1;return count
    mod.send_flight=send
    wrapped_send=mod.send_flight
    def observe(sock,phase,flight):
        meta.setdefault('socket_observations',[]).append({'stamp_ns':time.monotonic_ns(),'phase':phase,'flight':flight,'tcp_info':mod.tcp_info(sock),'tcp_nodelay':sock.getsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY)})
    def observed_send(sock,flight,value,trace):
        observe(sock,'before_send',flight);value=wrapped_send(sock,flight,value,trace);observe(sock,'after_send',flight);return value
    mod.send_flight=observed_send
    orig_recv=mod.recv_flight
    def observed_recv(sock,flight,trace):
        observe(sock,'before_recv',flight);value=orig_recv(sock,flight,trace);observe(sock,'after_recv',flight);return value
    mod.recv_flight=observed_recv
else:
    orig_send=mod.send
    def send(s,peer,value):
        count=orig_send(s,peer,value);v=sizes[value.get('type','unknown')];v['logical_bytes']=count;v['wire_bytes']+=count;v['sends']+=1;return count
    mod.send=send
    orig_wire=mod.SelectiveFragmentChannel._wire_send
    def wire(self,peer,value):
        count=orig_wire(self,peer,value);kind=value.get('id','unknown').split(':')[0]
        if value.get('wire')==self.ACK_WIRE:kind+=':transport_ack'
        v=sizes[kind];v['wire_bytes']+=count;v['sends']+=1;return count
    mod.SelectiveFragmentChannel._wire_send=wire
    orig_msg=mod.SelectiveFragmentChannel.send_message
    def message(self,peer,value,*a,**k):
        sizes[value.get('type','unknown')]['logical_bytes']=len(mod.encode(value))
        return orig_msg(self,peer,value,*a,**k)
    mod.SelectiveFragmentChannel.send_message=message
    orig_adopt=mod.protocol.record_responder_adoption
    def adopt(candidate,stamp):
        value=orig_adopt(candidate,stamp);meta['responder_adopted_ns']=candidate['adopted_monotonic_ns']
        meta['adoption_proof']={'stamp':candidate['adopted_monotonic_ns'],'session_sha256':candidate['session_sha256'],'transcript_sha256':hashlib.sha256(candidate['transcript']).hexdigest(),'converged_epoch':candidate['e_prime']}
        snap=cpu();meta['adoption_cpu_ns']=round(sum(snap[k]-meta['cpu_base'][k] for k in [0,1])*1e9)
        return value
    mod.protocol.record_responder_adoption=adopt
    def initiator_adopt(state,stamp):
        meta['adoption_proof']={'stamp':stamp,'session_sha256':hashlib.sha256(state['session']).hexdigest(),'transcript_sha256':hashlib.sha256(state['transcript']).hexdigest(),'converged_epoch':state['e_prime']}
        snap=cpu();meta['adoption_cpu_ns']=round(sum(snap[k]-meta['cpu_base'][k] for k in [0,1])*1e9)
    mod.MAJOR7_ON_INITIATOR_ADOPTED=initiator_adopt
orig_json=base.atomic_json
def output(path,value):
    if 'ok' in value:
        value['major7']=dict(meta);value['major7']['messages']=dict(sizes)
    return orig_json(path,value)
base.atomic_json=output
raise SystemExit(mod.main())
