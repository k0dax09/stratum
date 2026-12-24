#!/usr/bin/env python3
"""Diagnostic for a local optimized Stratum build, not a production fleet.

Starts only disposable unprivileged loopback agents and server. No host
package, service, module execution, enrollment to real servers or external
connections. Results are JSON lines, with temporary private logs under core/target.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import ssl
import statistics
import sys
import subprocess
import tempfile
import time
import urllib.request

from measure_agent import parse_stat, summarize
from fleet_context import capture, valid_token
from fleet_metrics import (SCALES, MIN_AVAILABLE_KIB, parse_available,
                           required_available_kib, parse_io, io_delta, select_binaries)

repo=Path(__file__).resolve().parents[2]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--agents',type=int,choices=SCALES,required=True)
parser.add_argument('--seconds',type=int,choices=(30,60),default=30)
parser.add_argument('--binary',type=Path,help='one existing optimized executable for both roles (default: core/target/release/stratum-core)')
parser.add_argument('--server-binary',type=Path,help='existing optimized server executable (requires --agent-binary)')
parser.add_argument('--agent-binary',type=Path,help='existing optimized agent executable (requires --server-binary)')
parser.add_argument('--series',help='optional shared 32 lowercase hex random comparison ID (not a machine identifier)')
parser.add_argument('--keep-fixture',action='store_true',help='retain synthetic fixture after success')
args=parser.parse_args()
if args.series is not None and not valid_token(args.series):
    parser.error("series must be a random 32-character lowercase hexadecimal token")
try:
    diagnostic_context=capture()
except (ValueError,OSError) as error:
    parser.error(str(error))
diagnostic_id=secrets.token_hex(16)
if not __debug__:
    parser.error("assertions must be enabled for diagnostic verification")
try:
    server_source,agent_source=select_binaries(repo/'core/target/release/stratum-core',
        binary=args.binary,server=args.server_binary,agent=args.agent_binary)
except ValueError as error:
    parser.error(str(error))
server_source,agent_source=server_source.resolve(),agent_source.resolve()
if os.getuid()==0 or any(not path.is_file() or not os.access(path,os.X_OK)
                         for path in (server_source,agent_source)):
    parser.error('run unprivileged after building the local release executable(s)')

def available_kib():
    return parse_available(Path('/proc/meminfo').read_text())

try:
    if available_kib()<required_available_kib(args.agents):
        parser.error('insufficient available memory for chosen disposable fleet')
except (ValueError,OSError) as error:
    parser.error(str(error))
target=repo/'core/target'
target.mkdir(exist_ok=True)
work=Path(tempfile.mkdtemp(prefix=f'fleet-{args.agents}-',dir=target))
# Freeze the exact executables used by the fixture; a later source build
# cannot replace them mid-run. Separate inode for server PSS, one agent inode
# shared by all agent processes. In single-binary mode copy the first snapshot.
agent_binary=work/'agent-core';shutil.copyfile(agent_source,agent_binary);agent_binary.chmod(0o700)
server_binary=work/'server-core'
shutil.copyfile(agent_binary if os.path.samefile(server_source,agent_source) else server_source,
                server_binary);server_binary.chmod(0o700)
assert not os.path.samefile(server_binary,agent_binary)

def binary_sha256(path):
    digest=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024), b''):digest.update(block)
    return digest.hexdigest()

fingerprints={'server_sha256':binary_sha256(server_binary),'agent_sha256':binary_sha256(agent_binary)}
if fingerprints['server_sha256']==fingerprints['agent_sha256']:
    fingerprints['binary_sha256']=fingerprints['server_sha256']
clean={k:v for k,v in os.environ.items() if not k.startswith('STRATUM_')}

def run(command):
    return subprocess.run(command,cwd=work,check=True,capture_output=True)

run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','1','-subj','/CN=Disposable fleet CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign'])
run(['openssl','req','-new','-newkey','rsa:2048','-nodes','-keyout','server.key','-out','server.csr','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1'])
run(['openssl','x509','-req','-in','server.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-days','1','-copy_extensions','copy','-out','server.pem'])
admin=secrets.token_hex(32)
ids=[f'pc-{n:03d}' for n in range(args.agents)]
tokens={name:secrets.token_hex(32) for name in ids}
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
url=f'https://127.0.0.1:{port}'
context=ssl.create_default_context(cafile=str(work/'ca.pem'))
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))

def api(path,method='GET',body=None,key=None):
    headers={'Authorization':'Bearer '+admin,'Content-Type':'application/json'}
    if key:headers['Idempotency-Key']=key
    req=urllib.request.Request(url+path,data=None if body is None else json.dumps(body).encode(),method=method,headers=headers)
    with opener.open(req,timeout=5) as response:
        data=response.read(); return response.status,json.loads(data) if data else None

def stop(process):
    if process is None:return
    if process.poll() is None:process.terminate()
    try:process.wait(timeout=5)
    except subprocess.TimeoutExpired:process.kill();process.wait()

agents={}

def start_agent(name):
    assert available_kib() >= MIN_AVAILABLE_KIB, "memory safety threshold"
    assert name not in agents
    env={**clean,'STRATUM_CORE_URL':url,'STRATUM_CORE_CA_CERT':str(work/'ca.pem'),
         'STRATUM_CORE_AGENT_TOKEN':tokens[name],'STRATUM_CORE_AGENT_DB':str(work/f'{name}.sqlite'),
         'STRATUM_CORE_INVENTORY_GRANT':'inventory.read'}
    with (work/f'{name}.log').open('a') as log:
        agents[name]=subprocess.Popen([agent_binary,'agent-run'],env=env,stdout=log,stderr=log)

def verify_running():
    assert available_kib() >= MIN_AVAILABLE_KIB, "memory safety threshold"
    for name,process in agents.items():
        assert process.poll() is None,f'agent {name} exited: {work}'

def wait_connected():
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        verify_running()
        devices=api('/v1/devices?group=lab')[1]
        if len(devices)==len(ids) and all(row['last_seen_at'] is not None for row in devices):return
        time.sleep(.25)
    raise RuntimeError(f'agent connection deadline: {work}')

def enqueue(key,expected_code=201):
    code,value=api('/v1/tasks','POST',{'group':'lab','action':{'type':'inventory'},'expected_devices':ids},key)
    assert code==expected_code,(code,value)
    assert len(value['task_ids'])==len(ids) and len(set(value['task_ids']))==len(ids)
    return value

def wait_applied(batch,required,offline=()):
    deadline=time.monotonic()+30
    required=set(required);offline=set(offline)
    while time.monotonic()<deadline:
        verify_running()
        rows=api('/v1/tasks?group=lab&batch_id='+str(batch['batch_id']))[1]
        assert len(rows)==len(ids) and {r['device'] for r in rows}==set(ids)
        assert all(r['status']!='failed' for r in rows),[(r['device'],r['detail']) for r in rows if r['status']=='failed']
        if all(r['status']=='applied' and r['attempt']==1 for r in rows if r['device'] in required):
            assert all(r['status']=='queued' and r['attempt']==0 for r in rows if r['device'] in offline),rows
            return rows
        time.sleep(.25)
    raise RuntimeError(f'batch deadline: {work}')

def sample(process):
    assert process.poll() is None
    proc=Path('/proc')/str(process.pid)
    observed=parse_stat((proc/'stat').read_text())
    smaps=(proc/'smaps_rollup').read_text()
    pss=int(next(line.split()[1] for line in smaps.splitlines() if line.startswith('Pss:')))
    return time.monotonic(),observed,pss,parse_io((proc/'io').read_text())

def idle_measure(process):
    time.sleep(12)
    verify_running()
    wal=work/'server.sqlite-wal'
    wal_before=wal.stat().st_size if wal.exists() else 0
    samples=[sample(process)]; start=samples[0][0]
    for i in range(1,args.seconds//2+1):
        delay=start+2*i-time.monotonic()
        if delay>0:time.sleep(delay)
        verify_running();samples.append(sample(process))
    first,last=samples[0],samples[-1]
    page_size=os.sysconf('SC_PAGE_SIZE')
    cpu,_,_=summarize(first[1],last[1],last[0]-first[0],os.sysconf('SC_CLK_TCK'),page_size)
    wal_after=wal.stat().st_size if wal.exists() else 0
    delta=io_delta(first[3],last[3])
    # Agent PSS is sampled after the server window, avoiding sampling load in
    # the measured interval. These agents share code pages on one Linux host.
    per_agent=[sample(agent) for agent in agents.values()]
    return {'seconds':round(last[0]-first[0],3),'samples':len(samples),
            'server_cpu_pct_one_core':round(cpu,4),
            'server_rss_median_kib':statistics.median(s[1].rss_pages*page_size//1024 for s in samples),
            'server_pss_median_kib':statistics.median(s[2] for s in samples),
            **{f'server_{key}_delta':value for key,value in delta.items()},
            'sqlite_wal_size_before':wal_before,'sqlite_wal_size_after':wal_after,
            'agent_rss_median_kib':statistics.median(s[1].rss_pages*page_size//1024 for s in per_agent),
            'agent_pss_median_kib':statistics.median(s[2] for s in per_agent),
            'all_agents_pss_sum_kib':sum(s[2] for s in per_agent)}

def server_env():
    return {**clean,'STRATUM_CORE_ADMIN_TOKEN':admin,'STRATUM_CORE_BACKEND':'sqlite',
            'STRATUM_CORE_BIND':f'127.0.0.1:{port}','STRATUM_CORE_DB':str(work/'server.sqlite'),
            'STRATUM_CORE_TLS_CERT':str(work/'server.pem'),'STRATUM_CORE_TLS_KEY':str(work/'server.key')}

with (work/'server.log').open('w') as log:
    server=subprocess.Popen([server_binary,'server'],env=server_env(),stdout=log,stderr=log)
try:
    for _ in range(100):
        if server.poll() is not None:raise RuntimeError(f'server exited: {work}')
        try:
            if api('/v1/groups')[0]==200:break
        except OSError:time.sleep(.1)
    else:raise RuntimeError('server not ready')
    assert api('/v1/groups','POST',{'id':'lab'})[0]==201
    for name in ids:
        assert api('/v1/devices','POST',{'id':name,'group':'lab','token':tokens[name]})[0]==201
    for name in ids:start_agent(name)
    wait_connected()
    print(json.dumps({'agents':len(ids),'stage':'connected','diagnostic_schema':2,'run_id':diagnostic_id,'series':args.series,'context':diagnostic_context,**fingerprints}),flush=True)
    idle=idle_measure(server); print(json.dumps({'agents':len(ids),'stage':'idle',**idle}),flush=True)
    start=time.monotonic(); first=enqueue('first'); wait_applied(first,ids)
    first_seconds=round(time.monotonic()-start,3)
    print(json.dumps({'agents':len(ids),'stage':'first_batch','applied':len(ids),'seconds':first_seconds}),flush=True)
    online=ids[:len(ids)//2]; offline=ids[len(ids)//2:]
    for name in offline:stop(agents.pop(name))
    start=time.monotonic(); second=enqueue('second'); wait_applied(second,online,offline)
    online_seconds=round(time.monotonic()-start,3)
    print(json.dumps({'agents':len(ids),'stage':'half_offline','applied':len(online),'queued':len(offline),'seconds':online_seconds}),flush=True)
    start=time.monotonic()
    for name in offline:start_agent(name)
    wait_applied(second,ids)
    rejoin_seconds=round(time.monotonic()-start,3)
    assert enqueue('second',expected_code=200)==second
    # A single unfiltered response is limited to 200 rows; each tested batch is smaller.
    all_tasks=(api('/v1/tasks?group=lab&batch_id='+str(first['batch_id']))[1]
               +api('/v1/tasks?group=lab&batch_id='+str(second['batch_id']))[1])
    assert len(all_tasks)==2*len(ids) and all(t['status']=='applied' and t['attempt']==1 for t in all_tasks)
    print(json.dumps({'agents':len(ids),'stage':'rejoined','applied':len(ids),'seconds':rejoin_seconds,'idempotent_replay':True}),flush=True)
finally:
    for process in agents.values():stop(process)
    stop(server)
# Inspect only the disposable fixture DB after stopping the server.
with sqlite3.connect(f'file:{work / "server.sqlite"}?mode=ro',uri=True) as db:
    counts=db.execute("SELECT t.id,count(e.id) FROM tasks t LEFT JOIN events e ON e.event='task.applied' AND e.object=CAST(t.id AS TEXT) AND e.attempt=1 AND e.actor='agent/' || t.device_id GROUP BY t.id").fetchall()
    assert len(counts)==2*len(ids) and all(count==1 for _,count in counts),counts
assert capture()==diagnostic_context, 'diagnostic context changed during run'
print(json.dumps({'agents':len(ids),'stage':'complete','tasks':len(counts),'exactly_once_audit':True,'scope':'Same-host Linux loopback SQLite diagnostic; not ALT production acceptance'}),flush=True)

if args.keep_fixture:
    print(f'Private diagnostic fixture: {work}', file=sys.stderr)
else:
    shutil.rmtree(work)
