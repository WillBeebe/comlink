#!/usr/bin/env python3
"""Isolated, inference-free component ramp; never a public API capacity claim."""
import argparse, hashlib, json, os, pathlib, platform, signal, subprocess, time

def cpu_seconds(raw):
    days, sep, rest = raw.partition('-')
    day_seconds = int(days) * 86400 if sep else 0
    value = 0
    for n in (rest if sep else raw).split(':'):
        value = value * 60 + float(n)
    return day_seconds + value

def sample(root):
    rows = subprocess.check_output(['ps', '-axo', 'pid=,ppid=,pgid=,rss=,time='], text=True)
    rows = [line.split() for line in rows.splitlines()]
    descendants = {root}
    while True:
        expanded = descendants | {int(row[0]) for row in rows if int(row[1]) in descendants}
        if expanded == descendants: break
        descendants = expanded
    return {int(r[0]): (int(r[3])*1024, cpu_seconds(r[4])) for r in rows if int(r[0]) in descendants or int(r[2]) == root}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--test-binary',required=True);p.add_argument('--switch',required=True);p.add_argument('--codec',required=True)
    p.add_argument('--out',type=pathlib.Path,required=True)
    p.add_argument('--counts',default='4096,16384,65536,262144,524288,1000000')
    p.add_argument('--rounds',type=int,default=10);p.add_argument('--timeout',type=int,default=180)
    p.add_argument('--max-rss-gib',type=float,default=6)
    args=p.parse_args();args.out.mkdir(parents=True,exist_ok=False)
    hashes={name:hashlib.sha256(pathlib.Path(getattr(args,name)).read_bytes()).hexdigest() for name in ['test_binary','switch','codec']}
    for n in map(int,args.counts.split(',')):
        evidence=args.out/f'{n}.json';log=args.out/f'{n}.log'
        env=dict(os.environ,COMLINK_MAX_SESSIONS=str(n),COMLINK_SWITCH_RPS='1000000',COMLINK_AGENT_RPS='1000000',COMLINK_CALL_RPS='1000000',COMLINK_SCALE_AGENTS=str(n),COMLINK_SCALE_ROUNDS=str(args.rounds),COMLINK_SCALE_EVIDENCE=str(evidence),COMLINK_TEST_SWITCH=args.switch,COMLINK_TEST_CODEC=args.codec,ERL_CRASH_DUMP='/dev/null',ERL_CRASH_DUMP_SECONDS='0')
        start=time.monotonic();peak=0;cpu={};reason=None
        with log.open('wb') as output:
            child=subprocess.Popen([args.test_binary,'-test.run=^TestEncryptedSwitchScale$','-test.v','-test.timeout=12m'],env=env,stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                while child.poll() is None:
                    rows=sample(child.pid);peak=max(peak,sum(v[0] for v in rows.values()))
                    for pid,(_,seconds) in rows.items():cpu[pid]=max(cpu.get(pid,0),seconds)
                    if peak>args.max_rss_gib*1024**3:reason='load-generator host memory boundary'
                    if time.monotonic()-start>args.timeout:reason='benchmark wall deadline'
                    if reason:break
                    time.sleep(1)
            finally:
                if child.poll() is None:
                    os.killpg(child.pid,signal.SIGTERM)
                    try:child.wait(timeout=5)
                    except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait()
                # A test failure must not leave codec descendants behind.
                for pid in sample(child.pid):
                    try:os.kill(pid,signal.SIGKILL)
                    except ProcessLookupError:pass
        result=json.loads(evidence.read_text()) if evidence.exists() else {}
        result.update(agents=n,exit_code=child.returncode,stop_reason=reason,wall_s=time.monotonic()-start,sampled_peak_combined_rss_bytes=peak,sampled_combined_cpu_seconds=sum(cpu.values()),host=platform.platform(),logical_cpus=os.cpu_count(),artifact_sha256=hashes,resource_sampling_seconds=1)
        evidence.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result),flush=True)
        if child.returncode or reason:break
        if result.get('p99_ms',0)>5000:
            print('Stopping ramp: encrypted component p99 exceeds the five-second action interval.',flush=True);break
if __name__=='__main__':main()
