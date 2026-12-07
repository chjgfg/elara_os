"""Service manager acceptance: source-bound, full command receipts, target-only experiments."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
import time
import transport
import experiments
import linux as service_linux
import isolation
import compatibility
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/service-manager'
OUT.mkdir(parents=True, exist_ok=True)
(OUT/'temp').mkdir(exist_ok=True)
for name in ['TEMP','TMP','TMPDIR']:os.environ[name]=str(OUT/'temp')
# Match the current mainline native acceptance environment for network fixtures.
# This is a host test-thread stack, independent of the kernel's 64 KiB trap stack.
os.environ['RUST_MIN_STACK']='16777216'
isolation.cargo_home(ROOT,OUT)
sys.path.insert(0, str(ROOT / 'tools/user_runtime'))
spec = importlib.util.spec_from_file_location('user_acceptance', ROOT / 'tools/user_runtime/acceptance.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
a.OUTPUT = OUT
os.environ['CARGO_TARGET_DIR'] = str(OUT / 'cargo')
os.environ['ZIG_LOCAL_CACHE_DIR'] = str(OUT / 'zig-cache')
os.environ['ZIG_GLOBAL_CACHE_DIR'] = str(OUT / 'zig-global-cache')
save, require, digest = a.save, a.require, a.digest
BASELINE = '61a975a06b9e230768ccf18517926eaa9035fa84'
INTEGRATION_BASELINE = '5fe0ff407e427e32961f0d0b4ddd1c33a344e0b7'
CAPTURE = a.capture
COMMANDS = []
PHASE = ''
SOURCE = ''
ORIGINAL_SNAPSHOT = a.snapshot
def record(result):
    result['source_sha256']=SOURCE
    COMMANDS.append(result)
    save(OUT / ('commands-' + PHASE + '.json'), COMMANDS)

def capture(args, **kw):
    return transport.capture(args, root=ROOT, record=record, require=require, **kw)
a.capture = capture
a.base.capture = capture
def snapshot():
    source = ORIGINAL_SNAPSHOT()
    for path in sorted((ROOT/'tools/service_manager').glob('*.ps1')):
        source['files'].append(dict(path=path.relative_to(ROOT).as_posix(),bytes=path.stat().st_size,sha256=digest(path)))
    source['files'].sort(key=lambda entry: entry['path'])
    source['count'] = len(source['files'])
    source['sha256'] = hashlib.sha256(chr(10).join(f"{p['path']}:{p['bytes']}:{p['sha256']}" for p in source['files']).encode()).hexdigest()
    return source

a.snapshot = snapshot

def test(args, **kw):
    result = capture(args, **kw)
    names = re.findall(r'^test (\S+) \.\.\.', result['stdout'], re.M)
    summaries = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored', result['stdout'])
    require(len(summaries) == 1 and tuple(map(int, summaries[0])) == (len(names), 0, 0) and names, 'test identities or summary mismatch')
    result.update(passed=len(names), failed=0, ignored=0, test_names=names)
    return result
def policy():
    before = snapshot()
    workspace = isolation.source_workspace(ROOT, OUT, before, require)
    env = os.environ.copy()
    env['CARGO_TARGET_DIR'] = str(OUT / 'workspace-cargo' / before['sha256'])
    dependencies = capture(['cargo','build','--offline','--locked','--lib','--message-format=json-render-diagnostics'],env=env,cwd=workspace)
    artifacts = [json.loads(line) for line in dependencies['stdout'].splitlines() if line.startswith('{')]
    protocol = [Path(name) for item in artifacts if item.get('reason') == 'compiler-artifact' and item.get('target',{}).get('name') == 'smoltcp' for name in item['filenames'] if name.endswith('.rlib')]
    require(len(protocol) == 1, 'exact locked smoltcp artifact required')
    library = protocol[0]
    flags = ['--extern','smoltcp='+str(library),'-L','dependency='+str(library.parent)]
    binary = OUT / 'policy-tests.exe'
    build = capture(['rustc', '--edition', '2021', '-D', 'warnings', *flags, '--test', ROOT/'tests/service_manager/harness.rs', '-o', binary])
    no_std = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--crate-type', 'lib', ROOT/'src/user_runtime/harness.rs', '-o', OUT/'libuser.rlib'])
    result = a.test([binary, '--test-threads=1', '--nocapture'])
    require(before == snapshot(), 'source changed')
    save(OUT/'policy.json', dict(source=before, dependencies=dependencies, protocol=dict(path=str(library),sha256=digest(library),flags=flags), build=build, no_std=no_std, result=result))
def windows():
    before = snapshot()
    workspace = isolation.source_workspace(ROOT, OUT, before, require)
    env = os.environ.copy()
    env['CARGO_TARGET_DIR'] = str(OUT / 'workspace-cargo' / before['sha256'])
    paths=[*sorted((ROOT/'src/service_manager').glob('*.rs')),*sorted((ROOT/'tests/service_manager').glob('*.rs')),ROOT/'tools/service_manager/rustc_wrapper.rs',*[ROOT/p for p in ['src/lib.rs','src/user_runtime/mod.rs','src/user_runtime/harness.rs','src/user_runtime/tests.rs','src/user_runtime/program.rs','src/user_runtime/process.rs','src/user_runtime/baremetal/main.rs','src/memory/virtual_memory.rs','src/task_runtime/policy/preempt.rs','src/task_runtime/policy/bandwidth.rs']]]
    report = dict(source=before, format=capture(['rustfmt','--edition','2021','--config','skip_children=true','--check',*paths]), results=[])
    report['clippy'] = capture(['cargo','clippy','--offline','--locked','--all-targets','--','-D','warnings'], env=env, cwd=workspace)
    report['large_clippy'] = capture(['cargo','clippy','--offline','--locked','--all-targets','--features','large-exec','--','-D','warnings'], env=env, cwd=workspace)
    report['large_service_tests'] = test(['cargo','test','--offline','--locked','--lib','--features','large-exec','service_manager','--','--test-threads=1','--nocapture'], env=env, cwd=workspace)
    for filt in ['service_manager::','user_runtime::','memory::','task_runtime::','network::','network_runtime::']:
        report['results'].append(test(['cargo','test','--offline','--locked','--lib',filt,'--','--test-threads=1','--nocapture'], env=env, cwd=workspace))
    report['build'] = capture(['cargo','build','--offline','--locked'], env=env, cwd=workspace)
    isolation.source_workspace(ROOT, OUT, before, require)
    require(before == snapshot(), 'source changed')
    save(OUT/'windows.json', report)
def build_kernel():
    before = snapshot()
    binary = a.build_kernel(features=['service-manager'])
    sdk = ROOT/'src/user_runtime/sdk'
    flags = [a.ZIG,'cc','-target','x86_64-linux-musl','-nostdlib','-ffreestanding','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone','-Oz','-g0','-Werror','-Wall','-Wextra','-fPIC','-ffunction-sections','-fdata-sections','-fvisibility=hidden','-shared','-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
    for name, source, extra in [('init','init.c',[]),('service-a','service.c',['-DSERVICE_ROLE=1']),('service-b','service.c',['-DSERVICE_ROLE=2'])]:
        capture([*flags,*extra,sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',ROOT/'src/service_manager'/source,'-o',OUT/'users'/name])
        require((OUT/'users'/name).stat().st_size<=16384,'service image too large')
    require(digest(OUT/'users/service-a') != digest(OUT/'users/service-b'), 'independent ELF services required')
    require(before == snapshot(), 'source changed')
    report=json.loads((OUT/'kernel-build.json').read_text(encoding='utf-8'))
    report['users']={n:dict(bytes=(OUT/'users'/n).stat().st_size,sha256=digest(OUT/'users'/n)) for n in ['init','service-a','service-b']}
    report['integration_builds'] = {}
    for name, features in [('default',[]),('network-shell',['network-shell-probe']),('large-exec',['large-exec'])]:
        output = OUT/'integration-kernels'/name
        a.build_kernel(output=output,features=features)
        report['integration_builds'][name] = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    require(before == snapshot(), 'source changed during integration builds')
    save(OUT/'kernel-build.json',report)
    return binary
def definition(name, mode, *, requires='-', after='-', restart='never', kind='daemon', path='/bin/service-a', start=100, stop=15):
    return f'{name}|{path}|{kind}|'+('completed' if kind=='task' else 'notify')+f'|{restart}|{start}|{stop}|2|8|3|500|64|10|81920|/home|{after}|{requires}|service,{mode}|SERVICE_ENV=explicit'
def volume():
    config='\n'.join([
        definition('prepare','task',kind='task'),
        definition('alpha','tree',requires='prepare'),
        definition('beta','normal',requires='alpha',path='/bin/service-b'),
        definition('crash','crash',restart='failure'),
        definition('stubborn','stubborn',path='/bin/service-b'),
        definition('storm','storm',restart='always'),
        definition('late','late',start=10,stop=25),
        definition('missing','normal',requires='beta',path='/bin/missing'),
    ])+'\n'
    commands='''start beta
wait prepare 4
wait alpha 3
wait beta 3
status alpha
status beta
mark SERVICE_DEPENDENCY_READY_OK
restart beta
wait beta 3
stop missing
start missing
wait missing 8
assert-failed missing
status beta
wait beta 3
stop-all
wait alpha 7
wait beta 7
resources
start missing
wait missing 8
wait alpha 7
wait beta 7
resources
start crash
wait crash 3
sleep 80
wait crash 3
assert-restarted crash
stop crash
wait crash 7
resources
start stubborn
wait stubborn 3
stop stubborn
wait stubborn 7
assert-forced stubborn
resources
start storm
wait storm 8
assert-storm storm
resources
start late
wait late 7
assert-failed late
resources
start beta
wait beta 3
fault alpha
wait beta 7
wait alpha 8
resources
start beta
wait beta 3
stop-all
wait beta 7
wait alpha 7
resources
mark SERVICE_REPEAT_LIFECYCLE_OK
quit
'''
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as tar:
        entries=[('bin/prog',(OUT/'app/x86_64-unknown-none/release/elara-user-fixture').read_bytes(),0o111),('home/input',b'disk-input!\n',0o444),('etc/services',config.encode(),0o444),('etc/init.commands',commands.encode(),0o444)]
        for p in (OUT/'users').iterdir():
            if p.is_file() and p.suffix not in ['.o']:
                entries.append((('lib/' if p.suffix=='.so' else 'bin/')+p.name,p.read_bytes(),0o111))
        for name,payload,mode in entries:
            info=tarfile.TarInfo(name);info.size=len(payload);info.mode=mode;info.mtime=0
            tar.addfile(info,io.BytesIO(payload))
    return stream.getvalue()
def baremetal(cpu='max'):
    before=snapshot();manifest=json.loads((OUT/'kernel-build.json').read_text(encoding='utf-8'))
    require(manifest['source']==before,'stale kernel source')
    binary=ROOT/manifest['artifact']['path'];require(digest(binary)==manifest['artifact']['sha256'],'kernel changed')
    for n,v in manifest['users'].items():require(digest(OUT/'users'/n)==v['sha256'],'service ELF changed')
    disk=OUT/('services-avx.raw' if cpu=='max' else 'services-sse.raw')
    archive=volume();require(len(archive)<=1048576,'boot volume capacity')
    with disk.open('wb') as f:f.truncate(16*1048576);f.seek(1048576);f.write(archive)
    args=[a.QEMU,'-machine','pc','-accel','tcg','-cpu',cpu,'-smp','2','-m','20M','-object','memory-backend-ram,id=mem0,size=10M','-object','memory-backend-ram,id=mem1,size=10M','-numa','node,nodeid=0,cpus=0,memdev=mem0','-numa','node,nodeid=1,cpus=1,memdev=mem1','-numa','dist,src=0,dst=1,val=21','-drive',f'file={disk},format=raw,if=ide,index=0,cache=writeback','-display','none','-serial','stdio','-monitor','none','-no-reboot','-net','none','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',binary]
    a.UART_COMMANDS=['echo "hello shell"','cat /home/input','cat /missing','put /data/shell "hello data"','append /data/shell again','cat /data/shell','run /bin/linked','exec /bin/linked']
    result=[]
    for boot in range(2):
        run=transport.vm(args,root=ROOT,record=record,require=require,commands=a.UART_COMMANDS)
        require(not a.kernel_failed(run['stdout']),'kernel failure')
        for marker in ['SERVICE_INIT_RING3_RUNNING','SERVICE_DEPENDENCY_READY_OK','SERVICE_RESTART_IDENTITY_OK','SERVICE_FORCED_EXIT_OK','SERVICE_STORM_SUPPRESSED','SERVICE_REPEAT_LIFECYCLE_OK','SERVICE_INIT_COMPLETE','SERVICE_ACCEPTANCE_OK']:
            require(marker in run['stdout'],'missing marker: '+marker)
        require(('DATA_CREATED' if boot==0 else 'DATA_RETAINED') in run['stdout'],'persistent boot identity')
        require(f'SERVICE_BOOT_EPOCH {boot+1}\n' in run['stdout'], 'durable service epoch')
        require(re.findall(r'^PASS (\S+)',run['stdout'],re.M)==a.SCENARIOS+['service_init_ring3_supervision_reboot_reclaim'],'unified regression scenarios changed')
        result.append(run)
        require(before==snapshot(),'source changed during VM')
        with disk.open('rb')as f:f.seek(1048576);require(f.read(len(archive))==archive,'configuration archive changed')
    identities=[re.findall(r'SERVICE_STATUS alpha phase=3 generation=(\d+) pid=(\d+)',r['stdout'])[0]for r in result]
    require(all(a!=b for a,b in zip(*identities)), 'boot reused generation or service PID')
    save(OUT/('baremetal.json' if cpu=='max' else 'baremetal-sse.json'),dict(source=before,results=result,kernel_sha256=digest(binary),archive_sha256=hashlib.sha256(archive).hexdigest(),disk_sha256=digest(disk),cpu=cpu))
def report():
    source=snapshot();phases=['policy','windows','linux-build','linux','kernel-build','baremetal','baremetal-sse','negative','compatibility']
    results={p:json.loads((OUT/(p+'.json')).read_text(encoding='utf-8'))for p in phases}
    require(all(r['source']==source for r in results.values()),'mixed source receipts')
    commands={p:json.loads((OUT/f'commands-{p}.json').read_text(encoding='utf-8'))for p in ['policy','windows','linux','build-kernel','baremetal','baremetal-sse','negative','compatibility']}
    require(all(c['source_sha256']==source['sha256'] for phase in commands.values()for c in phase),'mixed source command logs')
    receipt=dict(module='service_manager',baseline=BASELINE,integration_baseline=INTEGRATION_BASELINE,status='complete_with_documented_bounds',source=source,phases=results,commands=commands)
    path=ROOT/'docs/service-manager-acceptance-2026-12-07.json'
    encoded=(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n').encode('utf-8')
    path.write_bytes(encoded)
    raw=path.read_bytes();restored=json.loads(raw)
    require(restored==receipt,'full object import mismatch')
    again=json.dumps(restored,ensure_ascii=False,indent=2)+'\n'
    require(again.encode()==raw,'byte/hash roundtrip mismatch')
    print('SERVICE_RECEIPT_ROUNDTRIP_OK',len(raw),hashlib.sha256(raw).hexdigest(),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('phase',choices=['policy','windows','linux','build-kernel','baremetal','baremetal-sse','negative','compatibility','report']);parser.add_argument('--platform-tools',type=Path,default=ROOT/'target/platform-tools');opt=parser.parse_args();PHASE=opt.phase
    a.QEMU=opt.platform_tools/'qemu-20260811/qemu-system-x86_64.exe';a.ZIG=opt.platform_tools/'zig-x86_64-windows-0.14.1/zig.exe'
    SOURCE=snapshot()['sha256']
    if opt.phase in ['build-kernel','baremetal','baremetal-sse']:require(a.QEMU.is_file() and a.ZIG.is_file(),'verified platform tools required')
    {'policy':policy,'windows':windows,'linux':lambda:service_linux.run(ROOT,OUT,opt.platform_tools,a,capture,snapshot),'build-kernel':build_kernel,'baremetal':baremetal,'baremetal-sse':lambda:baremetal('qemu64,+nx'),'negative':lambda:experiments.run(ROOT,OUT,snapshot,capture,require,save),'compatibility':lambda:compatibility.run(ROOT,OUT,INTEGRATION_BASELINE,capture,snapshot,save,require,record),'report':report}[opt.phase]()
