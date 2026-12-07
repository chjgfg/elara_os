"""Diagnostics acceptance; all generated data stays in target/diagnostics."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tarfile
import threading
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/diagnostics'
OUT.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location('user_acceptance', ROOT/'tools/user_runtime/acceptance.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
TOOLS = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
for name in ('QEMU', 'ZIG'):
    candidate = TOOLS / ('qemu-20260811/qemu-system-x86_64.exe' if name == 'QEMU' else 'zig-x86_64-windows-0.14.1/zig.exe')
    if not candidate.is_file(): raise RuntimeError(f'missing existing tool: {candidate}')
    setattr(a, name, candidate)
    setattr(a.base, name, candidate)
a.OUTPUT = OUT
capture, save, require, digest = a.capture, a.save, a.require, a.digest
original_capture = capture
COMMANDS = []
def capture(args, **kwargs):
    result = original_capture(args, **kwargs)
    COMMANDS.append(result)
    return result
a.capture = capture
a.base.capture = capture
original_users = a.build_users

def users(root, output):
    original_users(root, output)
    sdk = root/'src/user_runtime/sdk'
    destination = output/'users'
    flags = [a.ZIG, 'cc', '-target', 'x86_64-linux-musl', '-nostdlib', '-ffreestanding',
        '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
        '-mno-red-zone', '-Oz', '-g', '-Werror', '-Wall', '-Wextra', '-fPIC',
        '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
        '-Wl,-e,_start,--gc-sections,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
    for name, source in [('diag','main.c'),('diag-admin','admin.c'),('diag-admin-check','admin-check.c'),('diag-check','checks.c'),
                         ('diag-sample-workload','sample.c')]:
        elf = destination/(name+'.elf')
        capture([*flags, sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
            root/'src/user_runtime/apps/diagnostics'/source, '-o', elf])
        image = bytearray(elf.read_bytes())
        offset, count = struct.unpack_from('<Q', image, 32)[0], struct.unpack_from('<H', image, 56)[0]
        end = max([64, offset+56*count] + [start+size for kind, flags, start, va, pa, size, memory, align in
            [struct.unpack_from('<IIQQQQQQ', image, offset+56*i) for i in range(count)] if kind != 0])
        struct.pack_into('<Q', image, 40, 0)
        struct.pack_into('<HHH', image, 58, 0, 0, 0)
        (destination/name).write_bytes(image[:end])
        require(end <= 16*1024, f'{name} exceeds original ELF capacity: {end}')
a.build_users = users

def build(name='normal', features=(), reuse_users=False):
    output = OUT/name
    source = a.snapshot()
    build_id = hashlib.sha256((source['sha256']+','.join(features)).encode()).hexdigest()
    os.environ['ELARA_DIAGNOSTICS_BUILD'] = build_id
    COMMANDS.clear()
    if reuse_users: a.build_users = lambda root, output: None
    try:
        binary = a.build_kernel(output=output, features=features)
    finally:
        a.build_users = users
    require(source == a.snapshot(), 'source changed during build; rebuild frozen inputs')
    save(output/'build-commands.json',{'commands':COMMANDS})
    elf = output/'kernel/x86_64-unknown-none/release/elara-user-kernel'
    symbols = {'schema':'elara.diagnostics.symbols.v1','build':build_id,
        'images':[{'name':'kernel','sha256':digest(elf),'load_bias':0}]}
    save(output/'symbols.json', symbols)
    save(output/'symbols-diag.json', {'schema':'elara.diagnostics.symbols.v1',
        'build':digest(output/'users/diag'),'images':[{'name':'diag','sha256':digest(output/'users/diag.elf'),'load_bias':0x40000000}]})
    save(output/'symbols-diag-sample-workload.json', {
        'schema':'elara.diagnostics.symbols.v1',
        'build':digest(output/'users/diag-sample-workload'),
        'images':[{'name':'diag-sample-workload',
                   'sha256':digest(output/'users/diag-sample-workload.elf'),
                   'load_bias':0x40000000}]})
    artifacts = [binary, elf, output/'app/x86_64-unknown-none/release/elara-user-fixture',
        output/'symbols.json', output/'symbols-diag.json',
        output/'symbols-diag-sample-workload.json',
        output/'kernel-build.json', output/'build-commands.json']
    artifacts += sorted(p for p in (output/'users').iterdir() if p.is_file())
    save(output/'identity.json', {'source':source,'build':build_id,'features':list(features),
        'artifacts':[{'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':digest(p)} for p in artifacts]})
    return binary

def disk_image(output):
    path = output/('primary-'+digest(output/'kernel.bin')[:16]+'.raw')
    if path.exists(): return path
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        files = [('bin/prog', output/'app/x86_64-unknown-none/release/elara-user-fixture')]
        files += [('bin/'+name, output/'users'/name) for name in
            ['linked','interpreted','sdk','kthreads','exec_threads','shell','completion','diag','diag-admin','diag-admin-check','diag-check','diag-sample-workload']]
        files += [('lib/'+name, output/'users'/name) for name in
            ['ld-elara.so','life.so','plugin.so','libsample.so','libsecond.so','libthird.so','libfourth.so']]
        for name, source in files:
            payload=source.read_bytes(); info=tarfile.TarInfo(name);info.size=len(payload);info.mode=0o111;info.mtime=0
            archive.addfile(info,io.BytesIO(payload))
        payload=b'disk-input!\n';info=tarfile.TarInfo('home/input');info.size=len(payload);info.mode=0o444
        archive.addfile(info,io.BytesIO(payload))
    volume=stream.getvalue();require(len(volume)<=1024*1024,'boot volume capacity')
    with path.open('wb') as f:
        f.truncate(16*1024*1024);f.seek(1024*1024);f.write(volume)
    return path

def run(name='normal', commands=None, expected=33, store=None, development=False, no_secondary=False):
    output=OUT/name;binary=output/'kernel.bin'
    identity=json.loads((output/'identity.json').read_text(encoding='utf-8'))
    require(development or identity['source']==a.snapshot(),'source changed since build')
    for artifact in identity['artifacts']:
        require(digest(ROOT/artifact['path'])==artifact['sha256'],'artifact changed')
    primary=disk_image(output)
    secondary=Path(store) if store else output/'diagnostics.raw'
    if not secondary.exists():
        with secondary.open('wb') as f:f.truncate(1024*1024)
    default_commands = commands is None
    commands=commands if commands is not None else [
        '/bin/diag status','/bin/diag log hello-diagnostics','/bin/diag events --limit 6','/bin/diag stats','/bin/diag snapshot',
        '/bin/diag trace start','/bin/diag trace show','/bin/diag trace stop',
        '/bin/diag trace start --kind 4096',
        '/bin/diag profile start','/bin/diag profile stop',
        '/bin/diag-sample-workload',
        '/bin/diag events --kind 4096 --limit 6 --hex',
        '/bin/diag profile report','/bin/diag events --kind 4096 --limit 6',
        '/bin/diag thaw --cpu 0','/bin/diag thaw --cpu 1','/bin/diag trace stop',
        '/bin/diag history --limit 6 --tail','/bin/diag crash list',
        '/bin/diag-check events','/bin/diag-check denied','/bin/diag-check boundary','/bin/diag-check cancel','/bin/diag-check shortwrite',*a.UART_COMMANDS]
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(45)
    args=[a.QEMU,'-machine','pc','-accel','tcg','-cpu','max','-smp','2','-m','20M',
        '-object','memory-backend-ram,id=mem0,size=10M','-object','memory-backend-ram,id=mem1,size=10M',
        '-numa','node,nodeid=0,cpus=0,memdev=mem0','-numa','node,nodeid=1,cpus=1,memdev=mem1',
        '-numa','dist,src=0,dst=1,val=21',
        '-drive',f'file={primary},format=raw,if=ide,index=0,cache=writeback',
        '-drive',f'file={secondary},format=raw,if=none,id=diag,cache=writeback',
        '-device','ide-hd,drive=diag,bus=ide.1,unit=0,serial=ELARA-DIAG-01',
        '-display','none','-serial','chardev:uart','-chardev',f'socket,id=uart,host=127.0.0.1,port={listener.getsockname()[1]}',
        '-monitor','none','-no-reboot','-net','none','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',binary]
    args=list(map(str,args))
    if no_secondary:
        index=args.index('-drive',args.index('-drive')+1)
        del args[index:index+4]
    print('COMMAND',subprocess.list2cmdline(args),flush=True)
    start=time.monotonic();lines=[];sent=[]
    child=subprocess.Popen(args,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace')
    expired=threading.Event()
    def stop():expired.set();child.kill()
    watchdog=threading.Timer(180,stop);watchdog.start()
    try:
        connection,_=listener.accept();connection.settimeout(180)
        stream=connection.makefile('r',encoding='utf-8',errors='replace')
        while True:
            try: line=stream.readline()
            except ConnectionResetError: break
            if not line: break
            print(line,end='',flush=True);lines.append(line)
            if line.strip()=='shell>' and len(sent)<len(commands):
                command=commands[len(sent)];connection.sendall((command+'\n').encode());sent.append(command)
        code=child.wait();extra=child.stdout.read()
        if extra:print(extra,end='',flush=True);lines.append(extra)
        stream.close();connection.close()
    finally:
        watchdog.cancel();listener.close()
        if child.poll() is None:child.kill();child.wait()
    result={'source':identity['source'],'observed_source':a.snapshot(),'development_only':development,'build':identity['build'],'command':args,'exit_code':code,
        'seconds':round(time.monotonic()-start,3),'stdout':''.join(lines),'uart_commands':sent,
        'disk':{'path':secondary.relative_to(ROOT).as_posix(),'sha256':digest(secondary)}}
    boot_path=output/f'boot-{time.time_ns()}.json'
    save(boot_path,result)
    print('COMMAND_EXIT',code,'seconds',result['seconds'],flush=True)
    require(not expired.is_set(),'VM timeout');require(code==expected,'unexpected VM exit')
    if expected==33:
        require(sent==commands,'commands incomplete')
        require(not a.kernel_failed(result['stdout']),'original Ring3 acceptance failed')
        if 'diagnostics-interactive' in identity['features']:
            require('DIAG_INTERACTIVE_EXIT' in result['stdout'], 'interactive Shell did not reclaim resources')
        else:
            require(re.findall(r'^PASS (\S+)',result['stdout'],re.M)==a.SCENARIOS,'original 19 hardware scenarios mismatch')
            require('USER_ACCEPTANCE_OK' in result['stdout'],'original Ring3 summary missing')
        if default_commands:
            for marker in ['DIAG_CHECK_DENIED_OK operations=20 invalid_pointer=permission_first includes_history=1',
                    'DIAG_CHECK_BOUNDARY_OK overflow=14 undersize=7 invalid_flags=22 recovery=256',
                    'DIAG_CHECK_CANCEL_OK follow=blocked interrupt=4 child_status=0',
                    'DIAG_CHECK_SHORTWRITE_OK export_bytes=769 pipe_capacity=512 read_chunk=17 child_status=0']:
                require(marker in result['stdout'], 'missing real Ring3 assertion: '+marker)
            require('diag error=' not in result['stdout'],'diagnostics CLI failed')
            sample_spec=importlib.util.spec_from_file_location('diagnostics_sampling',ROOT/'tools/diagnostics/sampling_acceptance.py')
            sampling=importlib.util.module_from_spec(sample_spec);sample_spec.loader.exec_module(sampling)
            try:
                result['sampling']=sampling.capture_sampling(output,result,identity,ROOT)
            except (OSError,ValueError,KeyError,TypeError) as error:
                result['sampling']={'schema':sampling.SCHEMA,'status':'failed','error':str(error)}
                save(boot_path,result)
                raise
            save(boot_path,result)
            event_spec=importlib.util.spec_from_file_location('diagnostics_production_events',ROOT/'tools/diagnostics/event_acceptance.py')
            events=importlib.util.module_from_spec(event_spec);event_spec.loader.exec_module(events)
            try:
                result['production_events']=events.capture_events(output,result,identity,ROOT)
            except (OSError,ValueError,KeyError,TypeError) as error:
                result['production_events']={'schema':events.SCHEMA,'status':'failed','error':str(error)}
                save(boot_path,result)
                raise
            save(boot_path,result)
    require(development or identity['source']==a.snapshot(),'source changed during VM acceptance')
    return result

def interactive(name='interactive', store=None):
    output = OUT/name
    identity = json.loads((output/'identity.json').read_text(encoding='utf-8'))
    require('diagnostics-interactive' in identity['features'], 'build --name interactive --features diagnostics-interactive first')
    require(identity['source']==a.snapshot(), 'interactive source changed since build')
    for item in identity['artifacts']:
        require(digest(ROOT/item['path'])==item['sha256'], 'interactive artifact changed')
    primary = disk_image(output)
    secondary = Path(store) if store else output/'diagnostics.raw'
    if not secondary.exists():
        with secondary.open('wb') as file: file.truncate(1024*1024)
    args = [a.QEMU,'-machine','pc','-accel','tcg','-cpu','max','-smp','2','-m','20M',
        '-object','memory-backend-ram,id=mem0,size=10M','-object','memory-backend-ram,id=mem1,size=10M',
        '-numa','node,nodeid=0,cpus=0,memdev=mem0','-numa','node,nodeid=1,cpus=1,memdev=mem1',
        '-numa','dist,src=0,dst=1,val=21','-drive',f'file={primary},format=raw,if=ide,index=0,cache=writeback',
        '-drive',f'file={secondary},format=raw,if=none,id=diag,cache=writeback',
        '-device','ide-hd,drive=diag,bus=ide.1,unit=0,serial=ELARA-DIAG-01',
        '-display','none','-serial','stdio','-monitor','none','-no-reboot','-net','none',
        '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',output/'kernel.bin']
    print('INTERACTIVE_SHELL uses guest UART; /bin/diag help; exec /bin/linked exits',flush=True)
    code = subprocess.call(list(map(str,args)),cwd=ROOT)
    require(code==33, 'interactive VM did not exit successfully')

def policy():
    source=a.snapshot()
    env=os.environ.copy()
    env['RUST_MIN_STACK']='16777216'
    dependencies=capture(['cargo','build','--offline','--locked','--lib',
        '--message-format=json-render-diagnostics','--target-dir',OUT/'protocol-cargo'],env=env)
    artifacts=[json.loads(line) for line in dependencies['stdout'].splitlines() if line.startswith('{')]
    protocol=[Path(name) for item in artifacts
        if item.get('reason')=='compiler-artifact' and item.get('target',{}).get('name')=='smoltcp'
        for name in item['filenames'] if name.endswith('.rlib')]
    require(len(protocol)==1,'exact locked smoltcp artifact required')
    library=protocol[0]
    flags=['--extern','smoltcp='+str(library),'-L','dependency='+str(library.parent)]
    binary=OUT/'user-tests.exe'
    build_result=capture(['rustc','--edition','2021','-D','warnings',*flags,'--test',
        ROOT/'tests/service_manager/harness.rs','-o',binary],env=env)
    no_std=capture(['rustc','--edition','2021','-D','warnings','--crate-type','lib',
        ROOT/'src/user_runtime/harness.rs','-o',OUT/'libuser.rlib'],env=env)
    result=a.test([binary,'--test-threads=1','--nocapture'],env=env)
    require(source==a.snapshot(),'source changed during policy acceptance')
    save(OUT/'policy.json',{'source':source,'dependencies':dependencies,
        'protocol':{'path':str(library),'sha256':digest(library),'flags':flags},
        'build':build_result,'no_std':no_std,'result':result})

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('phase',choices=['build','run','policy','interactive'])
    p.add_argument('--name',default='normal');p.add_argument('--features',default='');p.add_argument('--store');p.add_argument('--expected',type=int,default=33);p.add_argument('--reuse-users',action='store_true');p.add_argument('--development',action='store_true')
    args=p.parse_args()
    if args.phase=='build':build(args.name,tuple(filter(None,args.features.split(','))),args.reuse_users)
    elif args.phase=='run':run(args.name,expected=args.expected,store=args.store,development=args.development)
    elif args.phase=='interactive':interactive(args.name,args.store)
    else:policy()

if __name__=='__main__':main()
