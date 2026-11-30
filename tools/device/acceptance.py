"""Device framework evidence. Generated artifacts remain under target/device-model."""
from __future__ import annotations
import argparse
from datetime import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import sys
import ast
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/memory'))
spec = importlib.util.spec_from_file_location('device_base', ROOT / 'tools/memory/acceptance.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
capture, save, require, digest, test = base.capture, base.save, base.require, base.digest, base.test
OUT = ROOT / 'target/device-model'
OUT.mkdir(parents=True, exist_ok=True)
KERNEL = ROOT / 'src/device/baremetal'
FILTERS = ['device::', 'memory::', 'task_runtime::', 'user_runtime::', 'network::']


def snapshot():
    paths = [p for name in ['src', 'tests', 'tools'] for p in (ROOT/name).rglob('*')
             if p.is_file() and p.suffix in ['.rs', '.S', '.ld', '.c', '.h', '.toml', '.lock', '.py']]
    paths += [ROOT/'Cargo.toml', ROOT/'Cargo.lock']
    files = [{'path':p.relative_to(ROOT).as_posix(), 'bytes':p.stat().st_size, 'sha256':digest(p)} for p in sorted(set(paths))]
    return {'count':len(files), 'sha256':hashlib.sha256('\n'.join(f"{p['path']}:{p['bytes']}:{p['sha256']}" for p in files).encode()).hexdigest(), 'files':files}


def policy():
    source = snapshot()
    binary = OUT / 'policy-tests.exe'
    build = capture(['rustc','--edition','2021','-D','warnings','--test',ROOT/'src/device/harness.rs','-o',binary])
    no_std = capture(['rustc','--edition','2021','-D','warnings','--crate-type','lib',ROOT/'src/device/harness.rs','-o',OUT/'libdevice.rlib'])
    result = test([binary,'device::','--test-threads=1','--nocapture'])
    require(snapshot() == source, 'source changed')
    save(OUT/'policy.json', {'source':source,'build':build,'no_std':no_std,'result':result})


def windows():
    source=snapshot()
    result={'source':source,'results':[]}
    result['clippy']=capture(['cargo','clippy','--offline','--locked','--all-targets','--','-D','warnings'])
    for selected in FILTERS:
        result['results'].append(test(['cargo','test','--offline','--locked','--lib',selected,'--','--test-threads=1','--nocapture']))
    result['host_regressions']=[]
    for suite in ['fd_cli','execution_cli','task_runtime']:
        result['host_regressions'].append(test(['cargo','test','--offline','--locked','--test',suite,'--','--test-threads=1','--nocapture']))
    result['build']=capture(['cargo','build','--offline','--locked'])
    require(snapshot()==source,'source changed')
    save(OUT/'windows.json',result)


def kernel(candidate=None):
    source=snapshot()
    root=ROOT if candidate is None else candidate
    output=OUT if candidate is None else candidate/'build'
    output.mkdir(parents=True,exist_ok=True)
    env=os.environ.copy()
    env['CARGO_INCREMENTAL']='0'
    env['RUSTFLAGS']='-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T'+(root/'src/memory/baremetal/link.ld').as_posix()
    common=['--offline','--locked','--manifest-path',root/'src/device/baremetal/Cargo.toml','--target','x86_64-unknown-none','--release','--target-dir',output/'kernel']
    build=capture(['cargo','build',*common],env=env)
    lint=capture(['cargo','clippy',*common,'--','-D','warnings'],env=env)
    binary=output/'kernel.bin'
    capture([base.ZIG,'objcopy','-O','binary',output/'kernel/x86_64-unknown-none/release/elara-device-kernel',binary])
    raw=binary.read_bytes()
    at=raw[:8192].find(struct.pack('<I',0x1badb002))
    require(at>=0 and sum(struct.unpack_from('<III',raw,at))&0xffffffff==0,'bad Multiboot')
    require(snapshot()==source,'source changed')
    result={'source':source,'build':build,'clippy':lint,'artifact':{'path':binary.relative_to(ROOT).as_posix(),'sha256':digest(binary)}}
    save(output/'kernel-build.json',result)
    return binary


def vm(binary, disk, mode='v', expected=33, readonly=False):
    drive=f'file={disk},format=raw,cache=writeback'
    if mode=='a':
        device=['-drive',drive+',if=ide,index=0']
    elif mode=='n':
        device=[]
    else:
        device=['-drive',drive+',if=none,id=block'+(',readonly=on' if readonly else ''),'-device','virtio-blk-pci,disable-legacy=on,drive=block']
    args=[base.QEMU,'-machine','pc','-accel','tcg','-cpu','max','-m','64M','-smp','2','-display','none','-serial','stdio','-monitor','none','-no-reboot','-net','none',
          '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',binary,'-append','device='+mode,*device]
    return capture(args,expected=expected,timeout=90)


def baremetal():
    source=snapshot()
    manifest=json.loads((OUT/'kernel-build.json').read_text(encoding='utf-8'))
    require(manifest['source']==source,'stale kernel')
    binary=ROOT/manifest['artifact']['path']
    require(digest(binary)==manifest['artifact']['sha256'],'kernel changed')
    runs=[]
    for mode in ['v','a']:
        disk=OUT/('disk-'+mode+'.raw')
        with disk.open('wb') as stream:stream.truncate(16*1024*1024)
        first=vm(binary,disk,mode)
        require('DEVICE_DATA_CREATED' in first['stdout'],'missing durable create')
        second=vm(binary,disk,mode)
        require('DEVICE_DATA_RETAINED' in second['stdout'] and 'DEVICE_DATA_CREATED' not in second['stdout'],'missing persistence')
        for r in [first,second]:
            require('DEVICE_ACCEPTANCE_OK' in r['stdout'] and 'FAIL ' not in r['stdout'],'incomplete device boot')
            require('PASS existing_swap_protocol' in r['stdout'],'swap protocol missing')
        runs.append({'backend':mode,'first':first,'reboot':second,'disk_sha256':digest(disk)})
    disk=OUT/'disk-v.raw'
    before=digest(disk)
    ro=vm(binary,disk,'r',readonly=True)
    require('PASS readonly_negotiated_no_write' in ro['stdout'] and digest(disk)==before,'readonly disk changed')
    controls=[]
    for mode,marker in [('t','deadline_timeout_retains_dma'),('c','cancel_retains_dma'),('m','malformed_completion_quarantined'),('n','missing_device_no_fallback')]:
        result=vm(binary,disk,mode)
        require('PASS '+marker in result['stdout'] and 'FAIL ' not in result['stdout'],'fault scenario not observed')
        controls.append({'mode':mode,'result':result})
    require(snapshot()==source,'source changed')
    save(OUT/'baremetal.json',{'source':source,'image_sha256':digest(binary),'runs':runs,'readonly':ro,'readonly_before':before,'readonly_after':digest(disk),'faults':controls})


def users(backend,build=True):
    sys.path.insert(0,str(ROOT/'tools/user_runtime'))
    # completion.py imports acceptance by name. Bind it to the user runner,
    # never the memory runner found earlier on sys.path.
    spec=importlib.util.spec_from_file_location('acceptance',ROOT/'tools/user_runtime/acceptance.py')
    a=importlib.util.module_from_spec(spec)
    sys.modules['acceptance']=a
    spec.loader.exec_module(a)
    spec=importlib.util.spec_from_file_location('device_user_completion',ROOT/'tools/user_runtime/completion.py')
    completion=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(completion)
    a.OUTPUT=OUT/('user-'+backend)
    a.OUTPUT.mkdir(parents=True,exist_ok=True)
    a.snapshot=snapshot
    original=a.capture_vm
    def run(args,expected,on_line=None):
        args=list(args)
        if backend=='virtio':
            i=args.index('-drive')+1
            require('if=ide,index=0' in args[i],'unexpected integrated disk')
            args[i]=args[i].replace('if=ide,index=0','if=none,id=elara')
            args+=['-device','virtio-blk-pci,disable-legacy=on,drive=elara']
        result=original(args,expected,on_line)
        marker='DEVICE_FRAMEWORK_BOOT virtio='+str(backend=='virtio').lower()+' completion=polled'
        require(('DEVICE_FRAMEWORK_BOOT' not in result['stdout']) if backend=='legacy' else marker in result['stdout'],'wrong integrated backend')
        return result
    a.capture_vm=run
    if build:
        a.build_kernel(features=[] if backend=='legacy' else ['device-virtio' if backend=='virtio' else 'device-model'])
    a.baremetal()
    a.baremetal(cpu='qemu64')


def linux(phase):
    spec=importlib.util.spec_from_file_location('device_linux',ROOT/'tools/memory/linux.py')
    runner=importlib.util.module_from_spec(spec)
    # The runner binds imports from acceptance at import time.
    sys.modules['acceptance']=base
    spec.loader.exec_module(runner)
    runner.OUTPUT=OUT
    runner.snapshot=snapshot
    runner.build() if phase=='linux-build' else runner.execute(filters=FILTERS)


def quality():
    source=snapshot()
    rust=sorted((ROOT/'src/device').rglob('*.rs'))+[ROOT/'src/lib.rs',ROOT/'src/user_runtime/baremetal/main.rs']
    result=capture(['rustfmt','--edition','2021','--config','skip_children=true,reorder_modules=false','--check',*rust])
    python=sorted((ROOT/'tools/device').glob('*.py'))
    for path in python:ast.parse(path.read_text(encoding='utf-8'),filename=str(path))
    diff=capture(['git','diff','--check'])
    require(snapshot()==source,'source changed')
    save(OUT/'quality.json',{'source':source,'rustfmt':result,'python':[p.relative_to(ROOT).as_posix() for p in python],'diff':diff})
    print('DEVICE_QUALITY_OK',len(rust),len(python),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('phase',choices=['policy','windows','build-kernel','baremetal','user-ata','user-virtio','user-legacy','linux-build','linux','smoke','quality','negative','report'])
    phase=p.parse_args().phase
    if phase=='build-kernel':kernel()
    elif phase=='smoke':
        binary=kernel()
        disk=OUT/'smoke.raw'
        with disk.open('wb') as stream:stream.truncate(16*1024*1024)
        vm(binary,disk)
    elif phase.startswith('user-'):users(phase[5:])
    elif phase.startswith('linux'):linux(phase)
    elif phase in ['negative','report']:
        spec=importlib.util.spec_from_file_location('device_'+phase,ROOT/('tools/device/'+phase+'.py'))
        runner=importlib.util.module_from_spec(spec);sys.modules['device_acceptance']=sys.modules[__name__];spec.loader.exec_module(runner);runner.execute()
    else:globals()[phase]()
