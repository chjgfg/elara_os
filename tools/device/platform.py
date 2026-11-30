"""Device platform expansion evidence, separate from historical receipts."""
from __future__ import annotations
import argparse
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import struct

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/device-platform'
OUT.mkdir(parents=True, exist_ok=True)

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value

device = module('device_platform_base', ROOT/'tools/device/acceptance.py')
capture, save, require = device.capture, device.save, device.require

def fdt_blob():
    words = lambda *values: struct.pack('>'+str(len(values))+'I', *values)
    body, names = bytearray(), bytearray()
    def begin(name):
        body.extend(words(1)+name.encode()+b'\0')
        body.extend(b'\0'*(-len(body)%4))
    def prop(name, value):
        body.extend(words(3,len(value),len(names))+value)
        body.extend(b'\0'*(-len(body)%4))
        names.extend(name.encode()+b'\0')
    begin('')
    prop('#address-cells',words(2)); prop('#size-cells',words(2))
    begin('soc@b0000000')
    prop('#address-cells',words(2)); prop('#size-cells',words(2))
    prop('ranges',struct.pack('>QQQ',0x10000000,0xb0000000,0x10000000))
    begin('bridge@10000000')
    prop('#address-cells',words(2)); prop('#size-cells',words(2))
    prop('ranges',struct.pack('>QQQ',0,0x10000000,0x10000000))
    begin('pci@0')
    prop('compatible',b'pci-host-ecam-generic\0')
    prop('reg',struct.pack('>QQ',0,0x10000000))
    body.extend(words(2,2,2,2,9))
    return words(0xd00dfeed,56+len(body)+len(names),56,56+len(body),40,17,16,0,len(names),len(body))+bytes(16)+body+names

def policy():
    source = device.snapshot()
    binary = OUT/'user-tests.exe'
    build = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--test', ROOT/'src/user_runtime/harness.rs', '-o', binary])
    run = device.test([binary, 'user_runtime::', '--test-threads=1', '--nocapture'])
    no_std = capture(['rustc', '--edition', '2021', '-D', 'warnings', '--crate-type', 'lib', ROOT/'src/user_runtime/harness.rs', '-o', OUT/'libuser.rlib'])
    require(source == device.snapshot(), 'policy source changed')
    save(OUT/'user-policy.json', dict(source=source, build=build, result=run, no_std=no_std))
    print('DEVICE_PLATFORM_USER_POLICY_OK', run['passed'], flush=True)

def users(build=False, cpu='max', msix=False, vtd=False):
    a = module('acceptance', ROOT/'tools/user_runtime/acceptance.py')
    module('device_platform_completion', ROOT/'tools/user_runtime/completion.py')
    a.OUTPUT = OUT/('user-vtd' if vtd else 'user-msix' if msix else 'user-async')
    a.OUTPUT.mkdir(parents=True, exist_ok=True)
    a.snapshot = device.snapshot
    original = a.capture_vm
    initialized = False
    fixture = bytearray(512)
    fixture[:4] = b'ELAR'
    fixture[252] = 73
    marker = 'ring3_async_device_block_irq_wake_shared_runtime'
    a.SCENARIOS.insert(a.SCENARIOS.index('smp_ring3_preemption_migration_reclaim')+1, marker)
    def vm(args, expected, on_line=None):
        nonlocal initialized
        args = list(args)
        if vtd:
            args[args.index('-machine')+1] = 'q35'
            args += ['-device','intel-iommu,intremap=off,caching-mode=on']
        at = args.index('-drive')+1
        require('if=ide,index=0' in args[at], 'unexpected original drive')
        disk = Path(args[at].split(',')[0].removeprefix('file='))
        if not initialized:
            with disk.open('r+b') as f:
                f.seek(-512, 2)
                f.write(fixture)
            initialized = True
        with disk.open('rb') as f:
            f.seek(-512, 2)
            require(f.read(512) == fixture, 'reserved read fixture changed')
        args[at] = args[at].replace('if=ide,index=0', 'if=none,id=asyncblock')
        args += ['-device', 'virtio-blk-pci,disable-legacy=on,drive=asyncblock']
        result = original(args, expected, on_line)
        if expected == 33:
            text = result['stdout']
            require('DEVICE_FRAMEWORK_BOOT virtio=true completion=interrupt' in text, 'wrong backend')
            require('DEVICE_ASYNC_SUBMITTED 2' in text and 'DEVICE_ASYNC_COMPLETED 2 irq=' in text, 'missing real asynchronous I/O')
            require('PASS '+marker in text, 'Ring3 async acceptance missing')
            if vtd: require('DEVICE_DMA_PROTECTION Vtd' in text, 'Ring3 DMA is not translated')
        return result
    a.capture_vm = vm
    if build:
        a.build_kernel(features=['device-vtd' if vtd else 'device-msix' if msix else 'device-async'])
    else:
        a.baremetal(cpu=cpu)

def platform_build():
    source = device.snapshot()
    env = os.environ.copy()
    env['CARGO_INCREMENTAL'] = '0'
    env['RUSTFLAGS'] = '-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T'+(ROOT/'src/memory/baremetal/link.ld').as_posix()
    common = ['--offline', '--locked', '--manifest-path', ROOT/'src/device/baremetal/Cargo.toml', '--target', 'x86_64-unknown-none', '--release', '--target-dir', OUT/'hardware']
    build = capture(['cargo','build',*common], env=env)
    lint = capture(['cargo','clippy',*common,'--','-D','warnings'],env=env)
    binary = OUT/'platform.bin'
    capture([device.base.ZIG,'objcopy','-O','binary',OUT/'hardware/x86_64-unknown-none/release/elara-device-kernel',binary])
    require(source == device.snapshot(), 'hardware build source changed')
    save(OUT/'platform-build.json',dict(source=source,build=build,lint=lint,sha256=device.digest(binary)))

def platform_vm(modes=None):
    source = device.snapshot()
    manifest = json.loads((OUT/'platform-build.json').read_text(encoding='utf-8'))
    binary = OUT/'platform.bin'
    require(manifest['source'] == source and manifest['sha256'] == device.digest(binary),'stale platform binary')
    disks = []
    for i in range(2):
        disk = OUT/('multi-'+str(i)+'.raw')
        with disk.open('wb') as f: f.truncate(16*1024*1024)
        disks += ['-drive',f'file={disk},format=raw,if=none,id=block{i}', '-device',f'virtio-blk-pci,drive=block{i},disable-legacy=on,num-queues=2,vectors=3,addr=4.{i}'+(',multifunction=on' if i==0 else '')]
    runs = []
    for mode in modes or ['h','x','e','i','s','z','p','b','d','f','Q','A','N','K','E']:
        args=[device.base.QEMU,'-machine','q35' if mode in ['e','i'] else 'pc','-accel','tcg','-cpu','max','-m','64M','-display','none','-serial','stdio','-monitor','none','-no-reboot','-net','none','-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',binary,'-append','device='+mode]
        if mode == 'E':
            args[args.index('-machine')+1]='q35'
            args += ['-device','intel-iommu,intremap=off,caching-mode=on']
            for i in range(2): args += ['-netdev',f'hubport,id=nic{i},hubid=0','-device',f'e1000,netdev=nic{i},mac=52:54:00:12:34:0{i+1}']
        elif mode in 'QANK':
            args[args.index('-machine')+1] = 'q35'
            if mode != 'K': args += ['-device','intel-iommu,intremap=off,caching-mode=on']
            disk = OUT/('isolated-'+mode+'.raw')
            with disk.open('wb') as f: f.truncate(16*1024*1024)
            args += ['-drive',f'file={disk},format=raw,if=none,id=storage']
            args += (['-device','ich9-ahci,id=ahci','-device','ide-hd,drive=storage,bus=ahci.0'] if mode == 'A' else ['-device','nvme,drive=storage,serial=ELARAVTD'] if mode == 'N' else ['-device','virtio-blk-pci,drive=storage,disable-legacy=on'])
        elif mode == 'f':
            args[args.index('-machine')+1] = 'q35'
            blob = fdt_blob(); path = OUT/'platform.dtb'; path.write_bytes(blob)
            require(path.read_bytes() == blob, 'FDT file round trip')
            args += ['-initrd',path]
        elif mode == 'd':
            args[args.index('-machine')+1] = 'q35'
            args += ['-device','intel-iommu,intremap=off,caching-mode=on', '-device','edu,id=edu0', '-device','edu,id=edu1']
        elif mode == 'b':
            args[args.index('-machine')+1] = 'q35'
            args += ['-device', 'i2c-ddc,address=0x60']
        elif mode in ['s','z','p']:
            disk = OUT/('storage-'+mode+'.raw')
            with disk.open('wb') as f: f.truncate(16*1024*1024)
            args += ['-drive',f'file={disk},format=raw,if=none,id=storage']
            args += ['-device','ich9-ahci,id=ahci','-device','ide-hd,drive=storage,bus=ahci.0'] if mode=='s' else ['-device','nvme,drive=storage,serial=ELARA0001']
        else:
            args += (['-device','intel-iommu,intremap=off,caching-mode=on'] + (['-device','edu'] if mode=='i' else [])) if mode in ['e','i'] else disks
        result=capture(args,expected=33,timeout=60)
        if mode in ['s','z','Q','A','N']:
            require('DEVICE_DATA_CREATED' in result['stdout'],'storage did not create persistent data')
            reboot=capture(args,expected=33,timeout=60)
            require('DEVICE_DATA_RETAINED' in reboot['stdout'],'storage failed reboot persistence')
            runs.append(dict(mode=mode+'-reboot',result=reboot))
        require('FAIL ' not in result['stdout'],'hardware failure')
        if mode == 'i': require('PASS vtd_hardware_dma_crosses_2m_leaf_tables' in result['stdout'], 'missing cross-leaf DMA')
        if mode == 'f': require('PASS boot_module_fdt_ecam_discovery_hardware_parity' in result['stdout'], 'missing FDT translated ECAM')
        if mode in 'QAN': require('PASS common_block_backend_hardware_vtd_translation' in result['stdout'], 'missing real block translation')
        if mode == 'K': require('PASS required_vtd_missing_fails_without_dma_or_fallback' in result['stdout'], 'missing required isolation rejection')
        if mode == 'E':
            for marker in ['e1000_short_rx_copy_retains_dma_credit_no_partial_output','e1000_two_real_nics_bidirectional_40_frames_ring_wrap_vtd','e1000_shared_io_budget_blocks_before_descriptor_publish','e1000_reset_reprobe_old_id_rejected_all_pages_reclaimed']:
                require('PASS '+marker in result['stdout'], 'missing E1000 evidence')
        runs.append(dict(mode=mode,result=result))
    require(source==device.snapshot(),'hardware source changed')
    save(OUT/('platform-vm'+('-'+''.join(modes) if modes else '')+'.json'),dict(source=source,runs=runs))

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['network', 'all', 'report', 'native', 'baseline-ata', 'baseline-virtio', 'baseline-legacy', 'policy', 'device-policy', 'host', 'linux-build', 'linux', 'negative', 'quality', 'user-build', 'user-vm', 'user-sse', 'platform-build', 'platform-vm', 'user-msix-build', 'user-msix', 'user-msix-sse', 'user-vtd-build', 'user-vtd', 'user-vtd-sse', 'peripherals', 'spi', 'ast'])
    parser.add_argument('--modes', nargs='+', choices=list('hxeiszpbdugjvyfQANKE'))
    options = parser.parse_args()
    phase = options.phase
    allowed_modes = dict(platform_vm=set('hxeiszpbdfQANKE'), peripherals=set('ugjvy'))
    if options.modes and (phase.replace('-', '_') not in allowed_modes or not set(options.modes) <= allowed_modes[phase.replace('-', '_')]):
        parser.error('--modes is not valid for this phase')
    if phase == 'all':
        import subprocess
        phases = ['quality','device-policy','policy','host','linux-build','linux','native','platform-build','platform-vm','peripherals','spi','network','negative','user-build','user-vm','user-sse','user-msix-build','user-msix','user-msix-sse','user-vtd-build','user-vtd','user-vtd-sse','baseline-ata','baseline-virtio','baseline-legacy','report']
        for step in phases:
            capture([sys.executable,'-X','utf8','-B','-u',Path(__file__),step],timeout=3600)
    elif phase == 'network': module('device_platform_network', ROOT/'tools/device/platform_network.py').run(sys.modules[__name__])
    elif phase == 'report': module('device_platform_report', ROOT/'tools/device/platform_report.py').run(sys.modules[__name__])
    elif phase == 'native':
        device.OUT = OUT
        device.kernel()
        device.baremetal()
    elif phase.startswith('baseline-'):
        device.OUT = OUT
        device.users(phase.removeprefix('baseline-'))
    elif phase in ['device-policy', 'host', 'quality', 'linux-build', 'linux']:
        device.OUT = OUT
        os.environ['CARGO_INCREMENTAL'] = '0'
        os.environ['CARGO_TARGET_DIR'] = str(OUT/'host')
        if phase == 'device-policy': device.policy()
        elif phase == 'host': device.windows()
        elif phase == 'quality': device.quality()
        else: device.linux(phase)
    elif phase == 'negative': module('device_platform_negative', ROOT/'tools/device/platform_negative.py').run(sys.modules[__name__])
    elif phase == 'spi': module('device_spi', ROOT/'tools/device/spi.py').run(sys.modules[__name__])
    elif phase == 'peripherals': module('device_peripherals', ROOT/'tools/device/peripherals.py').run(sys.modules[__name__], options.modes)
    elif phase == 'user-msix-build': users(build=True, msix=True)
    elif phase == 'user-msix': users(msix=True)
    elif phase == 'user-msix-sse': users(cpu='qemu64', msix=True)
    elif phase == 'user-vtd-build': users(build=True, vtd=True)
    elif phase == 'user-vtd': users(vtd=True)
    elif phase == 'user-vtd-sse': users(cpu='qemu64', vtd=True)
    elif phase == 'platform-build': platform_build()
    elif phase == 'platform-vm': platform_vm(options.modes)
    elif phase == 'policy': policy()
    elif phase == 'user-build': users(build=True)
    elif phase == 'user-vm': users()
    elif phase == 'user-sse': users(cpu='qemu64')
    else:
        ast.parse(Path(__file__).read_text(encoding='utf-8'))
        print('DEVICE_PLATFORM_PYTHON_AST_OK', flush=True)
