"""VirtIO net guest evidence over a QEMU-internal hub only; no host NIC APIs."""
from __future__ import annotations
import argparse
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import threading
from enum import Enum

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/network-nic'


def require(value, message):
    if not value:
        raise AssertionError(message)


class Deadline(Enum):
    WALL = 'wall'
    SILENCE = 'silence'


class CommandTimeout(AssertionError):
    def __init__(self, deadline, result):
        self.deadline, self.result = deadline, result
        super().__init__('command deadline exceeded: '+deadline.value)


def stop_tree(child):
    """Stop only this owned process tree, including compiler/QEMU descendants."""
    if child.poll() is not None:
        return
    if os.name == 'nt':
        stopped = subprocess.run(['taskkill', '/PID', str(child.pid), '/T', '/F'],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, encoding='utf-8', errors='replace')
        require(stopped.returncode == 0 or child.poll() is not None,
                'owned process tree did not stop: '+stopped.stdout)
    else:
        import signal
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def run(args, *, expected=0, timeout=180, env=None, source=None, silence_timeout=None):
    require((timeout is None) != (silence_timeout is None), 'exactly one command deadline mode')
    require((timeout if silence_timeout is None else silence_timeout) > 0, 'positive deadline')
    require(source is None or silence_timeout is None, 'source compilation requires wall deadline')
    args = [str(a) for a in args]
    print('COMMAND', subprocess.list2cmdline(args), flush=True)
    start = time.monotonic()
    lines = []
    deadline = None
    child = subprocess.Popen(args, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, encoding='utf-8',
                             stdin=subprocess.PIPE if source is not None else None,
                             start_new_session=os.name != 'nt')
    if source is not None:
        try:
            output, _ = child.communicate(source, timeout=timeout)
        except subprocess.TimeoutExpired:
            deadline = Deadline.WALL
            stop_tree(child)
            output, _ = child.communicate()
        except BaseException:
            stop_tree(child)
            child.wait()
            raise
        print(output, end='', flush=True)
        lines.append(output)
        code = child.returncode
    else:
        lock = threading.Lock()
        watchdog = None
        finished = False
        activity = time.monotonic()
        def expire():
            nonlocal deadline, watchdog
            with lock:
                if finished or child.poll() is not None:
                    return
                if silence_timeout is not None:
                    remaining = activity + silence_timeout - time.monotonic()
                    if remaining > 0:
                        watchdog = threading.Timer(remaining, expire)
                        watchdog.daemon = True
                        watchdog.start()
                        return
                deadline = Deadline.SILENCE if silence_timeout is not None else Deadline.WALL
            stop_tree(child)
        watchdog = threading.Timer(silence_timeout if silence_timeout is not None else timeout, expire)
        watchdog.daemon = True
        watchdog.start()
        try:
            for line in child.stdout:
                if silence_timeout is not None:
                    with lock:
                        activity = time.monotonic()
                print(line, end='', flush=True)
                lines.append(line)
            code = child.wait()
        except BaseException:
            stop_tree(child)
            child.wait()
            raise
        finally:
            with lock:
                finished = True
                watchdog.cancel()
                final_watchdog = watchdog
            final_watchdog.join()
    child.stdout.close()
    result = {'command': args, 'exit': code, 'seconds': round(time.monotonic()-start, 3), 'output': ''.join(lines)}
    print('COMMAND_EXIT', code, 'seconds', result['seconds'], flush=True)
    if code != expected or deadline is not None:
        # Preserve the original child failure before recursive callers fail.
        # Console truncation must not erase the first diagnostic in a long run.
        failures = OUT / 'failures'
        failures.mkdir(parents=True, exist_ok=True)
        identity = hashlib.sha256(json.dumps(args, ensure_ascii=True).encode()).hexdigest()
        path = failures / (str(time.time_ns()) + '-' + identity + '.json')
        failure = dict(result, expected=expected, deadline=None if deadline is None else deadline.value)
        path.write_text(json.dumps(failure, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
        require(json.loads(path.read_text(encoding='utf-8')) == failure, 'failure evidence roundtrip')
        print('COMMAND_FAILURE_EVIDENCE', path, flush=True)
    if deadline is not None:
        raise CommandTimeout(deadline, result)
    require(code == expected, f'expected {expected}, got {code}')
    return result


def run_chain(args, *, silence_timeout=300, env=None, expected=0):
    """A recursive stage inherits its children's hard limits, not their sum."""
    return run(args, expected=expected, timeout=None, silence_timeout=silence_timeout, env=env)


def environment():
    temporary = OUT / 'compiler-temp'
    temporary.mkdir(parents=True, exist_ok=True)
    return dict(os.environ, CARGO_INCREMENTAL='0', TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary))


def kernel(zig, root=ROOT, output=OUT):
    env = environment()
    env['RUSTFLAGS'] = '-D warnings -C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T'+(root/'src/memory/baremetal/link.ld').as_posix()
    common = ['--offline', '--locked', '--manifest-path', root/'src/device/baremetal/network/Cargo.toml',
              '--target', 'x86_64-unknown-none', '--release', '--target-dir', output/'kernel']
    build = run(['cargo', 'build', *common], env=env)
    lint = run(['cargo', 'clippy', *common, '--', '-D', 'warnings'], env=env)
    binary = output/'kernel.bin'
    image = run([zig, 'objcopy', '-O', 'binary', output/'kernel/x86_64-unknown-none/release/elara-network-kernel', binary], env=env)
    raw = binary.read_bytes()
    at = raw[:8192].find(struct.pack('<I', 0x1badb002))
    require(at >= 0 and sum(struct.unpack_from('<III', raw, at)) & 0xffffffff == 0, 'Multiboot header')
    return binary, {'build': build, 'clippy': lint, 'image': image, 'binary_sha256': hashlib.sha256(raw).hexdigest()}


def vm(qemu, binary, mode='normal', expected=33):
    # This closed command construction is deliberate: do not add user/TAP,
    # socket, bridge, forwarding or Windows network administration backends.
    args = [qemu, '-machine', 'pc', '-accel', 'tcg', '-cpu', 'max', '-m', '64M', '-smp', '1',
            '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-no-reboot', '-nic', 'none',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', binary, '-append', 'network='+mode]
    for i in range(0 if mode in ['missing', 'irq-missing'] else 2):
        args += ['-netdev', f'hubport,id=n{i},hubid=0', '-device',
                 f'virtio-net-pci,disable-legacy=on,netdev=n{i},mac=02:00:00:00:00:0{i+1}']
    return run(args, expected=expected, timeout=45, env=environment())


def snapshot():
    paths = [p for name in ['src', 'tests'] for p in (ROOT/name).rglob('*')
             if p.is_file() and p.suffix in ['.rs', '.S', '.ld', '.toml', '.lock']]
    paths += list((ROOT/'tools/network').glob('*.py'))
    paths += [ROOT/p for p in ['Cargo.toml', 'Cargo.lock', 'README.md', 'docs/network.md', 'docs/device-model.md', 'docs/user-runtime.md', 'docs/memory-management.md']]
    entries = {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(paths))}
    digest = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'sha256': digest, 'files': len(entries), 'entries': entries}


def device_format():
    # Enumerate every device source explicitly. Recursive rustfmt follows the
    # guest's cross-module paths into unrelated Shell files; compilation still
    # checks those dependencies, while their owners retain formatting control.
    paths = sorted((ROOT/'src/device').rglob('*.rs'))
    result = run(['rustfmt', '--check', '--edition', '2021', '--config',
                  'reorder_modules=false,skip_children=true', *paths], env=environment())
    result['sources'] = [path.relative_to(ROOT).as_posix() for path in paths]
    return result


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!'+'H'*(len(data)//2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def independent_wire(output):
    counts = {'arp': 0, 'udp': 0, 'icmp': 0, 'tcp': 0}
    tcp = []
    seen_udp, seen_echo = set(), set()
    frames = re.findall(r'^NIC_TX index=([01]) hex=([0-9a-f]+)$', output, re.M)
    require(frames, 'NIC frame trace missing')
    for side_text, hex_text in frames:
        side = int(side_text)
        f = bytes.fromhex(hex_text)
        require(60 <= len(f) <= 1514, 'bounded Ethernet length')
        own, peer = side+1, 2-side
        mac = bytes([2,0,0,0,0,own])
        peer_mac = bytes([2,0,0,0,0,peer])
        require(f[6:12] == mac, 'Ethernet source ownership')
        kind = struct.unpack_from('!H', f, 12)[0]
        if kind == 0x88b5:
            require(f[:6] == peer_mac and f[14:] == bytes(len(f)-14), 'receive-credit vector')
            continue
        if kind == 0x806:
            require(f[14:20] == b'\0\1\x08\0\6\4', 'ARP header')
            op = struct.unpack_from('!H', f, 20)[0]
            require(f[22:28] == mac and f[28:32] == bytes([10,0,0,own]), 'ARP sender')
            require(f[38:42] == bytes([10,0,0,peer]), 'ARP target')
            require((op == 1 and f[:6] == bytes([255])*6 and f[32:38] == bytes(6)) or
                    (op == 2 and f[:6] == peer_mac and f[32:38] == peer_mac), 'ARP request/reply')
            require(f[42:] == bytes(len(f)-42), 'ARP zero padding')
            counts['arp'] += 1
            continue
        require(kind == 0x800 and f[:6] == peer_mac, 'IPv4 destination MAC')
        ip = f[14:]
        length = struct.unpack_from('!H', ip, 2)[0]
        require(ip[0] == 0x45 and 20 <= length <= len(ip) and checksum(ip[:20]) == 0, 'IPv4 shape/checksum')
        require(ip[6:8] == b'\x40\0' and ip[8] == 64, 'IPv4 fragment/TTL policy')
        require(ip[12:16] == bytes([10,0,0,own]) and ip[16:20] == bytes([10,0,0,peer]), 'IPv4 endpoints')
        require(ip[length:] == bytes(len(ip)-length), 'Ethernet IP padding')
        data = ip[20:length]
        protocol = ip[9]
        if protocol == 17:
            source, target, size, check = struct.unpack_from('!HHHH', data)
            require(size == len(data) and check != 0 and checksum(ip[12:20]+struct.pack('!BBH',0,17,size)+data) == 0, 'UDP checksum')
            require((source,target) == ((1000,2000) if side == 0 else (2000,1000)), 'UDP ports')
            require(data[8:] == (b'nic\0udp' if side == 0 else b'nic\0reply'), 'UDP binary payload')
            seen_udp.add(side)
            counts['udp'] += 1
        elif protocol == 1:
            require(checksum(data) == 0 and data[0:2] == (b'\x08\0' if side == 0 else b'\0\0'), 'ICMP type/checksum')
            require(data[4:8] == struct.pack('!HH',123,7) and data[8:] == b'nic\0icmp', 'ICMP identity/payload')
            seen_echo.add(side)
            counts['icmp'] += 1
        else:
            require(protocol == 6 and len(data) >= 20 and checksum(ip[12:20]+struct.pack('!BBH',0,6,len(data))+data) == 0, 'TCP checksum')
            source,target,seq,ack = struct.unpack_from('!HHII',data)
            require((source,target) == ((53000,80) if side == 0 else (80,53000)), 'TCP ports')
            header,flags = (data[12] >> 4)*4,data[13]
            require(20 <= header <= len(data) and flags & 4 == 0, 'TCP header/RST')
            tcp.append((side,seq,ack,flags,data[header:]))
            counts['tcp'] += 1
    require(counts['arp'] == 2 and counts['udp'] == 2 and counts['icmp'] == 2 and seen_udp == seen_echo == {0,1}, 'all real link exchanges')
    expected = [b'real NIC TCP\0payload crosses the bounded borrowed transmit buffer more than once', b'reply after NIC EOF']
    base = {}
    for side,seq,ack,flags,payload in tcp:
        if flags & 2:
            require(side not in base or base[side] == (seq+1)&0xffffffff, 'SYN retransmission identity')
            base[side] = (seq+1)&0xffffffff
    require(set(base) == {0,1}, 'bidirectional handshake')
    assembled, fin, acknowledged, segments = [{},{}], [False,False], [False,False], [0,0]
    for side,seq,ack,flags,payload in tcp:
        offset = (seq-base[side])&0xffffffff
        if payload:
            segments[side] += 1
            require(offset+len(payload) <= len(expected[side]), 'TCP stream bounds')
            for i,b in enumerate(payload):
                require(offset+i not in assembled[side] or assembled[side][offset+i] == b, 'duplicate byte identity')
                assembled[side][offset+i] = b
        if flags & 1:
            require(offset+len(payload) == len(expected[side]), 'FIN position')
            fin[side] = True
        if flags & 16:
            distance = (ack-base[1-side])&0xffffffff
            require(distance <= len(expected[1-side])+1, 'ACK cannot acknowledge unsent stream')
            acknowledged[1-side] |= distance == len(expected[1-side])+1
    for side in range(2):
        require(sorted(assembled[side]) == list(range(len(expected[side]))), 'no stream holes')
        require(bytes(assembled[side][i] for i in range(len(expected[side]))) == expected[side], 'exact independent TCP bytes')
    require(all(fin) and all(acknowledged) and segments[0] >= 3, 'partial writes and both FINs acknowledged')
    return {'frames': len(frames), 'protocols': counts, 'tcp_payload_segments': segments,
            'stream_sha256': [hashlib.sha256(b).hexdigest() for b in expected],
            'checks': 'independent Ethernet/ARP, IPv4/UDP/ICMP/TCP checksums, ports, binary streams, sequence and both FIN acknowledgements'}


def inline_policy(changes):
    timekeeping = '#[path='+json.dumps((ROOT/'src/timekeeping/mod.rs').as_posix())+'] pub mod timekeeping;'+chr(10)
    def read(name):
        return changes.get(name, (ROOT/name).read_text(encoding='utf-8'))
    net = read('src/device/net/mod.rs').replace('mod tests;', 'mod tests {\n'+read('src/device/net/tests.rs')+'\n}')
    device = read('src/device/mod.rs').replace('pub mod net;', 'pub mod net {\n'+net+'\n}')
    def absolute_module(match):
        public, name = match.groups()
        path = ROOT/'src/device'/(name+'.rs')
        if not path.is_file():
            path = ROOT/'src/device'/name/'mod.rs'
        require(path.is_file(), 'real device module source: '+name)
        return '#[path = '+json.dumps(path.as_posix())+'] '+(public or '')+'mod '+name+';'
    device = re.sub(r'^(pub )?mod (\w+);$', absolute_module, device, flags=re.M)
    # DMA publication mutations must reach the same production source through
    # an inline module, without changing any file used by the normal build.
    if 'src/device/dma.rs' in changes:
        anchor = '#[path = "'+(ROOT/'src/device/dma.rs').as_posix()+'"] mod dma;'
        device = device.replace(anchor, 'mod dma {\n'+changes['src/device/dma.rs']+'\n}')
    return ('#![cfg_attr(not(test),no_std)]\n'
            '#[path="'+(ROOT/'src/task_runtime/policy/mod.rs').as_posix()+'"] pub mod runtime_policy;\n'
            'pub mod task_runtime {pub use crate::runtime_policy as policy;}\n'
            '#[path="'+(ROOT/'src/memory/mod.rs').as_posix()+'"] pub mod memory;\n'
            'pub mod device {\n'+device+'\n}') + timekeeping


def policy_controls():
    file = 'src/device/net/mod.rs'
    owner = 'owner_namespace_generation_wrap_and_header_gates_hold'
    malformed = 'malformed_completions_quarantine_without_recycling'
    lifecycle = 'transmit_deadline_and_cancel_require_confirmed_reset'
    cases = [
        ('owner',file,'registry.running(self.owner)?;','let _ = registry;',owner),
        ('namespace',file,'ticket.namespace != self.namespace || ticket.sequence != self.sequence','{ let _ = ticket.namespace; false } || ticket.sequence != self.sequence',owner),
        ('index',file,'index != self.used.wrapping_add(1)','false',malformed),
        ('head',file,'head != 0','{ let _ = head; false }',malformed),
        ('length',file,'|| !valid_length','|| { let _ = valid_length; false }',malformed),
        ('receive-retain',file,'self.state = RingState::Completed(frame);','self.state = RingState::Idle;','receive_completion_retains_credit_until_consumed'),
        ('cancel',file,'self.state = RingState::NeedsReset;\n        Ok(())\n    }\n    pub fn expire','self.state = RingState::Idle;\n        Ok(())\n    }\n    pub fn expire',lifecycle),
        ('deadline',file,'now >= self.deadline','now > self.deadline',lifecycle),
        ('reset',file,'if registry.info(self.owner)?.state != State::Stopped','if registry.info(self.owner)?.state == State::Discovered',lifecycle),
        ('header',file,'u16::from_le_bytes([bytes[10], bytes[11]]) != 1','false',owner),
        ('generation',file,'self.sequence.checked_add(1).ok_or(Error::Capacity)?','self.sequence',owner),
        ('dma-publish','src/device/dma.rs','published = true;','published = false;','net_dma_cancel_and_partial_stop_do_not_release_pins'),
    ]
    results=[]
    for name,path,old,new,test in cases:
        source=(ROOT/path).read_text(encoding='utf-8')
        require(source.count(old)==1,'control anchor drift: '+name)
        binary=OUT/('control-'+name+'.exe')
        compile_result=run(['rustc','--edition','2021','--test','-D','warnings','-','-o',binary],source=inline_policy({path:source.replace(old,new,1)}),env=environment())
        result=run([binary,'device::net::tests::'+test,'--exact','--nocapture'],expected=101,env=environment())
        require('assertion' in result['output'] and '0 passed; 1 failed' in result['output'],'control must fail in the designated assertion: '+name)
        results.append({'name':name,'compile_exit':compile_result['exit'],'test':test,**result})
    return results


def hardware_controls(qemu,zig):
    cases=[
        ('merge-negotiation','low & ((1 << 5) | (1 << 15) | (1 << 16) | (1 << 3))','low & ((1 << 5) | (1 << 16) | (1 << 3))','NIC_BAD_HEADER'),
        ('reset-ack','self.reset_device()?;\n        disable_master(self.function)?;','disable_master(self.function)?;','NIC_RESET_STATUS_ZERO'),
        ('busmaster-off','io::Pci.write32(f.address, 4, (command & !4) | (1 << 10))?;','io::Pci.write32(f.address, 4, command | (1 << 10))?;','NIC_BUSMASTER_STILL_ENABLED'),
    ]
    results=[]
    for name,old,new,marker in cases:
        output=OUT/'controls'/name
        root=output/'source'
        for p in (ROOT/'src').rglob('*'):
            if p.is_file() and p.suffix in ['.rs','.S','.ld','.toml','.lock']:
                destination=root/p.relative_to(ROOT)
                destination.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(p,destination)
        path=root/'src/device/baremetal/net.rs'
        source=path.read_text(encoding='utf-8')
        require(source.count(old)==1,'hardware control anchor drift: '+name)
        path.write_text(source.replace(old,new,1),encoding='utf-8')
        binary,build=kernel(zig,root,output)
        result=vm(qemu,binary,expected=35)
        require(marker in result['output'] and 'FAIL ' in result['output'],'hardware control failed outside guard: '+name)
        results.append({'name':name,'build':build,'result':result})
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--qemu', type=Path, default=ROOT/'target/platform-tools/qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig', type=Path, default=ROOT/'target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--development-probe', action='store_true', help='guest checks only, no milestone receipt')
    parser.add_argument('--controls-only', action='store_true', help='policy negative controls only, no receipt')
    parser.add_argument('--receipt', type=Path, default=Path('target/network-nic/acceptance.json'))
    args = parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    if args.controls_only:
        results=policy_controls()
        print('NETWORK_NIC_POLICY_CONTROLS_OK',len(results),flush=True)
        return
    require(args.qemu.is_file() and args.zig.is_file(), 'provide existing --qemu and --zig executables')
    before=snapshot()
    evidence={}
    if not args.development_probe:
        evidence['format']=device_format()
        tests=OUT/'device-tests.exe'
        evidence['no_std']=run(['rustc','--edition','2021','-D','warnings','--crate-type','lib',ROOT/'src/device/harness.rs','-o',OUT/'libdevice.rlib'],env=environment())
        evidence['test_build']=run(['rustc','--edition','2021','-D','warnings','--test',ROOT/'src/device/harness.rs','-o',tests],env=environment())
        evidence['tests']=run([tests,'device::','--test-threads=1','--nocapture'],env=environment())
        match=re.search(r'test result: ok\. (\d+) passed; 0 failed; 0 ignored',evidence['tests']['output'])
        require(match,'device test result missing')
        evidence['device_unit_tests']=int(match[1])
        evidence['policy_controls']=policy_controls()
        evidence['core_command']=run_chain([sys.executable,'-X','utf8','-u',ROOT/'tools/network/acceptance.py','--receipt','target/network-nic/core-acceptance.json'],env=environment(),silence_timeout=300)
        evidence['network_core']=json.loads((OUT/'core-acceptance.json').read_text(encoding='utf-8'))
    binary, build = kernel(args.zig)
    boots=[]
    for mode in ['normal','missing','timeout','poison']:
        result=vm(args.qemu,binary,mode)
        require('NETWORK_NIC_ACCEPTANCE_OK' in result['output'] and 'FAIL ' not in result['output'],'incomplete guest: '+mode)
        boots.append({'mode':mode,**result})
    wire=independent_wire(boots[0]['output'])
    if args.development_probe:
        print('NETWORK_NIC_DEVELOPMENT_PROBE_OK',build['binary_sha256'],json.dumps(wire,sort_keys=True),flush=True)
        return
    evidence.update(build=build,boots=boots,independent_wire=wire,
                    hardware_controls=hardware_controls(args.qemu,args.zig))
    after=snapshot()
    require(before==after,'source changed during acceptance')
    receipt={'schema':'elara.network-nic.v1','date':'2026-11-30','status':'milestone_passed',
             'scope':'QEMU modern VirtIO PCI net, polled RX/TX, shared PhysicalMemory DMA and reset lifecycle; network module remains in_progress',
             'source':after,'evidence':evidence,
             'host_network_configuration_changes':0,'host_network_backend':'QEMU hubport only; no host networking backend',
             'host_network_evidence':'closed reviewed command construction and source boundary; not OS-wide activity monitoring',
             'not_verified':['NIC IRQ integration','physical NIC families','SMP and multiqueue NIC service','Runtime TaskKey and shared IoShaper integration','Ring3 network ABI','IPv6, forwarding, IPv4 options/large datagrams, DHCP, TLS and remaining full-network coverage matrix']}
    path=ROOT/args.receipt
    require(path.resolve().is_relative_to(ROOT.resolve()),'receipt must stay in this worktree')
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    require(json.loads(path.read_text(encoding='utf-8'))==receipt,'JSON roundtrip')
    print('NETWORK_NIC_ACCEPTANCE_OK','device_tests='+str(evidence['device_unit_tests']),
          'network_tests='+str(evidence['network_core']['unit_tests']),
          'policy_controls='+str(len(evidence['policy_controls'])),
          'hardware_controls='+str(len(evidence['hardware_controls'])),'source='+after['sha256'],flush=True)


if __name__ == '__main__':
    main()
