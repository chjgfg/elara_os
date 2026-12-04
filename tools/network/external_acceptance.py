"""Ring3 DNS/TCP/HTTP evidence using only QEMU's in-process user backend.

Does not change host adapters, DNS, routes, firewall, proxy, services or drivers.
Native boundary models are separately labeled and never count as wire evidence.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
sys.dont_write_bytecode = True
import socket_acceptance as s
import nic_acceptance as n
import unified_irq_acceptance as u
import external_wire
import external_controls

ROOT = n.ROOT
OUT = ROOT/'target/network-external'
NET = ROOT/'src/user_runtime/sdk/net'


def native_source(overrides=None):
    overrides = overrides or {}
    def read(path):
        return overrides.get(path.relative_to(ROOT).as_posix(), path.read_text(encoding='utf-8'))
    header = read(ROOT/'src/user_runtime/sdk/elara.h')
    for old, new in [('typedef unsigned long el_u64;', 'typedef unsigned long long el_u64;'),
                     ('typedef long el_i64;', 'typedef long long el_i64;')]:
        n.require(header.count(old) == 1, 'actual LP64 SDK declaration')
        header = header.replace(old, new, 1)
    begin = header.index('static inline el_i64 el_call(')
    end = header.index('\n}', begin)+2
    declaration = 'static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n'
    header = header[:begin]+declaration+header[begin:end].split('{', 1)[0]+'{return mock_call(n,a,b,c); }'+header[end:]
    header = header.replace('static inline ', 'static inline __attribute__((unused)) ')
    interface = read(NET/'net.h').replace('#include "../elara.h"', '', 1)
    copy = 'void *el_memcpy(void *d,const void *s,el_u64 n){unsigned char *o=d;const unsigned char *i=s;for(el_u64 k=0;k<n;k++)o[k]=i[k];return d;}'
    parts = [header, interface, copy]
    ports = read(NET/'ports/ports.h').replace('#include "../../elara.h"', '', 1)
    parts.append(ports)
    for file in ['dns/mod.c', 'http/mod.c', 'client/mod.c']:
        source = read(NET/file)
        n.require(source.count('#include "../net.h"') == 1, 'actual net include')
        # Separate translation units have private helper names. Preserve that
        # isolation while concatenating in-memory for the native boundary test.
        source = source.replace('#include "../net.h"', '', 1)
        source = source.replace('#include "../ports/ports.h"', '', 1)
        prefix = file.split('/')[0]+'_'
        for symbol in ['lower', 'word', 'equal', 'header', 'token']:
            source = re.sub(r'\b'+symbol+r'\b', prefix+symbol, source)
        parts.append(source)
    parts.append(read(NET/'tests.c').replace('#include "net.h"', '', 1))
    return '\n'.join(parts)


def native(zig):
    output = OUT/'native-tests.exe'
    build = n.run([zig, 'cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1',
                   '-x', 'c', '-', '-o', output], source=native_source(), env=n.environment())
    run = n.run([output], env=n.environment())
    n.require('NET_NATIVE_TESTS_OK groups=5 hostile_cases=8192 transport=modeled_only' in run['output'],
              'actual user library parser and client boundary tests')
    return {'build': build, 'tests': run}


def users(qemu, zig, host):
    a = s.users(qemu, zig)
    original = a.build_users
    def build_users(root, output):
        original(root, output)
        sdk = root/'src/user_runtime/sdk'
        flags = [zig, 'cc', '-target', 'x86_64-linux-musl', '-nostdlib', '-ffreestanding',
                 '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                 '-mno-red-zone', '-Oz', '-g0', '-Werror', '-Wall', '-Wextra', '-fPIC',
                 '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
                 '-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
        a.capture([*flags, '-DEL_NET_TEST_HOST="'+host+'"', sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
                   sdk/'net/dns/mod.c', sdk/'net/http/mod.c', sdk/'net/client/mod.c',
                   root/'src/user_runtime/apps/net_external/mod.c', '-o', output/'users/network'])
        n.require((output/'users/network').stat().st_size <= 16*1024, 'bounded real Ring3 external NET ELF')
    a.build_users = build_users
    return a


def guest(a, binary, output, host):
    path, _, _ = s.socket_disk(a, output)
    args = [a.QEMU, '-machine', 'pc', '-accel', 'tcg', '-cpu', 'max', '-smp', '2', '-m', '20M',
            '-object', 'memory-backend-ram,id=mem0,size=10M', '-object', 'memory-backend-ram,id=mem1,size=10M',
            '-numa', 'node,nodeid=0,cpus=0,memdev=mem0', '-numa', 'node,nodeid=1,cpus=1,memdev=mem1',
            '-numa', 'dist,src=0,dst=1,val=21',
            '-drive', f'file={path},format=raw,if=none,id=asyncblock,cache=writeback',
            '-device', 'virtio-blk-pci,disable-legacy=on,drive=asyncblock,addr=4',
            '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-no-reboot', '-nic', 'none',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', binary,
            '-netdev', 'user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off',
            '-device', 'virtio-net-pci,disable-legacy=on,netdev=external,mac=02:00:00:00:00:01,addr=5']
    result = a.capture_vm(args, 33)
    out = result['stdout']
    n.require('RING3_NET_EXTERNAL_OK host='+host+' path=/robots.txt' in out
              and 'PASS ring3_external_dns_tcp_http_original_runtime' in out
              and 'EXTERNAL_DMA_RECLAIM pages=3' in out and 'USER_ACCEPTANCE_OK' in out,
              'real guest application, original lifecycle, DMA reset and final kernel acceptance')
    result['wire_oracle'] = external_wire.verify(out, host)
    result['wire_oracle_controls'] = external_wire.controls(out, host)
    result['network_app_sha256'] = hashlib.sha256((output/'users/network').read_bytes()).hexdigest()
    return result


def formal(args, before):
    """Current sources, targeted old paths, and immutable historical receipts."""
    n.require(not args.receipt.exists(), 'never overwrite an existing formal receipt')
    import census
    import ipv6_acceptance as ipv6
    import listener_acceptance as listener
    history = ipv6.historical()
    prior = 'docs/network-ipv6-loopback-acceptance-2026-12-02.json'
    history[prior] = hashlib.sha256((ROOT/prior).read_bytes()).hexdigest()
    dependency, flags = s.core.protocol_dependency()
    s.OUT.mkdir(parents=True, exist_ok=True)
    formatting = n.run(['rustfmt', '--check', '--edition=2021', '--config',
        'reorder_modules=false,skip_children=true', ROOT/'src/network_runtime/sockets/policy_set/mod.rs',
        ROOT/'src/network_runtime/sockets/policy_set/tests.rs',
        ROOT/'src/user_runtime/baremetal/external/mod.rs'], env=n.environment())
    evidence = {'dependency':dependency, 'new_formatting':formatting, 'native':native(args.zig),
                'shared':s.policy(flags)}
    evidence['controls'] = external_controls.run(args.zig, flags, native_source, OUT)
    evidence['external'] = []
    for mode in ['intx', 'msix']:
        for host in ['www.baidu.com', 'www.youtube.com']:
            a = users(args.qemu, args.zig, host)
            output = OUT/mode
            features = ['network-external-probe']+(['network-msix-probe'] if mode == 'msix' else [])
            binary = a.build_kernel(output=output, features=features)
            evidence['external'].append({'mode':mode, 'host':host,
                'build':json.loads((output/'kernel-build.json').read_text(encoding='utf-8')),
                'boot':guest(a, binary, output, host)})
    evidence['regressions'] = []
    a = s.users(args.qemu, args.zig)
    # Re-run every changed open path, including original complete Ring3/Shell,
    # block IRQ, persistent reboot and separate independent wire decoders.
    for kind, mode in [('udp', 'intx'), ('tcp', 'msix'), ('listener', 'intx')]:
        output = OUT/'regression'/kind
        binary, build = s.build(a, ROOT, output, mode, tcp=kind == 'tcp', listener=kind == 'listener')
        run = listener.guests if kind == 'listener' else s.tcp_guests if kind == 'tcp' else s.guests
        evidence['regressions'].append({'kind':kind, 'mode':mode, 'build':build,
                                        'boots':run(a, binary, output, mode)})
    n.require(u.snapshot() == before, 'unchanged complete current source freeze')
    n.require(all(hashlib.sha256((ROOT/path).read_bytes()).hexdigest() == digest
                  for path,digest in history.items()), 'all fourteen historical receipts remain byte-identical')
    runs = s.qemu_runs(evidence)
    n.require(len(runs) == 10 and all(run['exit_code'] == 33 for run in runs), 'ten current-source successful guest boots')
    n.require(census.validate(evidence['shared']['test_identities']) == census.GROUPS, 'exact current shared census')
    value = {'schema':'elara.network-external.v1', 'status':'milestone_passed', 'source':before,
             'historical_receipts':history, 'host_network_configuration_changes':False,
             'scope':'bounded Ring3 UDP DNS A and TCP4 HTTP/1.0 over QEMU in-process user backend',
             'qemu_boots':len(runs), 'evidence':evidence,
             'historical_scope':'previous 77-boot IPv6 receipt is retained, not reported as rerun on these sources',
             'not_verified':['HTTPS/TLS', 'IPv6 external networking', 'full seven-item coverage', 'physical hardware',
                             'per-socket wire ownership and fair/SMP queues', 'complete DNS/NSS and network services']}
    path = args.receipt
    n.require(not path.exists(), 'never overwrite an existing formal receipt')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'formal evidence JSON round trip')
    print(f'NETWORK_EXTERNAL_MILESTONE_OK shared={census.TOTAL} native_groups=5 rust_controls=6 native_controls=8 qemu_boots=10', flush=True)


def verify_receipt(path):
    """Read-only audit of the immutable receipt; does not claim a fresh boot."""
    import census
    value = json.loads(path.read_text(encoding='utf-8'))
    n.require(value['schema'] == 'elara.network-external.v1' and value['status'] == 'milestone_passed',
              'formally accepted external milestone')
    n.require(value['source'] == u.snapshot(), 'receipt matches every current frozen source')
    history = value['historical_receipts']
    n.require(len(history) == 14 and all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest
              for name,digest in history.items()), 'fourteen immutable historical receipts')
    evidence = value['evidence']
    census.validate(evidence['shared']['test_identities'])
    names = re.findall(r'^test (\S+) \.\.\. ok$', evidence['shared']['tests']['output'], re.M)
    n.require(names == evidence['shared']['test_identities'] and evidence['shared']['tests']['exit'] == 0,
              'exact recorded shared test execution')
    for kind, count, exit_code in [('rust', 6, 101), ('native', 8, 1)]:
        controls = evidence['controls'][kind]
        n.require(len(controls) == count and len({item['name'] for item in controls}) == count, 'all named controls')
        for item in controls:
            n.require(item['build']['exit'] == 0 and item['test']['exit'] == exit_code
                      and item['guard'] in item['test']['output'], 'compiled designated control: '+item['name'])
    pairs = {(item['mode'],item['host']) for item in evidence['external']}
    n.require(len(evidence['external']) == 4 and pairs == {(mode,host) for mode in ['intx','msix']
              for host in ['www.baidu.com','www.youtube.com']}, 'both real sites and interrupt paths')
    for item in evidence['external']:
        boot = item['boot']
        n.require(external_wire.verify(boot['stdout'],item['host']) == boot['wire_oracle']
                  and external_wire.controls(boot['stdout'],item['host']) == boot['wire_oracle_controls'],
                  'independently decoded original captured wire and oracle counterexamples')
    runs = s.qemu_runs(evidence)
    n.require(value['qemu_boots'] == len(runs) == 10 and all(run['exit_code'] == 33 for run in runs),
              'ten recorded successful actual guest boots')
    print(f'NETWORK_EXTERNAL_RECEIPT_OK shared={census.TOTAL} recorded_boots=10 fresh_boots=0 sha256='+
          hashlib.sha256(path.read_bytes()).hexdigest(), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--qemu', type=Path, default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig', type=Path, default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--native-only', action='store_true')
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--receipt', type=Path, default=OUT/'acceptance.json')
    parser.add_argument('--verify-receipt', type=Path)
    parser.add_argument('--mode', choices=['intx', 'msix'], default='intx')
    parser.add_argument('--host', choices=['www.baidu.com', 'www.youtube.com'], default='www.baidu.com')
    args = parser.parse_args()
    if args.verify_receipt:
        n.require(not args.full and not args.native_only, 'read-only verification is a separate operation')
        verify_receipt(args.verify_receipt)
        return
    n.require(args.zig.is_file() and (args.native_only or args.qemu.is_file()), 'existing verified tool paths')
    OUT.mkdir(parents=True, exist_ok=True)
    before = u.snapshot()
    if args.full:
        n.require(not args.native_only and args.qemu.is_file(), 'full mode needs actual guests')
        formal(args, before)
        return
    evidence = {'native': native(args.zig)}
    if not args.native_only:
        a = users(args.qemu, args.zig, args.host)
        output = OUT/args.mode
        features = ['network-external-probe']+(['network-msix-probe'] if args.mode == 'msix' else [])
        binary = a.build_kernel(output=output, features=features)
        evidence['build'] = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
        evidence['boot'] = guest(a, binary, output, args.host)
    n.require(u.snapshot() == before, 'source unchanged during evidence collection')
    value = {'schema': 'elara.network-external.v1', 'status': 'development_passed', 'source': before,
             'mode': args.mode, 'host':args.host, 'host_network_configuration_changes': False, 'evidence': evidence,
             'not_verified': ['HTTPS/TLS', 'IPv6 external networking', 'full seven-item coverage', 'physical hardware']}
    path = OUT/('native.json' if args.native_only else args.mode+'-'+args.host+'.json')
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'evidence JSON round trip')
    print('NETWORK_EXTERNAL_DEVELOPMENT_OK native_only='+str(args.native_only)+' mode='+args.mode, flush=True)


if __name__ == '__main__':
    main()
