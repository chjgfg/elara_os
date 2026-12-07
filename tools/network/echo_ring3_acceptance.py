"""Real Shell ping on QEMU's user-backend gateway, without host configuration.

The endpoint is internal 10.0.2.2, not evidence of public ICMP reachability.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile

sys.dont_write_bytecode = True
import shell_nss_ring3_acceptance as base

ROOT = base.ROOT
CONFIG = [
    ('etc/nsswitch.conf', b'hosts: files dns\n'),
    ('etc/hosts', b'10.0.2.2 gateway.elara\n'),
    ('etc/resolv.conf', b'nameserver 10.0.2.3\n'),
]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def disk(a, group, output, image):
    original, volume, fixture = base.sh.u.disk(a, group)
    path = output / 'ping.raw'
    shutil.copyfile(original, path)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(volume), mode='r') as old:
            for member in old.getmembers():
                archive.addfile(member, old.extractfile(member) if member.isfile() else None)
        for name, raw, mode in [('bin/ping', image.read_bytes(), 0o111),
                                 *[(name, raw, 0o444) for name, raw in CONFIG]]:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(raw), mode, 0
            archive.addfile(info, io.BytesIO(raw))
    volume = stream.getvalue()
    base.sh.n.require(len(volume) <= 1024*1024, 'original one MiB volume')
    with path.open('r+b') as handle:
        handle.seek(1024*1024);handle.write(volume);handle.write(bytes(1024*1024-len(volume)))
        handle.seek(-512, os.SEEK_END);handle.write(fixture)
    return path, {'sha256': sha(volume), 'bytes': len(volume), 'image_sha256': sha(image.read_bytes())}


def checksum(raw):
    if len(raw)%2:raw += b'\0'
    total = sum(int.from_bytes(raw[i:i+2], 'big') for i in range(0, len(raw), 2))
    while total >> 16:total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def echoes(raw, direction):
    result = []
    for text in re.findall(r'(?m)^EXTERNAL_NIC_' + direction + r' hex=([0-9a-f]+)$', raw):
        frame = bytes.fromhex(text)
        if len(frame)<42 or frame[12:14] != b'\x08\x00':continue
        ip = frame[14:]
        if ip[9] != 1:continue
        header = (ip[0]&15)*4;total = int.from_bytes(ip[2:4], 'big')
        packet = ip[header:total]
        if len(packet)<8 or packet[0] != (8 if direction=='TX' else 0):continue
        base.sh.n.require(header>=20 and total<=len(ip) and checksum(ip[:header])==0 and checksum(packet)==0,
                          'actual complete IPv4/ICMP wire checksum')
        result.append({'source': list(ip[12:16]), 'destination': list(ip[16:20]),
                       'identifier': int.from_bytes(packet[4:6], 'big'),
                       'sequence': int.from_bytes(packet[6:8], 'big'), 'payload': packet[8:].hex()})
    return result


def command_lines():
    commands = ['echo ECHO_REJECT_BEGIN', '/bin/ping -c 2 gateway.elara', 'status', 'echo ECHO_REJECT_END']
    for i in range(4):
        commands += [f'echo ECHO_COMMAND_{i}_BEGIN', '/bin/ping -c 1 gateway.elara', 'status', f'echo ECHO_COMMAND_{i}_END']
    return commands


def segment(raw, name):
    begin, end = 'ECHO_' + name + '_BEGIN\n', 'ECHO_' + name + '_END\n'
    base.sh.n.require(raw.count(begin)==raw.count(end)==1, 'one complete command interval: ' + name)
    return raw.split(begin, 1)[1].split(end, 1)[0]


def validate(raw, denied):
    base.sh.n.require('USER_ACCEPTANCE_OK' in raw and 'EXTERNAL_DMA_RECLAIM pages=3' in raw,
                      'complete original kernel/Shell/lifecycle acceptance')
    reject = segment(raw, 'REJECT')
    base.sh.n.require(re.findall(r'(?m)^[0-9]+$', reject)==['2'] and 'EXTERNAL_NIC_' not in reject,
                      'unsupported count fails before any NIC traffic')
    for i in range(4):
        part = segment(raw, 'COMMAND_' + str(i))
        base.sh.n.require(re.findall(r'(?m)^[0-9]+$', part)==(['1'] if denied else ['0']),
                          'actual ping command sole exit status')
        base.sh.n.require(('1 packets transmitted, 1 received' in part) != denied, 'no fabricated ping success')
    tx, rx = echoes(raw, 'TX'), echoes(raw, 'RX')
    if denied:
        base.sh.n.require('SHELL_NETWORK_GRANT denied' in raw and 'EXTERNAL_NIC_' not in raw, 'no grant means zero wire')
    else:
        base.sh.n.require(len(tx)==len(rx)==4 and len({p['identifier'] for p in tx})==4, 'four real independent Echo identifiers')
        for request in tx:
            base.sh.n.require(request['source']==[10,0,2,15] and request['destination']==[10,0,2,2]
                              and request['identifier']>0 and request['sequence']==1
                              and request['payload']==b'Elara ICMP Echo!'.hex(), 'exact user payload and local gateway tuple')
            base.sh.n.require(sum(reply['source']==request['destination'] and reply['destination']==request['source']
                                  and all(reply[k]==request[k] for k in ['identifier','sequence','payload']) for reply in rx)==1,
                              'one exact real reply for every request')
        base.sh.n.require(len(re.findall(r'(?m)^ECHO_WIRE socket=1 bytes=[0-9]+$', raw))==4, 'actual wire charged to socket holders')
    return {'requests': tx, 'replies': rx, 'denied': denied}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--zig', type=Path, default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu', type=Path, default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--native-receipt', type=Path, default=ROOT/'target/network-echo-native-r2/acceptance.json')
    parser.add_argument('--output-dir', type=Path, default=ROOT/'target/network-echo-ring3-r1')
    args = parser.parse_args()
    output = args.output_dir.resolve()
    base.sh.n.require(output.is_relative_to((ROOT/'target').resolve()) and not output.exists(), 'fresh target-only output')
    base.sh.n.require(args.zig.is_file() and args.qemu.is_file(), 'existing compiler and QEMU')
    native = json.loads(args.native_receipt.read_text(encoding='utf-8'))
    for name, digest in native['sources'].items():
        base.sh.n.require(sha((ROOT/name).read_bytes())==digest, 'exact native-tested source: '+name)
    image = ROOT/native['elf']['artifact']
    base.sh.n.require(sha(image.read_bytes())==native['elf']['elf']['sha256'], 'exact audited ping ELF')
    output.mkdir(parents=True)
    source = base.sh.u.snapshot()
    boots = []
    for denied in [False, True]:
        group = output/('denied' if denied else 'allowed');group.mkdir()
        a = base.sh.u.users(args.qemu,args.zig)
        original = a.build_users
        def users(root,destination):
            original(root,destination)
            shutil.copyfile(image,destination/'users/ping')
        a.build_users = users
        a.UART_COMMANDS = command_lines()+a.UART_COMMANDS
        features = ['network-ping-probe'] + (['network-shell-denied-control'] if denied else [])
        binary = a.build_kernel(output=group,features=features)
        build = json.loads((group/'kernel-build.json').read_text(encoding='utf-8'))
        base.sh.n.require(build['source']==source and build['build']['exit_code']==build['clippy']['exit_code']==0, 'strict frozen kernel')
        for run in range(2):
            folder = group/str(run);folder.mkdir()
            path, volume = disk(a,group,folder,image)
            result = a.capture_vm(base.qemu_args(a,binary,path),33)
            wire = validate(result['stdout'],denied)
            boots.append({'result': result, 'wire': wire, 'volume': volume, 'build': build})
    base.sh.n.require(base.sh.u.snapshot()==source, 'all production inputs remain frozen')
    value = {'schema': 'elara.network-echo-ring3.v1', 'status': 'ring3_development_passed',
             'source': source, 'fresh_boots': len(boots), 'backend': 'qemu-user',
             'endpoint': '10.0.2.2', 'public_echo_proven': False,
             'host_network_configuration_changes': False, 'boots': boots,
             'native_receipt_sha256': sha(args.native_receipt.read_bytes())}
    path = output/'acceptance.json'
    with path.open('x',encoding='utf-8',newline='\n') as handle:
        json.dump(value,handle,ensure_ascii=False,indent=2);handle.write('\n');handle.flush();os.fsync(handle.fileno())
    base.sh.n.require(json.loads(path.read_text(encoding='utf-8'))==value, 'durable receipt roundtrip')
    print('NETWORK_ECHO_RING3_OK fresh_boots=4 exchanges=8 public_echo=false sha256='+sha(path.read_bytes()),flush=True)


if __name__=='__main__':
    main()
