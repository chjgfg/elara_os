"""Real Ring3 DHCP -> published DNS -> A lookup -> stale binding acceptance.

QEMU uses only its in-process user backend. This runner does not configure host
adapters, DNS, routes, firewall rules, services, proxies, or drivers.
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

import external_acceptance as external
import nic_acceptance as nic
import socket_acceptance as sockets
import unified_irq_acceptance as unified

ROOT = nic.ROOT
OUT = ROOT / 'target/network-dhcp-dns-ring3'
HOST = 'www.baidu.com'
MAC = bytes.fromhex('020000000001')
CLIENT = bytes((10, 0, 2, 15))
GATEWAY = bytes((10, 0, 2, 2))
DNS = bytes((10, 0, 2, 3))
XID = 0x44534831


def require(value, message):
    if not value:
        raise AssertionError(message)


def users(qemu: Path, zig: Path):
    app = external.users(qemu, zig, HOST)
    original = app.build_users

    def build_users(root: Path, output: Path):
        original(root, output)
        sdk = root / 'src/user_runtime/sdk'
        source = root / 'src/user_runtime/apps/net_dhcp_external/mod.c'
        exports = output / 'users/network.exports'
        exports.write_text('{ global: _start; local: *; };', encoding='ascii')
        flags = [zig, 'cc', '-target', 'x86_64-linux-musl', '-nostdlib', '-ffreestanding',
                 '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                 '-mno-red-zone', '-Oz', '-g0', '-Werror', '-Wall', '-Wextra', '-fPIC',
                 '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
                 '-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,'
                 '--build-id=none,-z,max-page-size=4096,--version-script=' + str(exports)]
        app.capture([*flags, sdk / 'start.S', sdk / 'runtime.c', sdk / 'threads.c',
                     sdk / 'thread.S', sdk / 'net/dns/mod.c', sdk / 'net/dns_config/mod.c',
                     sdk / 'net/dns_config/binding.c',
                     sdk / 'net/dns_config/resolver/mod.c', source,
                     '-o', output / 'users/network'])
        size = (output / 'users/network').stat().st_size
        require(size <= 16 * 1024, 'DHCP Ring3 ELF stays within the existing executable file limit')

    app.build_users = build_users
    return app


def read_dns_name(packet: bytes, offset: int):
    labels = []
    cursor = offset
    after = None
    visited = set()
    for _ in range(128):
        require(cursor < len(packet), 'DNS name outside packet')
        count = packet[cursor]
        if count & 0xc0 == 0xc0:
            require(cursor + 1 < len(packet), 'truncated DNS compression pointer')
            target = ((count & 0x3f) << 8) | packet[cursor + 1]
            require(target < len(packet) and target not in visited, 'invalid DNS compression pointer')
            visited.add(target)
            if after is None:
                after = cursor + 2
            cursor = target
            continue
        require(count & 0xc0 == 0 and count <= 63 and cursor + 1 + count <= len(packet),
                'invalid DNS label')
        cursor += 1
        if count == 0:
            return '.'.join(labels).lower(), (after if after is not None else cursor)
        labels.append(packet[cursor:cursor + count].decode('ascii').lower())
        cursor += count
    raise AssertionError('DNS name exceeds pointer/label bound')


def parse_dns(packet: bytes):
    require(len(packet) >= 12, 'short DNS packet')
    ident, flags, qd, an, ns, ar = struct.unpack_from('!HHHHHH', packet)
    cursor = 12
    questions = []
    for _ in range(qd):
        name, cursor = read_dns_name(packet, cursor)
        require(cursor + 4 <= len(packet), 'truncated DNS question')
        kind, klass = struct.unpack_from('!HH', packet, cursor)
        questions.append((name, kind, klass))
        cursor += 4
    answers = []
    for section, count in [('answer', an), ('authority', ns), ('additional', ar)]:
        for _ in range(count):
            owner, cursor = read_dns_name(packet, cursor)
            require(cursor + 10 <= len(packet), 'truncated DNS resource record')
            kind, klass, ttl, length = struct.unpack_from('!HHIH', packet, cursor)
            cursor += 10
            require(cursor + length <= len(packet), 'DNS resource data outside packet')
            data_at = cursor
            data = packet[cursor:cursor + length]
            if section == 'answer' and klass == 1 and kind == 1 and length == 4:
                answers.append((owner, '.'.join(str(part) for part in data), ttl))
            elif section == 'answer' and klass == 1 and kind == 5:
                target, end = read_dns_name(packet, data_at)
                require(end == data_at + length, 'DNS CNAME length mismatch')
                answers.append((owner, target, ttl))
            cursor += length
    require(cursor == len(packet), 'trailing or unparsed DNS bytes')
    return {'id': ident, 'flags': flags, 'questions': questions,
            'answer_count': an, 'answers': answers}


def parse_udp(frame: bytes):
    require(len(frame) >= 60 and frame[12:14] == b'\x08\x00', 'Ethernet IPv4 frame')
    ip = frame[14:]
    header = (ip[0] & 15) * 4
    require(ip[0] >> 4 == 4 and header >= 20 and len(ip) >= header,
            'IPv4 header shape')
    total = struct.unpack_from('!H', ip, 2)[0]
    require(header <= total <= len(ip) and nic.checksum(ip[:header]) == 0,
            'IPv4 total length/checksum')
    require(ip[9] == 17 and struct.unpack_from('!H', ip, 6)[0] & 0x3fff == 0,
            'non-fragmented UDP/IPv4')
    udp = ip[header:total]
    require(len(udp) >= 8, 'short UDP datagram')
    source, target, size, check = struct.unpack_from('!HHHH', udp)
    require(8 <= size == len(udp), 'UDP length')
    if check:
        pseudo = ip[12:20] + struct.pack('!BBH', 0, 17, size)
        require(nic.checksum(pseudo + udp) == 0, 'UDP checksum')
    return {'source_ip': ip[12:16], 'target_ip': ip[16:20],
            'source_port': source, 'target_port': target,
            'payload': udp[8:], 'source_mac': frame[6:12],
            'target_mac': frame[:6]}


def dhcp_options(payload: bytes):
    require(len(payload) >= 240 and payload[236:240] == b'\x63\x82\x53\x63',
            'BOOTP DHCP cookie')
    xid = struct.unpack_from('!I', payload, 4)[0]
    message_type = payload[240:]
    options = {}
    cursor = 0
    while cursor < len(message_type):
        code = message_type[cursor]
        cursor += 1
        if code == 255:
            break
        if code == 0:
            continue
        require(cursor < len(message_type), 'truncated DHCP option length')
        size = message_type[cursor]
        cursor += 1
        require(cursor + size <= len(message_type), 'truncated DHCP option data')
        options.setdefault(code, []).append(message_type[cursor:cursor + size])
        cursor += size
    require(len(options.get(53, [])) == 1 and len(options[53][0]) == 1,
            'one DHCP message type')
    return {'xid': xid, 'type': options[53][0][0], 'yiaddr': payload[16:20],
            'chaddr': payload[28:34], 'options': options}


def option_ip(options, code):
    values = options.get(code, [])
    require(len(values) == 1 and len(values[0]) >= 4 and len(values[0]) % 4 == 0,
            'DHCP IPv4 option ' + str(code))
    return [values[0][index:index + 4] for index in range(0, len(values[0]), 4)]


def verify_wire(output: str):
    tx_rx = list(re.finditer(r'^EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)$', output, re.M))
    require(tx_rx, 'no independently captured NIC frames')
    markers = {}
    for name in ['DHCP_RING3_BOUND ticks=', 'RING3_DHCP_DNS_LOOKUP_OK address=',
                 'RING3_DHCP_DNS_BIND_OPEN_OK', 'DHCP_RING3_STOPPED ticks=',
                 'RING3_DHCP_DNS_REVOKED state=', 'RING3_DHCP_DNS_CLOSED_STATUS badhandle=true']:
        require(output.count(name) == 1, 'unique lifecycle marker ' + name)
        markers[name] = output.index(name)
    require(list(markers.values()) == sorted(markers.values()), 'DHCP/DNS lifecycle marker order')
    bound_at = markers['DHCP_RING3_BOUND ticks=']
    lookup_at = markers['RING3_DHCP_DNS_LOOKUP_OK address=']
    stopped_at = markers['DHCP_RING3_STOPPED ticks=']
    dhcp, dns_queries, dns_answers, udp_count, tcp_count, arp_count = [], [], [], 0, 0, 0
    records = []
    for event in tx_rx:
        direction, encoded = event.groups()
        frame = bytes.fromhex(encoded)
        require(len(frame) >= 14, 'captured Ethernet header')
        require(frame[6:12] == MAC if direction == 'TX' else frame[:6] in [MAC, bytes([255]) * 6],
                'captured Ethernet source/destination MAC')
        if direction == 'TX':
            require(event.start() < stopped_at, 'no guest frame after DHCP stop')
        record = {'direction': direction, 'offset': event.start(),
                  'phase': 'acquiring' if event.start() < bound_at else
                           'applied' if event.start() < stopped_at else 'withdrawn'}
        records.append(record)
        if frame[12:14] == b'\x08\x06':
            arp_count += 1
            record['protocol'] = 'arp'
            continue
        require(len(frame) >= 34 and frame[12:14] == b'\x08\x00', 'IPv4 or ARP Ethernet frame')
        ip_protocol = frame[23]
        if ip_protocol == 6:
            tcp_count += 1
            record['protocol'] = 'tcp'
            continue
        require(ip_protocol == 17, 'only DHCP/DNS UDP or ARP in this probe')
        udp_count += 1
        packet = parse_udp(frame)
        record.update({'protocol': 'udp', 'source_port': packet['source_port'],
                       'target_port': packet['target_port']})
        if direction == 'TX':
            require(packet['source_mac'] == MAC, 'guest transmit MAC')
        if packet['source_port'] == 68 and packet['target_port'] == 67:
            require(direction == 'TX' and packet['source_ip'] == bytes(4),
                    'DHCP client uses unconfigured IPv4 interface')
            item = dhcp_options(packet['payload'])
            require(item['xid'] == XID and item['chaddr'] == MAC,
                    'DHCP client transaction and MAC identity')
            require(event.start() < bound_at, 'DHCP client acquisition precedes applied publication')
            dhcp.append((direction, item))
            continue
        if packet['source_port'] == 67 and packet['target_port'] == 68:
            require(direction == 'RX', 'DHCP server packet received from backend')
            item = dhcp_options(packet['payload'])
            require(item['xid'] == XID and item['chaddr'] == MAC,
                    'DHCP server transaction and MAC identity')
            require(event.start() < bound_at, 'DHCP server acquisition precedes applied publication')
            dhcp.append((direction, item))
            continue
        if packet['source_port'] == 53000 and packet['target_port'] == 53:
            require(direction == 'TX' and packet['source_ip'] == CLIENT
                    and packet['target_ip'] == DNS, 'DHCP-configured DNS query route')
            require(bound_at < event.start() < lookup_at, 'DNS request uses applied configuration before result')
            dns_queries.append(parse_dns(packet['payload']))
            continue
        if packet['source_port'] == 53 and packet['target_port'] == 53000:
            require(direction == 'RX' and packet['source_ip'] == DNS
                    and packet['target_ip'] == CLIENT and packet['target_mac'] == MAC,
                    'DNS response returns to bound socket')
            require(bound_at < event.start() < lookup_at, 'DNS response precedes result delivery')
            dns_answers.append(parse_dns(packet['payload']))
            continue
        require(False, 'unauthorized guest UDP flow' if direction == 'TX' else 'unrelated inbound UDP flow')

    messages = [(direction, item['type'], item) for direction, item in dhcp]
    expected = [('TX', 1), ('RX', 2), ('TX', 3), ('RX', 5)]
    positions = []
    start = 0
    for direction, message_type in expected:
        found = next((index for index in range(start, len(messages))
                      if messages[index][:2] == (direction, message_type)), None)
        require(found is not None, 'DHCP DORA stage ' + direction + '/' + str(message_type))
        positions.append(found)
        start = found + 1
    ack = messages[positions[-1]][2]
    require(all(item['type'] in [1, 2, 3, 5] for _, item in dhcp),
            'only expected DHCP acquisition messages')
    require(ack['yiaddr'] == CLIENT and ack['options'].get(1) == [bytes((255, 255, 255, 0))],
            'DHCP ACK address and /24 mask')
    require(option_ip(ack['options'], 3) == [GATEWAY], 'DHCP default route')
    require(option_ip(ack['options'], 6) == [DNS], 'DHCP-published DNS server')
    require(option_ip(ack['options'], 54) == [GATEWAY], 'selected DHCP server')
    require(len(dns_queries) == len(dns_answers) == 1, 'one real DNS query and response')
    query, answer = dns_queries[0], dns_answers[0]
    require(query['id'] == 0x4453 and query['questions'] == [(HOST, 1, 1)],
            'real Ring3 A query for approved external hostname')
    require(answer['id'] == query['id'] and answer['flags'] & 0x8000
            and answer['flags'] & 15 == 0 and answer['questions'] == query['questions'],
            'matching successful DNS response')
    addresses = {item[1] for item in answer['answers']
                 if re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', item[1])}
    aliases = {item[0]: item[1] for item in answer['answers']
               if re.fullmatch(r'[a-z0-9.-]+', item[1]) and '.' in item[1]}
    resolved = re.search(r'^RING3_DHCP_DNS_LOOKUP_OK address=((?:\d{1,3}\.){3}\d{1,3}) sends=([1-9][0-9]*)$',
                         output, re.M)
    require(resolved is not None, 'Ring3 resolver reports actual send syscall count')
    reachable = {HOST}
    current = HOST
    for _ in range(8):
        if current in aliases:
            current = aliases[current]
            reachable.add(current)
    matching = {address for owner, address, _ in answer['answers']
                if owner in reachable and re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', address)}
    require(addresses and resolved[1] in matching, 'resolved address is in captured DNS answer chain')
    require(tcp_count == 0, 'DHCP DNS-only probe emitted no unrelated TCP')
    require('RING3_DHCP_DNS_REVOKED state=unavailable detail=disabled retirement=closed send=stale' in output,
            'old DNS-bound handle was closed and rejected after publication withdrawal')
    require('DHCP_RING3_BOUND ticks=' in output and 'DHCP_RING3_STOPPED ticks=' in output,
            'DHCP service bound and withdrew its DNS publication')
    return {'frames': len(tx_rx), 'udp_frames': udp_count, 'arp_frames': arp_count,
            'dhcp_messages': [{'direction': direction, 'type': item['type']} for direction, item in dhcp],
            'dhcp_address': '.'.join(str(part) for part in ack['yiaddr']),
            'dhcp_gateway': '.'.join(str(part) for part in option_ip(ack['options'], 3)[0]),
            'dhcp_dns': '.'.join(str(part) for part in option_ip(ack['options'], 6)[0]),
            'dns_question': query['questions'][0][0], 'dns_answer_count': answer['answer_count'],
            'send_syscalls': int(resolved[2]), 'dns_wire_datagrams': len(dns_queries),
            'resolved_address': resolved[1], 'old_binding_revoked': True,
            'closed_status_is_badhandle': True, 'frame_causality': records,
            'host_network_configuration_changes': False}


def wire_controls(output: str):
    event = next(match for match in re.finditer(r'^EXTERNAL_NIC_TX hex=([0-9a-f]+)$', output, re.M)
                 if parse_control_dns(match.group(1)))
    original = bytes.fromhex(event.group(1))
    changed = bytearray(original)
    header = (changed[14] & 15) * 4
    udp_at = 14 + header
    struct.pack_into('!H', changed, udp_at, 53001)
    struct.pack_into('!H', changed, udp_at + 6, 0)
    udp = changed[udp_at:]
    pseudo = changed[26:34] + struct.pack('!BBH', 0, 17, len(udp))
    struct.pack_into('!H', changed, udp_at + 6, nic.checksum(pseudo + udp) or 65535)
    require(parse_udp(bytes(changed))['source_port'] == 53001, 'checksum-valid revoked-port counterexample')
    controls = []
    for name, anchor, frame, expected in [
        ('unrequested-binding-send', 'RING3_DHCP_DNS_BIND_OPEN_OK\n', bytes(changed), 'unauthorized guest UDP flow'),
        ('revoked-binding-wire', re.search(r'^DHCP_RING3_STOPPED ticks=[0-9]+\n', output, re.M).group(),
         bytes(changed), 'no guest frame after DHCP stop'),
        ('old-resolver-wire', re.search(r'^DHCP_RING3_STOPPED ticks=[0-9]+\n', output, re.M).group(),
         original, 'no guest frame after DHCP stop'),
    ]:
        insertion = 'EXTERNAL_NIC_TX hex=' + frame.hex() + '\n'
        mutated = output.replace(anchor, anchor + insertion, 1)
        require(mutated != output, 'exact oracle mutation anchor ' + name)
        try:
            verify_wire(mutated)
        except AssertionError as error:
            require(str(error) == expected, 'specific wire rejection ' + name)
            controls.append({'name': name, 'rejected': expected})
        else:
            raise AssertionError('wire counterexample was accepted: ' + name)
    return controls


def parse_control_dns(encoded: str):
    frame = bytes.fromhex(encoded)
    return len(frame) >= 42 and frame[12:14] == b'\x08\x00' and frame[23] == 17 \
        and parse_udp(frame)['source_port'] == 53000


def boot(app, binary, output: Path):
    disk, volume, fixture = sockets.socket_disk(app, output)
    args = [app.QEMU, '-machine', 'pc', '-accel', 'tcg', '-cpu', 'max', '-smp', '2', '-m', '20M',
            '-object', 'memory-backend-ram,id=mem0,size=10M',
            '-object', 'memory-backend-ram,id=mem1,size=10M',
            '-numa', 'node,nodeid=0,cpus=0,memdev=mem0',
            '-numa', 'node,nodeid=1,cpus=1,memdev=mem1',
            '-numa', 'dist,src=0,dst=1,val=21',
            '-drive', f'file={disk},format=raw,if=none,id=asyncblock,cache=writeback',
            '-device', 'virtio-blk-pci,disable-legacy=on,drive=asyncblock,addr=4',
            '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-no-reboot', '-nic', 'none',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', binary,
            '-netdev', 'user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off',
            '-device', 'virtio-net-pci,disable-legacy=on,netdev=external,mac=02:00:00:00:00:01,addr=5']
    result = app.capture_vm(args, 33)
    text = result['stdout']
    for marker in ['EXTERNAL_GUEST_CONFIG ipv4=unconfigured dhcp=true',
                   'RING3_DHCP_DNS_ACCEPTANCE_OK',
                   'PASS ring3_dhcp_dns_applied_query_binding_revocation',
                   'USER_ACCEPTANCE_OK']:
        require(marker in text, 'guest acceptance marker: ' + marker)
    require('FAIL ' not in text, 'kernel did not report a failed scenario')
    result['independent_wire'] = verify_wire(text)
    result['wire_necessity_controls'] = wire_controls(text)
    result['kernel_sha256'] = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
    result['network_app_sha256'] = hashlib.sha256((output / 'users/network').read_bytes()).hexdigest()
    with disk.open('rb') as handle:
        handle.seek(1024 * 1024)
        require(handle.read(len(volume)) == volume, 'read-only boot volume stayed unchanged')
        handle.seek(-512, 2)
        require(handle.read(512) == fixture, 'block fixture stayed unchanged')
    return result


def verify_receipt(path: Path):
    value = json.loads(path.read_text(encoding='utf-8'))
    require(value['schema'] == 'elara.network-dhcp-dns-ring3.v1'
            and value['status'] == 'development_passed', 'development acceptance receipt')
    require(value['source'] == unified.snapshot(), 'receipt matches exact current source snapshot')
    require(verify_wire(value['boot']['stdout']) == value['boot']['independent_wire'],
            'independently replayed DHCP/DNS wire oracle')
    require(wire_controls(value['boot']['stdout']) == value['boot']['wire_necessity_controls'],
            'replayed checksum-valid old-binding wire counterexamples')
    require(value['boot']['exit_code'] == 33, 'actual guest debug-exit success status')
    print('DHCP_DNS_RING3_RECEIPT_OK fresh_boots=0 sha256=' + hashlib.sha256(path.read_bytes()).hexdigest(),
          flush=True)


def main():
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', type=Path, default=platform / 'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig', type=Path, default=platform / 'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--receipt', type=Path, default=OUT / 'acceptance.json')
    parser.add_argument('--verify-receipt', type=Path)
    args = parser.parse_args()
    if args.verify_receipt:
        verify_receipt(args.verify_receipt)
        return
    require(args.qemu.is_file() and args.zig.is_file(), 'verified absolute QEMU and Zig tool paths')
    require(not args.receipt.exists(), 'never overwrite an existing acceptance receipt')
    OUT.mkdir(parents=True, exist_ok=True)
    before = unified.snapshot()
    app = users(args.qemu, args.zig)
    app.ZIG = args.zig
    app.QEMU = args.qemu
    binary = app.build_kernel(output=OUT, features=['network-dhcp-dns-probe'])
    manifest = json.loads((OUT / 'kernel-build.json').read_text(encoding='utf-8'))
    require(manifest['build']['exit_code'] == manifest['clippy']['exit_code'] == 0,
            'strict feature build and clippy')
    require(unified.snapshot() == before, 'source stayed fixed during build')
    boot_result = boot(app, binary, OUT)
    require(unified.snapshot() == before, 'source stayed fixed during QEMU guest')
    value = {'schema': 'elara.network-dhcp-dns-ring3.v1', 'status': 'development_passed',
             'source': before, 'feature': 'network-dhcp-dns-probe', 'domain': HOST,
             'host_network_configuration_changes': False,
             'backend': 'QEMU in-process user network backend only',
             'build': manifest, 'boot': boot_result,
             'not_verified': ['TLS/HTTPS', 'DNSSEC', 'NSS auto-install', 'physical NIC behavior',
                              'IPv6 external networking', 'full network coverage matrix']}
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    require(json.loads(args.receipt.read_text(encoding='utf-8')) == value, 'acceptance receipt JSON roundtrip')
    print('DHCP_DNS_RING3_ACCEPTANCE_OK qemu_boots=1 hostname=' + HOST,
          'receipt=' + str(args.receipt), flush=True)


if __name__ == '__main__':
    main()
