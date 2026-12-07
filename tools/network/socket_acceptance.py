"""Connected UDP4 Ring3 capability acceptance; QEMU internal hubport only."""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tarfile
sys.dont_write_bytecode = True
import acceptance as core
import nic_acceptance as n
import census
import unified_irq_acceptance as u

ROOT = n.ROOT
OUT = ROOT/'target/network-socket'
EXTRA = 'ring3_udp_capability_usercopy_blocking_dup_and_reclaim'
TCP_EXTRA = 'ring3_tcp_capability_usercopy_blocking_and_half_close'
USER = 'user_runtime::tests::service_tests::socket_tests::'
NET = 'network_runtime::tests::socket_tests::'
NEW_TESTS = {
    USER+'datagram_handles_cannot_alias_files_or_local_streams_and_dup_closes_exact_service',
    USER+'malformed_socket_request_and_usercopy_fault_never_reach_backend_or_charge',
    USER+'short_receive_keeps_datagram_and_zero_length_datagrams_are_real_operations',
    USER+'original_task_budget_wait_is_free_and_failure_retains_full_reservation',
    USER+'blocking_network_wait_revalidates_on_wake_without_retaining_user_pins',
    USER+'interrupted_wait_can_restart_but_exited_process_never_replays_it',
    USER+'fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects',
    USER+'exec_cloexec_and_explicit_spawn_inheritance_preserve_exact_socket_references',
    USER+'wrong_socket_service_cannot_partially_drain_original_file_or_network_cleanup',
    USER+'tcp4_connect_listen_and_half_close_use_network_stream_capabilities',
    USER+'tcp4_open_rejects_malformed_listener_tuple_and_keeps_udp_abi_unchanged',
    USER+'tcp4_shutdown_requires_write_capability_before_backend_or_charge',
    USER+'tcp4_shutdown_uses_original_task_metadata_budget_and_retries_without_side_effects',
    NET+'denied_tcp_channel_keeps_tombstone_until_every_inherited_reference_closes',
    NET+'udp_domains_are_default_deny_and_enforce_interface_port_prefix_and_direction',
    NET+'real_core_connected_receive_rejects_foreign_peer_preserves_short_buffer_and_zero_message',
    NET+'last_reference_purges_unsent_udp_before_port_reuse_and_never_reuses_object_identity',
    NET+'inherited_policy_is_explicit_and_live_foreign_runtime_cannot_authorize_stale_pid',
    NET+'root_domain_without_open_is_bound_to_exact_provider_and_forgotten_on_exit',
}


def historical():
    result = u.histories()
    name = 'docs/network-unified-irq-acceptance-2026-11-30.json'
    result[name] = hashlib.sha256((ROOT/name).read_bytes()).hexdigest()
    return result


def source_copy(root):
    for path in [*(ROOT/'src').rglob('*'), *(ROOT/'tests').rglob('*')]:
        if path.is_file() and path.suffix in ['.rs', '.S', '.c', '.h', '.ld', '.toml', '.lock']:
            dest = root/path.relative_to(ROOT)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)


def prior_identities():
    value = json.loads((ROOT/'docs/network-unified-irq-acceptance-2026-11-30.json').read_text(encoding='utf-8'))
    return set(value['evidence']['dma_base']['evidence']['runtime_base']['evidence']['test_identities'])


def policy(flags):
    # Check every source changed by the TCP ABI increment explicitly. Traversing
    # the whole user module also pulls in pre-existing Shell signal formatting.
    formatted = [ROOT/'src/network_runtime/harness.rs', *[
        ROOT/path for path in [
            'src/network/tcp/channels/mod.rs', 'src/network/tcp/channels/tests.rs',
            'src/network/tcp/channels/wire/mod.rs', 'src/network/tcp/channels/wire/tests.rs',
            'src/network_runtime/sockets/wire/mod.rs', 'src/network_runtime/sockets/wire/tests.rs',
            'src/network_runtime/selection/mod.rs',
            'src/network_runtime/sockets/fair/mod.rs', 'src/network_runtime/sockets/fair/tests.rs',
            'src/network_runtime/sockets/fair/scheduler/mod.rs',
            'src/network_runtime/sockets/fair/scheduler/tests.rs',
            'src/user_runtime/baremetal/socket_probe/fair/mod.rs',
            'src/network/tcp/ipv6/mod.rs', 'src/network/tcp/ipv6/tests.rs',
            'src/network/tcp/ipv6/harness.rs', 'src/network/tcp/flow/mod.rs',
            'src/network/tcp/channels/ipv6/mod.rs', 'src/network/engine/ipv6_tcp/mod.rs',
            'src/network/engine/ipv6_nd/mod.rs', 'src/network/engine/ipv6.rs',
            'src/network/ipv6/wire.rs', 'src/network/filter.rs',
            'src/network/tcp/mod.rs', 'src/network_runtime/sockets/mod.rs',
            'src/network/tcp/quiescence/mod.rs', 'src/network/queue.rs',
            'src/network/engine.rs', 'src/network/engine/history.rs',
            'src/network/mod.rs', 'src/network/egress/mod.rs',
            'src/network/engine/egress/mod.rs', 'src/network/engine/egress/tests.rs',
            'src/network/engine/selection/mod.rs', 'src/network/engine/selection/tests.rs',
            'src/network/queue/tests.rs', 'src/network/fragment.rs', 'src/network/fragment/tests.rs',
            'src/network/history/mod.rs', 'src/network/tests/sent_history.rs',
            'src/network/tcp/channels/listeners/mod.rs',
            'src/network/tcp/channels/listeners/ipv6_tests.rs',
            'src/network_runtime/sockets/listeners/mod.rs',
            'src/network_runtime/sockets/listeners/tests.rs',
            'src/network_runtime/sockets/listeners/ipv6_tests.rs',
            'src/user_runtime/sockets/listeners/mod.rs',
            'src/user_runtime/sockets/listeners/tests.rs',
            'src/network_runtime/sockets/tests.rs', 'src/user_runtime/baremetal/main.rs',
            'src/user_runtime/baremetal/socket_probe.rs', 'src/user_runtime/ipc.rs',
            'src/user_runtime/mod.rs', 'src/user_runtime/program.rs', 'src/user_runtime/syscall.rs',
            'src/user_runtime/sockets/isolation/tests.rs',
            'src/user_runtime/sockets/mod.rs', 'src/user_runtime/sockets/runtime_tests.rs',
            'src/user_runtime/sockets/ownership/mod.rs', 'src/user_runtime/sockets/ownership/tests.rs',
            'src/network_runtime/sockets/policy_set/mod.rs',
            'src/network_runtime/sockets/tcp6/mod.rs', 'src/network_runtime/sockets/tcp6/tests.rs',
            'src/network_runtime/sockets/tcp6/ethernet_tests.rs',
            'src/user_runtime/sockets/tcp6/mod.rs', 'src/user_runtime/sockets/tcp6/tests.rs',
            'src/network_runtime/sockets/udp6/mod.rs', 'src/network_runtime/sockets/udp6/tests.rs',
            'src/user_runtime/sockets/udp6/mod.rs', 'src/user_runtime/sockets/udp6/tests.rs']]]
    formatting = n.run(['rustfmt', '--check', '--edition=2021', '--config',
                        'reorder_modules=false,skip_children=true',
                        *formatted], env=n.environment())
    common = ['rustc', '--edition=2021', '-D', 'warnings', *flags, ROOT/'src/network_runtime/harness.rs']
    library = n.run([*common, '--crate-type', 'lib', '-o', OUT/'libsocket.rlib'], env=n.environment())
    user_library = n.run(['rustc', '--edition=2021', '-D', 'warnings', '--crate-type', 'lib',
                          ROOT/'src/user_runtime/harness.rs', '-o', OUT/'libuser.rlib'], env=n.environment())
    compiled = n.run([*common, '--test', '-o', OUT/'shared-tests.exe'], env=n.environment())
    tests = n.run([OUT/'shared-tests.exe', '--test-threads=1'], env=n.environment())
    identities = re.findall(r'^test (\S+) \.\.\. ok$', tests['output'], re.M)
    n.require(len(identities) == len(set(identities)) == census.TOTAL, 'unique complete shared census')
    n.require(set(identities) == (prior_identities() | NEW_TESTS | census.STREAM_TESTS | census.BASELINE_TESTS | census.LISTENER_TESTS | census.IPV6_TESTS | census.POLICY_SET_TESTS | census.DNS_PIPELINE_TESTS | census.EDNS_TESTS | census.ND_TESTS | census.UDP6_RUNTIME_TESTS | census.TCP6_TESTS | census.TCP6_RUNTIME_TESTS | census.SOCKET_ISOLATION_TESTS | census.LISTENER6_CORE_TESTS | census.LISTENER6_RUNTIME_TESTS | census.EGRESS_TESTS | census.SOCKET_OWNER_TESTS | census.WIRE_CHARGE_TESTS | census.SELECTION_TESTS | census.FAIR_TESTS | census.DHCP_TESTS)
              and len(NEW_TESTS) == 19,
              'every original identity retained plus named socket ABI and TCP channel guards')
    groups = census.validate(identities)
    roots = []
    frozen = json.loads((ROOT/'docs/network-unified-irq-acceptance-2026-11-30.json').read_text(encoding='utf-8'))
    host_path = ROOT/'src/user_runtime/host_tests.rs'
    n.require(hashlib.sha256(host_path.read_bytes()).hexdigest()
              == frozen['source']['entries']['src/user_runtime/host_tests.rs'], 'unchanged original host fixture')
    host_names = {'user_runtime::tests::service_tests::host_tests::'+name for name in
                  re.findall(r'#\[test\]\s+fn (\w+)\(', host_path.read_text(encoding='utf-8'))}
    n.require(len(host_names) == 6, 'six explicitly declared pre-existing host-only tests')
    for prefix in ['network_runtime::', 'user_runtime::']:
        result = n.run(['cargo', 'test', '--offline', '--locked', '--lib', prefix,
                        '--target-dir', 'target/network-cargo', '--', '--test-threads=1'], env=n.environment())
        names = re.findall(r'^test (\S+) \.\.\. ok$', result['output'], re.M)
        expected = {x for x in identities if x.startswith(prefix)}
        if prefix == 'user_runtime::':
            expected |= host_names
        n.require(len(names) == len(set(names)) and set(names) == expected,
                  'same production root-library identities: '+prefix)
        roots.append(result)
    lint = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                  '--target-dir', 'target/network-cargo', '--', '-D', 'warnings'], env=n.environment())
    return {'formatting': formatting, 'no_std': library, 'user_no_std': user_library,
            'clippy': lint, 'compile_tests': compiled,
            'tests': tests, 'test_identities': identities, 'test_groups': groups, 'roots': roots}


def controls(flags):
    s = 'src/user_runtime/sockets/mod.rs'
    p = 'src/user_runtime/program.rs'
    backend = 'src/network_runtime/sockets/mod.rs'
    cases = [
        ('explicit-policy', backend, 'if !policy.allows(request) {', 'if !policy.allows(request) && false {',
         NET+'udp_domains_are_default_deny_and_enforce_interface_port_prefix_and_direction'),
        ('fixed-peer', backend, 'if data.source == peer {', 'if data.source == peer || true {',
         NET+'real_core_connected_receive_rejects_foreign_peer_preserves_short_buffer_and_zero_message'),
        ('original-clock', s, 'r.io.admit(p.task, count.max(1) as u64, r.now())',
         'r.io.admit(p.task, count.max(1) as u64, r.now().saturating_add(1))',
         USER+'original_task_budget_wait_is_free_and_failure_retains_full_reservation'),
        ('empty-charge', s, 'count.max(1) as u64', 'count as u64',
         USER+'short_receive_keeps_datagram_and_zero_length_datagrams_are_real_operations'),
        ('user-write-permission', s, 'let access = if input { Access::Write } else { Access::Read };',
         'let access = Access::Read;', USER+'malformed_socket_request_and_usercopy_fault_never_reach_backend_or_charge'),
        ('unpin', s, 'for page in [first, last].into_iter().take(pinned) {',
         'for page in [first, last].into_iter().take(0) {',
         USER+'blocking_network_wait_revalidates_on_wake_without_retaining_user_pins'),
        ('provider-identity', p, '.is_some_and(|key| Some(key) != network_key)',
         '.is_some_and(|key| Some(key) != network_key && false)',
         USER+'wrong_socket_service_cannot_partially_drain_original_file_or_network_cleanup'),
        ('network-retain', p, 'io.sockets().ok_or(Errno::Permission)?.retain(handle.object)',
         'io.sockets().ok_or(Errno::Permission).map(|_| ())',
         USER+'fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects'),
        ('fork-rollback', 'src/user_runtime/process.rs',
         'if managed {\n                super::program::forget_services(device, pid);\n            }',
         'if managed && false {\n                super::program::forget_services(device, pid);\n            }',
         USER+'fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects'),
        ('cloexec', 'src/user_runtime/exec.rs', 'if h.is_some_and(|h| h.cloexec) {',
         'if h.is_some_and(|h| h.cloexec) && false {',
         USER+'exec_cloexec_and_explicit_spawn_inheritance_preserve_exact_socket_references'),
        ('root-provider-binding', backend, 'runtime.bind_socket_service(pid, &self.key)?;',
         'let _ = runtime.io_owner(pid).map_err(|_| Errno::Permission)?;',
         NET+'root_domain_without_open_is_bound_to_exact_provider_and_forgotten_on_exit'),
        ('root-exit-forget', s, '.expect("live process")\n            .managed = true;',
         '.expect("live process")\n            .managed = false;',
         NET+'root_domain_without_open_is_bound_to_exact_provider_and_forgotten_on_exit'),
    ]
    results = []
    for name, file, old, new, guard in cases:
        output = OUT/'controls'/name
        root = output/'source'
        source_copy(root)
        path = root/file
        text = path.read_text(encoding='utf-8')
        n.require(text.count(old) == 1, 'unique authority anchor: '+name)
        path.write_text(text.replace(old, new, 1), encoding='utf-8')
        binary = output/'tests.exe'
        compiled = n.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', *flags,
                          root/'src/network_runtime/harness.rs', '-o', binary], env=n.environment())
        result = n.run([binary, guard, '--exact', '--nocapture'], expected=101, env=n.environment())
        n.require(guard in result['output'] and 'assertion' in result['output']
                  and '0 passed; 1 failed' in result['output'], 'designated socket guard: '+name)
        results.append({'name': name, 'file': file, 'guard': guard, 'compile_exit': compiled['exit'], 'test': result})
    return results


def users(qemu, zig):
    a = u.users(qemu, zig)
    original = a.build_users
    def build_users(root, output):
        original(root, output)
        sdk, apps = root/'src/user_runtime/sdk', root/'src/user_runtime/apps'
        flags = [zig, 'cc', '-target', 'x86_64-linux-musl', '-nostdlib', '-ffreestanding',
                 '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
                 '-mno-red-zone', '-Oz', '-g0', '-Werror', '-Wall', '-Wextra', '-fPIC',
                 '-ffunction-sections', '-fdata-sections', '-fvisibility=hidden', '-shared',
                 '-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
        a.capture([*flags, sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
                   apps/'network.c', '-o', output/'users/network'])
        n.require((output/'users/network').stat().st_size <= 16*1024, 'bounded real Ring3 network ELF')
    a.build_users = build_users
    return a


def entry_layout(binary):
    """Check linked sections, not source order or executable-looking bytes."""
    data = binary.read_bytes()
    n.require(data[:7] == b'\x7fELF\x02\x01\x01', 'ELF64 little-endian kernel')
    start = struct.unpack_from('<Q', data, 40)[0]
    size, count = struct.unpack_from('<HH', data, 58)
    n.require(size == 64 and start+size*count <= len(data), 'bounded ELF section table')
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, start+i*size) for i in range(count)]
    symbols = {}
    for section in sections:
        if section[1] != 2:
            continue
        strings = sections[section[6]]
        table = data[strings[4]:strings[4]+strings[5]]
        n.require(section[9] == 24 and section[5] % 24 == 0, 'ELF symbol size')
        for at in range(section[4], section[4]+section[5], 24):
            name, _, _, index, value, _ = struct.unpack_from('<IBBHQQ', data, at)
            label = table[name:table.index(0, name)].decode('utf-8')
            if index < count:
                symbols[label] = (value, sections[index])
    required = ['device_irq_entry', *['device_message_'+str(i) for i in range(8)],
                *['process_device_'+str(i) for i in [*range(35, 48), *range(96, 104)]],
                *['process_'+name for name in ['timer', 'call', 'pf', 'gp', 'ud', 'de', 'db',
                                             'bp', 'mf', 'ac', 'xm', 'ts', 'np', 'ss', 'reschedule',
                                             'shootdown', 'trap', 'enter', 'restore', 'pop']],
                'page_fault_entry', 'fatal_entry']
    text_start, text_end = symbols['__text_start'][0], symbols['__text_end'][0]
    result = {}
    for name in required:
        n.require(name in symbols, 'defined interrupt/context entry: '+name)
        address, section = symbols[name]
        n.require(section[2] & 7 == 6 and text_start <= address < text_end,
                  'entry in readonly executable kernel text: '+name)
        result[name] = address
    address, section = symbols['kernel_mxcsr']
    n.require(section[2] & 7 == 2 and symbols['__rodata_start'][0] <= address < symbols['__rodata_end'][0],
              'MXCSR constant remains readonly nonexecutable')
    return {'executable_entries': result, 'readonly_mxcsr': address,
            'text_start': text_start, 'text_end': text_end}


def build(a, root, output, mode, *, tcp=False, listener=False):
    output.mkdir(parents=True, exist_ok=True)
    if listener:
        features = ['network-listener-probe'] + (['network-msix-probe'] if mode == 'msix' else [])
    elif tcp:
        features = ['network-tcp-probe'] + (['network-msix-probe'] if mode == 'msix' else [])
    else:
        features = ['network-socket-msix-probe' if mode == 'msix' else 'network-socket-probe']
    binary = a.build_kernel(candidate=None if root == ROOT else root, output=output, features=features)
    value = json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    n.require(value['build']['exit_code'] == value['clippy']['exit_code'] == 0, 'strict socket guest build')
    value['entry_layout'] = entry_layout(output/'kernel/x86_64-unknown-none/release/elara-user-kernel')
    return binary, value


def socket_disk(a, output):
    path, volume, fixture = u.disk(a, output)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(volume), mode='r') as original:
            for member in original.getmembers():
                archive.addfile(member, original.extractfile(member))
        payload = (output/'users/network').read_bytes()
        info = tarfile.TarInfo('bin/network')
        info.size, info.mode, info.mtime = len(payload), 0o111, 0
        archive.addfile(info, io.BytesIO(payload))
    volume = stream.getvalue()
    n.require(len(volume) <= 1024*1024, 'original one-MiB boot volume')
    with path.open('r+b') as f:
        f.seek(1024*1024); f.write(volume)
    return path, volume, fixture


def wire(out):
    frames = re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$', out, re.M)
    n.require(len(frames) == 7, 'seven independent Ethernet frames')
    datagrams = [[], []]
    arp = []
    total = 0
    for index, encoded in frames:
        side = int(index)
        frame = bytes.fromhex(encoded)
        total += len(frame)
        own, peer = side+1, 2-side
        mac, other = bytes([2, 0, 0, 0, 0, own]), bytes([2, 0, 0, 0, 0, peer])
        n.require(60 <= len(frame) <= 1514 and frame[6:12] == mac, 'Ethernet source and length')
        ethertype = struct.unpack_from('!H', frame, 12)[0]
        if ethertype == 0x806:
            htype, ptype, hlen, plen, op = struct.unpack_from('!HHBBH', frame, 14)
            n.require((htype, ptype, hlen, plen) == (1, 0x800, 6, 4), 'Ethernet/IPv4 ARP')
            n.require(frame[22:28] == mac and frame[28:32] == bytes([10, 0, 0, own])
                      and frame[38:42] == bytes([10, 0, 0, peer]), 'ARP original identities')
            n.require((op == 1 and frame[:6] == bytes([255])*6 and frame[32:38] == bytes(6))
                      or (op == 2 and frame[:6] == other and frame[32:38] == other), 'ARP destination')
            n.require(len(frame) == 60 and frame[42:] == bytes(18), 'exact ARP padding')
            arp.append(op)
            continue
        n.require(ethertype == 0x800 and frame[:6] == other, 'unicast IPv4 Ethernet destination')
        ip = frame[14:]
        length = struct.unpack_from('!H', ip, 2)[0]
        n.require(ip[0] == 0x45 and 28 <= length <= len(ip) and ip[9] == 17
                  and struct.unpack_from('!H', ip, 6)[0] & 0x3fff == 0
                  and n.checksum(ip[:20]) == 0, 'complete IPv4 UDP and checksum')
        n.require(len(frame) == max(60, 14+length) and ip[length:] == bytes(len(ip)-length)
                  and ip[8] == 64, 'exact IPv4 frame length, TTL and padding')
        n.require(ip[12:16] == bytes([10, 0, 0, own]) and ip[16:20] == bytes([10, 0, 0, peer]), 'exact peer IPs')
        udp = ip[20:length]
        local, remote, size, check = struct.unpack_from('!HHHH', udp)
        n.require(local == 20000+side and remote == 20001-side and size == len(udp), 'UDP ports and exact length')
        pseudo = ip[12:20]+struct.pack('!BBH', 0, 17, size)
        n.require(check != 0 and n.checksum(pseudo+udp) == 0, 'independent UDP checksum')
        datagrams[side].append(udp[8:])
    payload = bytes(i ^ 0x5a for i in range(96))
    n.require(sorted(arp) == [1, 2] and datagrams == [[payload, b'', b'!'], [payload, b'']],
              '96-byte binary, zero datagram and final acknowledgement in both directions')
    n.require(total == 576, 'exact independently decoded TX bytes')
    n.require('RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=576 rx=576' in out,
              'last process retires every description and domain')
    for token in ['RING3_UDP_EXEC_CLOEXEC_OK', 'RING3_UDP_FORK_EXEC_OK',
                  'RING3_UDP_CLIENT_OK', 'RING3_UDP_SERVER_OK']:
        n.require(out.count(token) == 1, 'actual Ring3 lifecycle marker: '+token)
    return {'frames': 7, 'bytes': total, 'arp': sorted(arp),
            'payload_hex': [[p.hex() for p in group] for group in datagrams],
            'actual_fork_exec_cloexec': True, 'final_actors': 0, 'final_sockets': 0, 'final_references': 0}


def tcp_startup(out):
    marker = 'RING3_TCP_LISTEN_READY\n'
    n.require(out.count(marker) == 1, 'one TCP listener readiness marker')
    ready = out.index(marker)
    syns = []
    for match in re.finditer(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$', out, re.M):
        frame = bytes.fromhex(match[2])
        if len(frame) >= 54 and frame[12:14] == b'\x08\x00' and frame[23] == 6:
            header = (frame[14] & 15)*4
            if header >= 20 and len(frame) >= 14+header+20 and frame[14+header+13] & 2:
                syns.append(match.start())
    n.require(syns and all(ready < position for position in syns), 'TCP listen readiness precedes every SYN')
    return {'readiness_markers': 1, 'syn_frames': len(syns), 'listen_before_every_syn': True}


def tcp_startup_controls(out):
    marker = 'RING3_TCP_LISTEN_READY\n'
    n.require(out.count(marker) == 1, 'unique startup control authority')
    removed = out.replace(marker, '', 1)
    results = []
    for name, candidate, reason in [
        ('missing-ready', removed, 'one TCP listener readiness marker'),
        ('late-ready', removed+'\n'+marker, 'TCP listen readiness precedes every SYN')]:
        try:
            tcp_startup(candidate)
        except AssertionError as error:
            n.require(str(error) == reason, 'designated startup log rejection: '+name)
            results.append({'name': name, 'rejected': reason})
        else:
            raise AssertionError('startup log guard missing: '+name)
    return results


def tcp_wire(out):
    startup = tcp_startup(out)
    frames = re.findall(r'^SOCKET_NIC_TX index=([01]) hex=([0-9a-f]+)$', out, re.M)
    payloads, fins, syns, total, tcp_frames = [bytearray(), bytearray()], [0, 0], [0, 0], 0, 0
    expected = bytes(0xa5 ^ i for i in range(96))
    for index, encoded in frames:
        side = int(index)
        frame = bytes.fromhex(encoded)
        total += len(frame)
        own, peer = side + 1, 2 - side
        mac, other = bytes([2, 0, 0, 0, 0, own]), bytes([2, 0, 0, 0, 0, peer])
        n.require(60 <= len(frame) <= 1514 and frame[6:12] == mac, 'TCP Ethernet source')
        ethertype = struct.unpack_from('!H', frame, 12)[0]
        if ethertype == 0x806:
            continue
        tcp_frames += 1
        n.require(frame[:6] == other and ethertype == 0x800, 'TCP Ethernet destination and IPv4 EtherType')
        ip = frame[14:]
        ip_length = struct.unpack_from('!H', ip, 2)[0]
        n.require(ip[0] == 0x45 and 40 <= ip_length <= len(ip) and ip[9] == 6
                  and n.checksum(ip[:20]) == 0 and ip[12:16] == bytes([10, 0, 0, own])
                  and ip[16:20] == bytes([10, 0, 0, peer]), 'TCP IPv4 header and checksum')
        tcp = ip[20:ip_length]
        n.require(len(tcp) >= 20, 'TCP header length')
        source, target, sequence, acknowledgement, offset_flags, window, checksum, urgent = struct.unpack_from('!HHIIHHHH', tcp)
        header = (offset_flags >> 12) * 4
        flags = offset_flags & 0x01ff
        n.require(header >= 20 and header <= len(tcp)
                  and (source, target) == (21000 + side, 21001 - side)
                  and not flags & 0x004, 'TCP ports and no reset')
        pseudo = ip[12:20] + struct.pack('!BBH', 0, 6, len(tcp))
        n.require(n.checksum(pseudo + tcp) == 0 and urgent == 0 and window != 0,
                  'TCP checksum and window')
        if flags & 0x002:
            syns[side] += 1
        if flags & 0x001:
            fins[side] += 1
        payloads[side].extend(tcp[header:])
        n.require(len(frame) == max(60, 14 + ip_length) and ip[ip_length:] == bytes(len(ip) - ip_length),
                  'TCP Ethernet padding')
        _ = sequence, acknowledgement, checksum
    n.require(tcp_frames >= 5 and all(syns) and all(fins) and all(payload == expected for payload in payloads),
              'TCP SYN, bidirectional payload and FIN/EOF')
    n.require('RING3_TCP_CLIENT_OK' in out and 'RING3_TCP_SERVER_OK' in out,
              'Ring3 TCP client/server markers')
    lifecycle = re.search(r'RING3_SOCKET_LIFECYCLE actors=0 sockets=0 references=0 tx=(\d+) rx=(\d+)', out)
    n.require(lifecycle is not None and int(lifecycle.group(1)) > 0 and int(lifecycle.group(2)) > 0,
              'TCP socket lifecycle reclamation')
    return {'frames': tcp_frames, 'raw_frames': len(frames), 'bytes': total, 'payload_hex': [bytes(p).hex() for p in payloads],
            'syns': syns, 'fins': fins, 'startup': startup,
            'final_actors': 0, 'final_sockets': 0, 'final_references': 0}



def guests(a, binary, output, mode, *, cpu='max', failure=None):
    original_disk, original_wire, extra = u.disk, u.wire, u.EXTRA
    def disk(a, output):
        u.disk = original_disk
        try:
            return socket_disk(a, output)
        finally:
            u.disk = disk
    def combined_wire(out, mode):
        return {'raw_irq': original_wire(out, mode), 'socket': wire(out)}
    u.disk, u.wire, u.EXTRA = disk, combined_wire, [*extra, EXTRA]
    try:
        return u.guests(a, binary, output, mode, cpu=cpu, failure=failure)
    finally:
        u.disk, u.wire, u.EXTRA = original_disk, original_wire, extra


def tcp_guests(a, binary, output, mode, *, cpu='max'):
    original_disk, original_wire, extra = u.disk, u.wire, u.EXTRA
    def disk(a, output):
        u.disk = original_disk
        try:
            return socket_disk(a, output)
        finally:
            u.disk = disk
    def combined_wire(out, current_mode):
        return {'raw_irq': original_wire(out, current_mode), 'socket': tcp_wire(out),
                'startup_oracle_controls': tcp_startup_controls(out)}
    u.disk, u.wire, u.EXTRA = disk, combined_wire, [*extra, TCP_EXTRA]
    try:
        return u.guests(a, binary, output, mode, cpu=cpu)
    finally:
        u.disk, u.wire, u.EXTRA = original_disk, original_wire, extra


def hardware_controls(a):
    results = []
    file = 'src/user_runtime/syscall.rs'
    old = '49 => super::sockets::execute(r, pid, call, io),'
    for name, condition, mode in [('abi-open', 'a == 0', 'intx'), ('abi-transfer', 'a != 0', 'msix')]:
        output = OUT/'hardware-controls'/name
        root = output/'source'
        source_copy(root)
        path = root/file
        text = path.read_text(encoding='utf-8')
        n.require(text.count(old) == 1, 'unique hardware syscall authority')
        new = '49 => if '+condition+' { SysResult::Error(Errno::NotImplemented) } else { super::sockets::execute(r, pid, call, io) },'
        path.write_text(text.replace(old, new, 1), encoding='utf-8')
        binary, compiled = build(a, root, output, mode)
        result = guests(a, binary, output, mode, failure='RING3_SOCKET_PROGRAM')
        results.append({'name': name, 'file': file, 'build': compiled, 'result': result})
    return results


def qemu_runs(value):
    result = []
    def visit(obj):
        if isinstance(obj, dict):
            command = obj.get('command', [])
            if command and Path(command[0]).name == 'qemu-system-x86_64.exe':
                result.append(obj)
            for child in obj.values():
                visit(child)
        elif isinstance(obj, list):
            for child in obj:
                visit(child)
    visit(value)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--zig', type=Path)
    parser.add_argument('--policy-only', action='store_true')
    parser.add_argument('--controls-only', action='store_true')
    parser.add_argument('--development-probe', action='store_true')
    parser.add_argument('--tcp-probe', action='store_true')
    parser.add_argument('--receipt', type=Path, default=Path('target/network-socket/acceptance.json'))
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    before, history = u.snapshot(), historical()
    _, flags = core.protocol_dependency()
    if args.controls_only:
        result = controls(flags)
        n.require(u.snapshot() == before and historical() == history, 'control source drift')
        (OUT/'controls.json').write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
        print('NETWORK_SOCKET_CONTROLS_OK controls='+str(len(result)), flush=True)
        return
    if args.policy_only:
        result = policy(flags)
        n.require(u.snapshot() == before and historical() == history, 'policy source drift')
        (OUT/'policy.json').write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
        roots = [len(re.findall(r'^test (\S+) \.\.\. ok$', root['output'], re.M)) for root in result['roots']]
        print('NETWORK_SOCKET_POLICY_OK shared='+str(census.TOTAL)+' socket_guards=19 tcp_channel_guards=9 root_network='+str(roots[0])+' root_user='+str(roots[1])+' host_only=6', flush=True)
        return
    n.require(args.qemu and args.zig and args.qemu.is_file() and args.zig.is_file(), 'existing QEMU/Zig required')
    a = users(args.qemu, args.zig)
    if args.tcp_probe:
        builds, boots = [], []
        for mode in ['intx', 'msix']:
            output = OUT/('tcp-'+mode)
            binary, compiled = build(a, ROOT, output, mode, tcp=True)
            builds.append({'mode': mode, 'result': compiled})
            boots.append(tcp_guests(a, binary, output, mode))
        value = {'schema': 'elara.network-socket-tcp.v1', 'date': '2026-12-01',
                 'status': 'milestone_passed',
                 'scope': 'TCP4 Ring3 connect/listen/send/receive/write-half-close on the internal QEMU hubport',
                 'builds': builds, 'boots': boots, 'source': before,
                 'host_network_configuration_changes': 0,
                 'host_network_backend': 'QEMU internal hubport only; UART socket is console',
                 'not_verified': ['TCP6/UDP6', 'shared listen backlog and accept queue',
                                  'per-socket wire attribution and fair multiqueue scheduling',
                                  'external host or Internet connectivity']}
        path = OUT/'tcp-acceptance.json'
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
        n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'TCP receipt roundtrip')
        n.require(u.snapshot() == before and historical() == history, 'TCP source or historical receipt drift')
        print('NETWORK_SOCKET_TCP_ACCEPTANCE_OK qemu=4 ring3_tcp_connect_listen_half_close=true host_network_configuration_changes=0 source='+before['sha256'], flush=True)
        return
    if args.development_probe:
        output = OUT/'development'
        binary, compiled = build(a, ROOT, output, 'intx')
        result = guests(a, binary, output, 'intx')
        n.require(u.snapshot() == before and historical() == history, 'development source drift')
        value = {'build': compiled, 'result': result, 'source': before}
        (OUT/'development.json').write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
        print('NETWORK_SOCKET_DEVELOPMENT_OK boots=2 real_ring3_udp_fork_exec=true', flush=True)
        return
    # Reject guest ABI/policy regressions before the long recursive core chain.
    builds, boots = [], []
    for mode in ['intx', 'msix']:
        output = OUT/mode
        binary, compiled = build(a, ROOT, output, mode)
        builds.append({'mode': mode, 'result': compiled})
        for cpu in ['max', 'qemu64']:
            boots.append(guests(a, binary, output, mode, cpu=cpu))
    hardware = hardware_controls(a)
    shared = policy(flags)
    negative = controls(flags)
    n.require(len(negative) == 12, 'twelve independently compiled necessary socket authorities')
    command = n.run_chain([sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network/unified_irq_acceptance.py',
                     '--qemu', args.qemu, '--zig', args.zig, '--receipt', 'target/network-socket/irq-acceptance.json'],
                    silence_timeout=300, env=n.environment())
    base = json.loads((OUT/'irq-acceptance.json').read_text(encoding='utf-8'))
    n.require(base['status'] == 'milestone_passed' and base['source'] == before,
              'same-source entire IRQ/DMA/protocol and original guest regression')
    original_shared = base['evidence']['dma_base']['evidence']['runtime_base']['evidence']
    n.require(set(original_shared['test_identities']) == set(shared['test_identities']), 'same original shared-source census')
    n.require(u.snapshot() == before and historical() == history and len(history) == 11,
              'same final source and eleven unchanged historical receipts')
    evidence = {'shared': shared, 'controls': negative, 'irq_command': command,
                'irq_base': base, 'builds': builds, 'boots': boots, 'hardware_controls': hardware}
    runs = qemu_runs(evidence)
    codes = [run.get('exit_code', run.get('exit')) for run in runs]
    n.require(len(runs) == 58 and codes.count(33) == 41 and codes.count(35) == 17, 'exact 58 positive/negative guest executions')
    for run in runs:
        cmd = run['command']
        for i, arg in enumerate(cmd):
            if arg == '-netdev':
                n.require(cmd[i+1].startswith('hubport,'), 'internal hub only')
            if arg in ['-nic', '-net']:
                n.require(cmd[i+1] == 'none', 'no implicit host network backend')
    value = {'schema': 'elara.network-socket.v1', 'date': '2026-11-30', 'status': 'milestone_passed',
             'source': before, 'scope': 'connected UDP4 capabilities in original Runtime and real Ring3; full network in_progress',
             'evidence': evidence, 'historical_receipts': history, 'host_network_configuration_changes': 0,
             'host_network_backend': 'QEMU internal hubport only; 127.0.0.1 UART socket is console',
             'host_network_evidence': 'closed command construction reviewed, not OS-wide activity monitoring',
             'not_verified': ['UDP4 fixed peer only, max 1472 bytes; no TCP/UDP6 user ABI yet',
                              'user enqueue/copy and trusted interface-worker wire costs are separate; not per-socket wire attribution/fair queueing',
                              'network worker serialized under original kernel guard; no multiqueue/SMP network partitioning',
                              'default-deny kernel Policy is not a persistent multiuser/UID network namespace',
                              'NIC INTx remains ExplicitUnisolated; block MSI-X does not prove NIC MSI-X or network VT-d',
                              'remaining full-network coverage matrix in docs/network.md remains in_progress']}
    path = (ROOT/args.receipt).resolve()
    n.require(path.is_relative_to(ROOT.resolve()) and path not in {(ROOT/p).resolve() for p in history}, 'new receipt in this worktree')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == value, 'socket receipt field-by-field roundtrip')
    print('NETWORK_SOCKET_ACCEPTANCE_OK shared='+str(census.TOTAL)+' socket_guards=19 tcp_channel_guards=9 policy_controls=12 hardware_controls=2 qemu=58 ring3_udp_fork_exec=true source='+before['sha256'], flush=True)


if __name__ == '__main__':
    main()
