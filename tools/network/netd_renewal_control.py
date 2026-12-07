"""Actual Ring3 necessity control: omit only Bound polling in a private ELF."""
from __future__ import annotations
import hashlib
import io
import re
import tarfile
import netd_renewal_fixture as fixture
import netd_renewal_wire as wire


def run(args, app, binary, out, original, source, acceptance):
    config, root, require, save = acceptance.config, acceptance.ROOT, acceptance.require, acceptance.save
    destination = args.output_dir / 'necessity-control'
    destination.mkdir(parents=True, exist_ok=True)
    production = root / 'src/user_runtime/apps/net_service/policy.c'
    policy = production.read_text(encoding='utf-8')
    gate = 'state->action=EL_DHCP_POLL;'
    require(policy.count(gate) == 1, 'one actual continuous netd Poll gate')
    variant = policy.replace(gate, 'state->action=state->mode==NETD_BOUND?EL_DHCP_STATUS:EL_DHCP_POLL;')
    candidate = destination / 'policy.c'
    candidate.write_text(variant, encoding='utf-8', newline=chr(10))
    sdk = root / 'src/user_runtime/sdk'
    elf = destination / 'netd-bound-status'
    build = app.capture([*config.compiler_memory.flags(args.zig), '-Wl,--no-undefined',
                         '-I' + str(production.parent), sdk / 'start.S', sdk / 'runtime.c',
                         sdk / 'threads.c', sdk / 'thread.S', sdk / 'net/dhcp/mod.c',
                         candidate, production.parent / 'mod.c', '-o', elf])
    elf_audit = config.elf.elf_audit(elf.read_bytes())
    normal_disk, block, _ = acceptance.disk(app, out)
    data = bytearray(normal_disk.read_bytes())
    stream = io.BytesIO(); found = 0
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(data[1024*1024:2*1024*1024]), mode='r:') as previous:
            for member in previous.getmembers():
                if member.name == 'bin/netd':
                    found += 1; payload = elf.read_bytes(); member.size = len(payload)
                    archive.addfile(member, io.BytesIO(payload))
                else:
                    archive.addfile(member, previous.extractfile(member))
    volume = stream.getvalue(); require(found == 1 and len(volume) <= 1024*1024, 'only original netd ELF replaced within unchanged archive limit')
    data[1024*1024:2*1024*1024] = volume + bytes(1024*1024-len(volume))
    disk = destination / 'unified.raw'; disk.write_bytes(data)
    app.UART_COMMANDS = acceptance.commands('t1') + original
    with fixture.Fixture('t1') as server:
        command = config.vm_command(app, binary, disk)
        command[command.index('-netdev')+1] = 'socket,id=external,connect=127.0.0.1:' + str(server.port)
        acceptance.command_guard(list(map(str, command)), binary, args.qemu, server.port, disk)
        identity = dict(scenario='bound-poll-omitted', source_sha256=source['sha256'],
                        kernel_sha256=acceptance.sha(binary), candidate_elf_sha256=acceptance.sha(elf))
        raw = destination / 'raw.json'
        observed = config.capture(app, command, raw, identity)
    value = dict(schema='elara.netd-renewal-necessity.v1', source=source, identity=identity,
                 run=observed, port=server.port, backend_events=server.events, fixture_errors=server.errors, peer_closed=server.peer_closed,
                 raw_observation=dict(path=raw.relative_to(root).as_posix(), sha256=acceptance.sha(raw)),
                 candidate=dict(path=candidate.relative_to(root).as_posix(), sha256=acceptance.sha(candidate),
                                original=production.relative_to(root).as_posix(), original_sha256=acceptance.sha(production),
                                text=variant), elf=dict(path=elf.relative_to(root).as_posix(), audit=elf_audit),
                 volume=dict(bytes=len(volume), sha256=hashlib.sha256(volume).hexdigest(),
                             disk=disk.relative_to(root).as_posix()), build=build,
                 expected_application_exit=215, host_network_configuration_changes=False, public_network_connections=0)
    path = destination / 'observation.json'; save(path, value)
    verify(value, acceptance)
    require(config.u.snapshot() == source, 'necessity control leaves all production source unchanged')
    with disk.open('rb') as stream:
        stream.seek(-512, 2); require(stream.read() == block, 'original block fixture in necessity control')
    print('NETD_RENEWAL_NECESSITY_OK app_exit=215 guest_exit=33', flush=True)
    return dict(path=path.relative_to(root).as_posix(), sha256=acceptance.sha(path))


def verify(value, acceptance):
    require = acceptance.require
    out = value['run']['stdout']
    acceptance.kernel_guard(value['run'])
    require(not value['fixture_errors'], 'necessity fixture without protocol errors')
    require(out.count('NETD_RENEWAL_ERROR code=215 tick=') == 1 and
            'NETD_RENEWAL_ACCEPTANCE_OK' not in out and 'NETD_RENEWAL_RECOVERED' not in out,
            'real application rejects lease loss when Bound Poll is omitted')
    require(chr(10)+'shell>'+chr(10)+'215'+chr(10) in out, 'real Shell returns failing application status')
    require('NETD_RENEWAL_LOOKUP host=www.baidu.com ' in out and
            'NETD_RENEWAL_LOOKUP host=www.youtube.com ' not in out, 'control acquires and resolves before failing recovery')
    records = [(mode, *map(int, values)) for mode, *values in wire.RECORD.findall(out)]
    require(records and records[0][0] == 'disabled' and records[-1][0] == 'stopped', 'same independent daemon runs to its ordinary stop')
    start = records[0][-1]
    require(records[-1][1] >= start+2300 and all(r[-1] == start for r in records), 'same original daemon deadline in failing control')
    require(not any(r[0] in ('renewing', 'rebinding') for r in records), 'no T1/T2 driven when actual Bound Poll is missing')
    initial = re.findall(r'^NETD_RENEWAL_INITIAL generation=([0-9]+) obtained=([0-9]+) renew=([0-9]+) rebind=([0-9]+) expires=([0-9]+)$', out, re.M)
    require(len(initial) == 1 and any(r[0] == 'backoff' and r[2] >= int(initial[0][4]) for r in records), 'original ten-second lease actually expires in necessity control')
    frames = list(wire.FRAME.finditer(out))
    for direction in ('TX', 'RX'):
        require([m[2] for m in frames if m[1] == direction] ==
                [e['hex'] for e in value['backend_events'] if e['direction'] == direction], 'independent wire agrees in necessity control')
    for frame in frames:
        packet = wire.packet(bytes.fromhex(frame[2]))
        if packet is not None and frame[1] == 'TX' and packet['first'] == 68:
            message = wire.dhcp(packet['payload'], 'TX')
            require(message['kind'] != 3 or 50 in message['options'], 'no unicast/broadcast renewal on actual control wire')
    try:
        wire.verify(out, 't1', value['backend_events'])
    except AssertionError:
        return dict(guest_boots=1, application_exit=215, kernel_exit=33, driver_gate_required=True)
    raise AssertionError('positive lifetime oracle accepted missing Bound Poll')
