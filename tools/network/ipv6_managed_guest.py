"""Supervised dual-family netd, private Ethernet only; fresh image and disk per profile."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import zlib

sys.dont_write_bytecode = True
import build_cache
import cli_socket_diagnostic_acceptance as private
import compiler_memory
import ipv6_managed_native as native
import ipv6_slaac_fixture as slaac
import netd_renewal_fixture as dhcp
import netd_supervision_acceptance as boot
import nic_acceptance as runner
from netd_supervision_acceptance import ROOT, QEMU, ZIG, sha, save

COMMANDS = '''start netd
wait netd 3
sleep 1600
status netd
fault netd
wait netd 6
wait netd 3
sleep 1200
status netd
stop netd
wait netd 7
status netd
resources
quit
'''


class Peer(dhcp.Fixture):
    def __init__(self):
        super().__init__('t1')
        self.requests = 0

    def _dhcp(self, message, xid, server=dhcp.FIRST, dns=dhcp.DNS1, *, extended=False):
        super()._dhcp(message, xid, server, dns, extended=True)

    def _frame(self, raw):
        if raw[12:14] != bytes.fromhex('86dd'):
            return super()._frame(raw)
        self._event('TX', raw)
        assert raw[6:12] == dhcp.MAC and raw[20:22] == bytes((58, 255))
        assert slaac.p.checksum(slaac.p.pseudo(raw[22:38], raw[38:54], raw[54:])) == 0
        if raw[54] == 133:
            assert raw[22:54] == slaac.LINK + slaac.rs.ROUTERS and len(raw) == 70
            self.requests += 1
            self._send(slaac.advertise(self.requests == 1, retain_router=True))
        else:
            assert raw[54] == 135 and raw[22:38] == bytes(16) and raw[62:78] in (slaac.LINK, slaac.GLOBAL)
            assert slaac.p.neighbor(raw, dad_target=raw[62:78])[0] == 'dad'


def run(folder, denied):
    folder = folder.resolve()
    assert folder.is_relative_to(ROOT / 'target') and not folder.exists()
    folder.mkdir(parents=True)
    runner.OUT = folder
    app = build_cache.wrap_guest_capture(boot.setup(folder), boot.CACHE)
    feature = 'network-netd-ipv6-denied-control' if denied else 'network-netd-ipv6-probe'
    frozen = boot.source()
    image = folder / 'image'
    image.mkdir()
    kernel = app.build_kernel(output=image, features=[feature])
    build = json.loads((image / 'kernel-build.json').read_bytes())
    assert build['features'] == [feature] and build['source'] == frozen
    sdk = ROOT / 'src/user_runtime/sdk'
    builds = {}
    for name, sources in [('init', [ROOT/'src/service_manager/init.c']),
                          ('service-a', [ROOT/'src/service_manager/service.c']),
                          ('netd', [native.FLAG, *native.sources()[4:]])]:
        builds[name] = app.capture([*compiler_memory.flags(ZIG), sdk/'start.S', sdk/'runtime.c',
            sdk/'threads.c', sdk/'thread.S', *sources, '-o', image/'users'/name])
        assert (image/'users'/name).stat().st_size <= 16384
    names = ('completion', 'exec_threads', 'init', 'interpreted', 'kthreads', 'ld-elara.so',
             'libfourth.so', 'libsample.so', 'libsecond.so', 'libthird.so', 'life.so',
             'linked', 'netd', 'plugin.so', 'sdk', 'service-a', 'shell')
    volume = folder / 'volume'
    volume.mkdir()
    for name in names:
        shutil.copyfile(image/'users'/name, volume/name)
    shutil.copyfile(image/'app/x86_64-unknown-none/release/elara-user-fixture', volume/'prog')
    save(volume/'build.json', dict(images={name:sha(volume/name) for name in names}, builds=builds,
                                   kernel=sha(kernel), prog=sha(volume/'prog')))
    commands = boot.commands(True) if denied else COMMANDS
    disk, archive = boot.disk(volume, denied, init_commands=commands)
    compressed = zlib.compress(disk.read_bytes(), 9)
    assert zlib.decompress(compressed) == disk.read_bytes()
    (volume/'disk.raw.zlib').write_bytes(compressed)
    assert frozen == boot.source()
    record = dict(feature=feature, archive=archive, disk_before=sha(disk), kernel=sha(kernel),
                  netd=sha(volume/'netd'), formal=False)
    peer = Peer()
    try:
        with peer:
            args = private.vm_command(QEMU, kernel, disk, peer.port, 'max')
            private.command_guard(args, QEMU, kernel, disk, peer.port, 'max')
            record['run'] = runner.run(args, expected=33, timeout=480, env=os.environ.copy())
        record.update(events=peer.events, errors=peer.errors, peer_closed=peer.peer_closed, disk_after=sha(disk))
        assert frozen == boot.source() and not peer.errors, peer.errors
        import ipv6_managed_wire as replay
        scenarios = boot.config.u.users(QEMU, ZIG).SCENARIOS[:-1]
        scenarios.insert(scenarios.index('dynamic_pie_dependencies_relocations_relro_tls'), 'ring3_async_device_block_irq_wake_shared_runtime')
        scenarios.append('service_init_ring3_supervision_reboot_reclaim')
        record['wire'] = replay.verify(record, denied, commands, scenarios)
    finally:
        record.update(events=peer.events, errors=peer.errors, peer_closed=peer.peer_closed, disk_after=sha(disk))
        save(folder/'guest.json', record)
    print('MANAGED6_BOOT_CAPTURED', feature, 'rs=', peer.requests, 'wire=', len(peer.events), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--denied', action='store_true')
    args = parser.parse_args()
    run(args.out_dir, args.denied)
