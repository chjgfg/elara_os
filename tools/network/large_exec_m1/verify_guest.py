"""Cold rebuild of source21 proposals, six VM invocations, and wire-free output."""
from __future__ import annotations
import struct
from common import *
import evidence
import guest
import observer


def run(output, frozen, canonical):
    value = evidence.stage(output, 'guest', 'elara.large-exec.formal-guest.v1',
                           'six_guests_passed_pending_regressions_verify', frozen)
    need(value['guest_boots'] == 6 and value['RAM'] == '20M' and value['smp'] == 2
         and value['canonical_sources'] == 18 and value['guest_sources'] == 21
         and value['provider_executions'] == value['TLS_handshakes'] == value['public_acceptance_connections'] == value['Windows_network_configuration_changes'] == 0, 'exact-bounded-six-guest-contract')
    need([(r['mode'], r['cpu']) for r in value['scenarios']] == guest.BOOTS, 'all-six-guest-evidence-no-substitution')
    ev = evidence.Commands(output, 'guest', value, frozen)
    directory = output / 'guest'; source = directory / 'source'
    controller=directory/'controller.c'
    need(controller.read_bytes()==guest.controller_source(source) and value['controller_source']==ref(controller), 'cold-exact-explicit-controller-overlay')
    artifacts = artifacts_root(output, 'guest')
    expected = {r['path']: exact(r).read_bytes() for r in frozen['source'] if r['path'].startswith('src/') or r['path'] in ('Cargo.toml', 'Cargo.lock')}
    checksum = artifacts / 'checksum-tests.exe'
    ev.read('checksum-build', ['rustc', '--edition', '2021', '--test', '-D', 'warnings', guest.OLD / 'm1_sha256.rs', '-o', checksum], target=CACHE / 'native')
    checksum_result = ev.read('checksum-tests', [checksum, '--nocapture'], target=CACHE / 'native')
    need(re.search(r'test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored;', checksum_result['stdout']), 'real-SHA-standard-vector-tests')
    meta = observer.elf_metadata(); index = 0
    for mode in observer.MODES:
        mode_artifacts = artifacts / mode; elf = mode_artifacts / 'controller.elf'
        binary = mode_artifacts / 'kernel.bin'; disk = mode_artifacts / 'disk.raw'
        flags=guest.controller_command(source,mode,elf,controller)
        ev.read(mode + '-controller', flags, target=CACHE / 'native')
        need(0 < elf.stat().st_size <= 16384, 'actual-controller-within-original-bound')
        rustflags = '-C relocation-model=static -C code-model=small -C no-redzone=yes -C link-arg=--build-id=none -C link-arg=-T' + (source / 'src/memory/baremetal/link.ld').as_posix()
        def read_kernel(label, argv):
            return ev.read(label, argv, target=CACHE / 'kernel', user_elf=elf, rustflags=rustflags)
        common = ['--offline', '--locked', '--manifest-path', source / 'src/user_runtime/baremetal/Cargo.toml',
                  '--release', '--target', 'x86_64-unknown-none', '--target-dir', CACHE / 'kernel']
        if mode == 'allowed':
            need([r['profile'] for r in value['profiles']] == ['off', 'on'], 'both-original-baremetal-feature-profiles')
            for saved, (label, profile_flags) in zip(value['profiles'], (('off', []), ('on', ['--features', 'large-exec'])), strict=True):
                b = read_kernel('profile-' + label + '-build', ['cargo', 'build', *common, *profile_flags])
                c = read_kernel('profile-' + label + '-clippy', ['cargo', 'clippy', *common, *profile_flags, '--', '-D', 'warnings'])
                need(saved == dict(profile=label, build=b['reference'], clippy=c['reference']), 'exact-feature-profile-evidence')
        sources, preimages = observer.proposed_sources(mode, meta, canonical)
        need(preimages == canonical and len(sources) == 21, 'new-canonical18-not-old-loader15')
        expected.update(sources)
        proposal_path = directory / (mode + '-proposal.json')
        proposal = read(proposal_path)
        need(proposal == dict(canonical_source_manifest=frozen['source_manifest'], canonical_sources=18, guest_sources=21,
             sources=[dict(path=name, bytes=len(raw), sha256=sha(raw)) for name, raw in sorted(sources.items())],
             source_closure=[dict(path=name, bytes=len(raw), sha256=sha(raw)) for name, raw in sorted(expected.items())]), 'full-reconstructed-source21-and-support-proposal')
        read_kernel(mode + '-kernel', ['cargo', 'build', *common, '--features', 'large-exec-ring3-probe'])
        read_kernel(mode + '-clippy', ['cargo', 'clippy', *common, '--features', 'large-exec-ring3-probe', '--', '-D', 'warnings'])
        built = CACHE / 'kernel/x86_64-unknown-none/release/elara-user-kernel'
        ev.read(mode + '-objcopy', ['zig', 'objcopy', '-O', 'binary', built, binary], target=CACHE / 'native')
        raw = binary.read_bytes(); at = raw[:8192].find(struct.pack('<I', 0x1badb002))
        need(at >= 0 and sum(struct.unpack_from('<III', raw, at)) & 0xffffffff == 0, 'rechecked-Multiboot-header')
        archive = observer.boot_archive(observer.MODES[mode][-1]); archive_path = directory / (mode + '-boot.tar')
        need(archive_path.read_bytes() == archive and len(archive) == 1024000, 'reconstructed-original-probe-USTAR')
        need(disk.stat().st_size == 16 * 1024 * 1024, 'original-16MiB-disk')
        with disk.open('rb') as stream:
            need(stream.read(1048576) == bytes(1048576), 'boot-archive-offset-exactly-one-MiB')
            need(stream.read(len(archive)) == archive and not any(stream.read()), 'ordinary-boot-volume-roundtrip-no-hidden-payload')
        for cpu in (('max', 'qemu64') if mode == 'allowed' else ('max',)):
            result = ev.read(mode + '-qemu-' + cpu, guest.vm_command(binary, disk, cpu), expected=33, target=CACHE / 'native')
            guest.audit_observation(result, mode, cpu)
            need(value['scenarios'][index] == dict(mode=mode, cpu=cpu, proposal=ref(proposal_path), result=result['reference'],
                 controller=ref(elf), kernel=ref(binary), kernel_elf=ref(mode_artifacts / 'kernel.elf'), archive=ref(archive_path),
                 disk=dict(path=disk.relative_to(ROOT).as_posix(), bytes=disk.stat().st_size), boot_volume_unchanged=True), 'exact-cold-guest-scenario')
            index += 1
    guest.staged(source, expected)
    ev.finish()
    return dict(receipt=ref(directory / 'guest.json'), actual_QEMU_boots=6, canonical_sources=18, guest_sources=21, commands=len(ev.used), original_profiles=2, provider_executions=0, TLS_handshakes=0)
