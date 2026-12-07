"""Two extra diagnostic Ring3 images over the unchanged Shell image contract.

This module adds no host network operation. Only the caller's six diagnostic
boots may use the extra USTAR members; original builders remain unchanged.
"""
from __future__ import annotations
import hashlib
import io
import os
from pathlib import Path
import tarfile
import build_cache
import compiler_memory
import shell_acceptance as shell
import tcp_port_profile
import user_dns_pipeline_ring3_acceptance as elf

BLOCK = 1024 * 1024
EXTRAS = (('ss', 'bin/ss'), ('net_ss_fixture', 'bin/net_ss_fixture'))


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect_archive(volume):
    require(len(volume) <= BLOCK, 'original one-MiB USTAR window')
    rows = []
    with tarfile.open(fileobj=io.BytesIO(volume), mode='r:') as archive:
        members = archive.getmembers()
        names = [member.name for member in members]
        require(len(names) == len(set(names)) <= 32, 'original 32-member bound and unique names')
        boundary = 0
        for member in members:
            require(member.isfile() and not member.pax_headers, 'plain original regular USTAR members')
            header = volume[member.offset:member.offset+512]
            require(header[257:265] == b'ustar\x0000', 'actual USTAR header without extension')
            end = member.offset_data + ((member.size + 511) // 512) * 512
            require(member.offset == boundary and end <= len(volume), 'contiguous bounded member records')
            payload = archive.extractfile(member).read()
            require(len(payload) == member.size, 'exact member payload')
            rows.append(dict(name=member.name, mode=member.mode, bytes=member.size,
                             sha256=sha(payload), header_sha256=sha(header),
                             record_sha256=sha(volume[member.offset:end])))
            boundary = end
    require(len(volume) >= boundary + 1024 and not any(volume[boundary:]),
            'two terminating USTAR blocks and zero remaining padding')
    return rows, boundary


def extend_volume(volume, payloads):
    before, boundary = inspect_archive(volume)
    require(len(before) == 29, 'exact original generic Shell member count')
    require(set(payloads) == {name for _, name in EXTRAS}, 'only two diagnostic programs')
    require(not set(payloads) & {row['name'] for row in before}, 'no original member replacement')
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for _, name in EXTRAS:
            data = payloads[name]
            require(isinstance(data, bytes) and 0 < len(data) <= 16 * 1024,
                    'unchanged 16-KiB executable-image bound')
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o111, 0
            archive.addfile(info, io.BytesIO(data))
    # Keep every original header, permission, payload and padding byte verbatim.
    extended = volume[:boundary] + stream.getvalue()
    after, _ = inspect_archive(extended)
    require(len(after) == 31 and after[:29] == before,
            'all 29 original member modes and contents retained in order')
    require([row['name'] for row in after[29:]] == [name for _, name in EXTRAS],
            'only ss and fixture appended')
    require(extended[:boundary] == volume[:boundary], 'original archive prefix byte-for-byte')
    for row in after[29:]:
        require(row['mode'] == 0o111 and row['sha256'] == sha(payloads[row['name']]),
                'exact newly built executable bytes and original executable mode')
    return extended, dict(original_members=before, members=after, original_count=29,
                         count=31, original_prefix_bytes=boundary,
                         original_prefix_sha256=sha(volume[:boundary]),
                         archive_bytes=len(extended), archive_sha256=sha(extended))


def users(args, *, cache_root=build_cache.CACHE_ROOT):
    cache = build_cache.checked_cache(cache_root)
    app = build_cache.wrap_guest_capture(shell.users(args.qemu, args.zig), cache)
    original = app.build_users

    def build_users(root, output):
        original(root, output)
        sdk = root / 'src/user_runtime/sdk'
        apps = root / 'src/user_runtime/apps'
        common = [sdk/'start.S', sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S',
                  sdk/'net/diagnostic/mod.c']
        profile = tcp_port_profile.profile()
        builds, images = {}, {}
        for name, _ in EXTRAS:
            target = output/'users'/name
            extra = [] if name == 'ss' else [sdk/'net/config/mod.c', sdk/'net/dns/mod.c']
            flags = [] if name == 'ss' else profile['compiler_flags']
            source = apps/('net_ss' if name == 'ss' else 'net_ss_fixture')/'mod.c'
            command = [*compiler_memory.flags(args.zig), *flags, *common, *extra, source, '-o', target]
            result = app.capture(command)
            require(result['exit_code'] == 0, 'actual strict diagnostic image build')
            data = target.read_bytes()
            elf.elf_audit(data)
            require(len(data) <= 16 * 1024, 'unchanged boot executable limit')
            builds[name] = result
            images[name] = dict(path=str(target), bytes=len(data), sha256=sha(data))
        app.DIAGNOSTIC_BUILDS, app.DIAGNOSTIC_IMAGES = builds, images
        app.DIAGNOSTIC_TCP_PROFILE = profile

    app.build_users = build_users
    return app


def disk(app, output):
    path, fixture = shell.disk(app, output)
    with path.open('rb') as source:
        prefix = source.read(BLOCK)
        before = source.read(BLOCK)
        suffix = source.read()
    require(len(prefix) == len(before) == BLOCK and suffix[-512:] == bytes(fixture),
            'complete original disk and unchanged async block fixture')
    payloads = {member: (output/'users'/executable).read_bytes() for executable, member in EXTRAS}
    volume, proof = extend_volume(before, payloads)
    boot_window = volume + bytes(BLOCK - len(volume))
    with path.open('r+b') as target:
        target.seek(BLOCK)
        require(target.write(boot_window) == BLOCK, 'exact original archive window write')
        target.flush()
        os.fsync(target.fileno())
    with path.open('rb') as source:
        require(source.read(BLOCK) == prefix and source.read(BLOCK) == boot_window
                and source.read() == suffix, 'roundtrip archive and every disk byte outside it')
    proof.update(disk_bytes=len(prefix)+BLOCK+len(suffix), prefix_sha256=sha(prefix),
                 suffix_sha256=sha(suffix), fixture_sha256=sha(bytes(fixture)),
                 boot_window_sha256=sha(boot_window))
    return path, fixture, proof
