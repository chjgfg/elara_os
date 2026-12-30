"""Exercise an existing default image's supervised manual Read path, not Apply.

Keeps existing /data (no disk reset); no build or Windows configuration change.
The image snapshot is historical evidence, not a claim about newer workspace code.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
sys.dont_write_bytecode = True
import default_boot as boot


def build_profile(build, netd, library):
    """Distinguish historical Read and current linked Apply builds explicitly."""
    require = boot.require
    if build.get('schema') == 'elara.netd-manual-apply-build.v1':
        require(all(build[key]['exit_code'] == 0 and
                    '-DEL_NETD_MANUAL_APPLY=1' in build[key]['command']
                    for key in ['main_build', 'library_build']), 'current release manual Apply build')
        require(build['dependency'] == 'net-manual.so' and
                build['main'] == dict(bytes=len(netd), sha256=hashlib.sha256(netd).hexdigest()),
                'actual loaded manual Apply main')
        require(library is not None and build['library']['bytes'] == len(library) and
                build['library']['sha256'] == hashlib.sha256(library).hexdigest(),
                'actual loaded manual Apply library')
        return 'CurrentManualApply'
    require('-DEL_NETD_MANUAL_CONFIG=1' in build.get('command', []), 'release manual observer build')
    return 'LegacyManualRead'


def run(image, out):
    image, out = image.resolve(), out.resolve()
    require = boot.require
    require(image.is_dir() and image.is_relative_to(boot.ROOT / 'target'), 'owned existing image')
    require(out.is_relative_to(boot.ROOT / 'target') and not out.exists(), 'new smoke directory')
    manifest = json.loads((image / 'image.json').read_text(encoding='utf-8'))
    require(manifest['schema'] == 'elara.default-network-image.v1', 'original image schema')
    kernel, disk = [(image / manifest[key]).resolve() for key in ['kernel', 'disk']]
    require(all(p.is_relative_to(image) and p.is_file() for p in [kernel, disk]), 'bounded built paths')
    require(boot.provider.digest(kernel) == manifest['kernel_sha256'], 'actual built kernel identity')
    with disk.open('rb') as handle:
        handle.seek(1048576)
        volume = handle.read(1048576)
    volume_sha = hashlib.sha256(volume).hexdigest()
    require(volume_sha == manifest['boot_volume_sha256'], 'actual immutable boot volume')
    with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
        netd = archive.extractfile('bin/netd').read()
        library = archive.extractfile('lib/net-manual.so').read() if 'lib/net-manual.so' in archive.getnames() else None
    require(netd == (image / 'users/netd').read_bytes(), 'actual loaded supervised executable')
    build = json.loads((image / 'netd-build.json').read_text(encoding='utf-8'))
    profile = build_profile(build, netd, library)
    if profile == 'CurrentManualApply':
        require(library == (image/'users/net-manual.so').read_bytes(), 'actual linked manual library')
    require(boot.provider.digest(boot.authenticated.https.QEMU) == manifest['qemu_sha256'], 'recorded QEMU identity')
    out.mkdir(parents=True)
    boot.provider.save(out / 'identity.json', dict(
        image=str(image), kernel_sha256=manifest['kernel_sha256'],
        boot_volume_sha256=volume_sha, netd_sha256=hashlib.sha256(netd).hexdigest(),
        build_snapshot_sha256=boot.provider.digest(image / 'source.json'),
        disk_before_sha256=boot.provider.digest(disk), data_policy='existing_data_not_reset',
        workspace_source_match_claimed=False, formal_acceptance=False, build_profile=profile))
    result = boot.exercise(out, kernel, disk, offline=True, commands=[
        'echo DEFAULT_CONSOLE_READY', '/bin/diag status', 'status', 'cat /home/input',
        'sleep 100', 'exit 7', 'echo DEFAULT_CONSOLE_RESTARTED', 'exit 0'])
    raw = result['stdout']
    require(raw.count('NETD_MANUAL_GRANT ') == 1, 'one actual supervised manual grant')
    require('dhcp_only=false' in raw, 'accurate default grant scope')
    require('NETD_SUPERVISION phase=Ready ' in raw, 'managed driver ready')
    require('query=denied udp=denied tcp443=denied' in raw, 'no socket/query grant escalation')
    with disk.open('rb') as handle:
        handle.seek(1048576)
        require(hashlib.sha256(handle.read(1048576)).hexdigest() == volume_sha, 'boot volume unchanged')
    boot.provider.save(out / 'smoke.json', dict(status='development_passed', ring3=True,
        manual_read=True, manual_apply=False, formal_acceptance=False,
        disk_after_sha256=boot.provider.digest(disk), windows_configuration_changes=0, build_profile=profile))
    print('MANUAL_DEFAULT_SMOKE_OK ring3=true manual_apply=false formal=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args()
    run(args.image, args.out_dir)
