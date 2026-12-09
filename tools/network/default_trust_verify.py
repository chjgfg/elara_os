"""Read actual default archives and raw boot observations, then reimport evidence."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode = True
import tls_root_store_verify as roots
import tls_provider as provider
import unified_irq_acceptance as unified

ROOT = provider.ROOT
require, sha, load = roots.require, roots.sha, roots.load
PIN = roots.PIN


def volume(path):
    with path.open('rb') as disk:
        disk.seek(1048576)
        return disk.read(1048576)


def trust(data):
    # Independent from the builder/auditor under test.
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        names = [m.name.rstrip('/') for m in archive.getmembers()]
        require(len(names) == len(set(names)), 'no shadowed archive members')
        member = archive.getmember('etc/tls/server-auth-roots.bin')
        require(member.isfile() and member.mode == 0o444 and member.size == 124718, 'fixed read-only roots')
        require(hashlib.sha256(archive.extractfile(member).read()).hexdigest() == PIN, 'production root pin')
        for name in ['etc', 'etc/tls']:
            parent = archive.getmember(name)
            require(parent.isdir() and parent.mode == 0o555, 'read-only root parent')
        require(not any(n.startswith('etc/tls/test-chain') for n in names), 'no fixture CA in ordinary image')


def audit(out, source_root=ROOT):
    before = load(out/'source.json')
    for name, digest in before.items():
        require(sha(source_root/name) == digest, 'same frozen source '+name)
    result = load(out/'full.json')
    require(result == dict(status='formal_results_complete_pending_verification',
        default_boots=2, root_positive_boots=1, root_failure_boots=2, wrapper_archives=4,
        source_sha256=hashlib.sha256(json.dumps(before, sort_keys=True).encode()).hexdigest(),
        authenticated_tls=False, https=False, public_network=False, production_time_source=False,
        windows_network_configuration_changed=False), 'exact integration scope')
    tests = load(out/'unit.json')
    require(tests['exit_code'] == 0 and 'Ran 13 tests' in tests['stderr'] and '\nOK\n' in tests['stderr'], 'unit gates')
    default = out/'default'
    build = load(default/'kernel-build.json')
    require(build['source'] == before and build['features'] == [], 'ordinary image with no probe feature')
    roots.base.succeeded(build['build']); roots.base.succeeded(build['clippy'])
    record = load(default/'baremetal.json')
    require(record['source'] == before and record['boot_volume_unchanged'] is True, 'ordinary freeze')
    require(sha(default/'kernel.bin') == record['image_sha256'] == build['artifact']['sha256'], 'executed ordinary kernel')
    original = roots.base.scenarios(source_root)
    cold = record['result']; warm = record['reboot']
    require(roots.base.fixed_vm_command(cold['command']) == roots.base.fixed_vm_command(warm['command']), 'same reboot command')
    for boot, retained in [(cold, False), (warm, True)]:
        cmd, text = boot['command'], boot['stdout']
        require(boot['exit_code'] == 33 and re.findall(r'^PASS (\S+)', text, re.M) == original, 'all ordinary scenarios')
        for key, value in [('-net','none'),('-cpu','max'),('-smp','2'),('-m','20M')]:
            require(cmd[cmd.index(key)+1] == value, 'fixed ordinary VM '+key)
        require(Path(cmd[cmd.index('-kernel')+1]).name == 'kernel.bin', 'ordinary kernel command')
        require('USER_ACCEPTANCE_OK' in text and not re.search(r'^FAIL|ATA_ERROR',text,re.M), 'complete ordinary boot')
        require(('DATA_RETAINED' if retained else 'DATA_CREATED') in text, 'real persistent reboot')
        if retained: require('DATA_CREATED' not in text, 'reboot did not recreate data')
    data = volume(default/'swap.raw'); trust(data)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        archived = archive.extractfile('bin/prog').read()
        require(hashlib.sha256(archived).hexdigest() == record['disk_elf_sha256'], 'actual ordinary ELF')
    # Original volume may contain tar padding less than the one-MiB read window.
    rows = load(out/'archive-checks.json')
    require(set(rows) == {'unified','shell','config','netd'}, 'all changed archive wrappers')
    for name,row in rows.items():
        path = out/('archive-'+name)/Path(row['path']).name
        trust(volume(path))
    for name,case in [('positive','positive'), ('controls/control-missing','missing'), ('controls/control-corrupt','corrupt')]:
        folder = out/name
        entry = load(folder/'development.json'); kernel = load(folder/'kernel-build.json')
        require(entry['source_sha256'] == kernel['source'] == before, 'root runtime source')
        require(sha(folder/'kernel.bin') == entry['kernel_sha256'] == kernel['artifact']['sha256'], 'root runtime kernel')
        roots.base.succeeded(kernel['build']); roots.base.succeeded(kernel['clippy'])
        require(sha(folder/'probe.elf') == entry['elf_sha256'], 'root runtime executable')
        roots.root_log(load(folder/'boot.json'), case, 'max', original)
        roots.archive(folder, entry, PIN, case, source_root)
    return dict(boots=5, archive_wrappers=4, unit_tests=13, default_image_integrated=True,
                authenticated_tls=False, https=False, public_network=False)


def verify(out, destination):
    result = audit(out)
    require(not destination.exists(), 'fresh roundtrip directory')
    destination.mkdir(parents=True)
    package = destination/'evidence.tar.gz'
    entries = {}
    with tarfile.open(package, 'w:gz') as archive:
        for p in sorted(out.rglob('*')):
            if p.is_file():
                name = 'evidence/'+p.relative_to(out).as_posix()
                entries[name] = sha(p); archive.add(p, arcname=name, recursive=False)
        for name,digest in load(out/'source.json').items():
            path = ROOT/name; require(sha(path) == digest, 'source at export')
            entries['source/'+name] = digest; archive.add(path, arcname='source/'+name, recursive=False)
    with tarfile.open(package) as archive:
        require(set(archive.getnames()) == set(entries), 'exact exported members')
        for member in archive.getmembers():
            require(member.isfile() and not Path(member.name).is_absolute() and '..' not in Path(member.name).parts, 'safe evidence member')
            data = archive.extractfile(member).read()
            require(hashlib.sha256(data).hexdigest() == entries[member.name], 'roundtrip bytes')
            path = destination/'imported'/member.name
            path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)
    require(audit(destination/'imported/evidence', destination/'imported/source') == result, 'reimported evidence audit')
    result.update(roundtrip_members=len(entries), archive_sha256=sha(package))
    provider.save(destination/'verification.json', result)
    print('DEFAULT_TRUST_VERIFIED '+json.dumps(result), flush=True)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--roundtrip', type=Path, required=True)
    args = parser.parse_args()
    out, destination = (ROOT/args.out_dir).resolve(), (ROOT/args.roundtrip).resolve()
    require(out.is_relative_to(ROOT/'target') and destination.is_relative_to(ROOT/'target')
            and not destination.is_relative_to(out), 'separate target evidence paths')
    verify(out, destination)
