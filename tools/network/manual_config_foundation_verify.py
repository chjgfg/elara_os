"""Independent foundation evidence audit, semantic refusal controls and roundtrip.

No build, networking, cleanup, Git mutation or Windows configuration changes.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tarfile
sys.dont_write_bytecode = True
import manual_config_foundation_acceptance as contract
ROOT = contract.ROOT
STEPS = {'shared', 'focused', 'retirement', 'service-controls', 'abi-controls',
    'supervised-controls', 'file-controls', 'dns-sdk', 'control-sdk', 'sdk-controls',
    'cli', 'cli-controls', 'cli-build', 'deadline', 'output', 'netd', 'netd-compat',
    'request', 'default', 'regressions'}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


class Evidence:
    def __init__(self, folder, overrides=None):
        self.folder = folder.resolve()
        self.overrides = overrides or {}
        self.files = json.loads((folder / 'inventory.json').read_text(encoding='utf-8'))

    def read(self, name):
        if name.startswith('frozen/'):
            with tarfile.open(self.folder / 'frozen-inputs.tar.gz') as archive:
                return archive.extractfile(name[7:]).read()
        return (self.folder / name).read_bytes()

    def load(self, name):
        return copy.deepcopy(self.overrides[name]) if name in self.overrides else json.loads(self.read(name))


def code(row):
    return row['exit_code'] if 'exit_code' in row else row['exit']


def text(row):
    return row.get('stdout', row.get('output', '')) + row.get('stderr', '')


def controls(rows, count, failure):
    require(len(rows) == count and len({r['name'] for r in rows}) == count, 'exact unique control count')
    for row in rows:
        build = row.get('compile', row.get('build'))
        failed = row.get('test', row.get('failure', row.get('failed')))
        require(code(build) == 0 and code(failed) == failure, 'strict build and designated failed test: ' + row['name'])
        if failure == 101:
            require('0 passed; 1 failed;' in text(failed) and 'panicked at' in text(failed), 'Rust business assertion: ' + row['name'])
        else:
            require('FAIL' in text(failed), 'C business assertion: ' + row['name'])
        if 'mechanism_removal_proven' in row:
            require(row['mechanism_removal_proven'] is True, 'proven mechanism refusal')


def default_kernel(e, frozen):
    kernel = e.load('default-image/kernel-build.json')
    require(code(kernel['build']) == code(kernel['clippy']) == 0,
            'strict actual default kernel build and Clippy')
    require(kernel['features'] == ['network-authenticated-time', 'network-default-boot'],
            'exact default release kernel features')
    source = e.load('default-image/source.json')
    require(source and kernel['source'] == source
            and all(name in frozen and frozen[name]['sha256'] == digest
                    for name, digest in source.items()), 'actual default kernel frozen source')
    image = e.load('default-image/image.json')
    require(kernel['artifact']['sha256'] == image['kernel_sha256']
            == e.files['default-image/' + image['kernel']]['sha256'],
            'actual default kernel artifact identity')
    import default_boot_verify
    default_boot_verify.guest(e.load('default-smoke/boot.json'), [7, 0])


def audit(e, *, current=False):
    actual = {p.relative_to(e.folder).as_posix() for p in e.folder.rglob('*') if p.is_file()}
    require(actual == set(e.files) | {'inventory.json'}, 'complete actual evidence census')
    for name, item in e.files.items():
        path = (e.folder / name).resolve()
        require(path.is_relative_to(e.folder) and path.is_file() and not path.is_symlink(), 'bounded regular artifact')
        require(path.stat().st_size == item['bytes'] and contract.digest(path) == item['sha256'], 'artifact identity: ' + name)
    frozen = e.load('inputs.json')
    with tarfile.open(e.folder / 'frozen-inputs.tar.gz') as archive:
        members = archive.getmembers()
        require(len(members) == len(frozen) and {m.name for m in members} == set(frozen), 'complete unique input archive')
        for member in members:
            require(member.isfile() and member.size == frozen[member.name]['bytes'], 'frozen regular source')
            raw = archive.extractfile(member).read()
            require(hashlib.sha256(raw).hexdigest() == frozen[member.name]['sha256'], 'frozen input bytes')
            if current:
                require((ROOT / member.name).read_bytes() == raw, 'unchanged current input: ' + member.name)
    formal = e.load('formal.json')
    require(formal['schema'] == 'elara.manual-config-foundation-results.v1'
        and formal['status'] == 'results_passed' and formal['baseline'] == contract.BASELINE,
        'exact passed foundation contract')
    require(formal['complete_category_3_4'] is False and formal['complete_network_plan'] is False
        and formal['manual_apply_ring3'] is False and formal['windows_configuration_changes'] == 0,
        'precise unexpanded scope')
    executions = {name[:-15] for name in e.files if name.endswith('-execution.json') and '/' not in name}
    require(executions == STEPS, 'all exact required steps')
    for name in STEPS:
        step = e.load(name + '-execution.json')
        require(step['name'] == name and step['exit_code'] == 0
            and step['log'] == name + '.log'
            and step['log_sha256'] == e.files[name + '.log']['sha256'], 'actual completed step: ' + name)
    native = e.load('native/native.json')
    require(len(native['identities']) == len(set(native['identities'])) == 1432
        and '1432 passed; 0 failed; 0 ignored;' in text(native['run']), 'full shared run count')
    for row in [native['compile'], native['listing'], native['run'], native['format'], native['clippy'], *native['no_std'].values()]:
        require(code(row) == 0, 'strict shared build and checks')
    require(set(native['no_std']) == {'network', 'runtime', 'user', 'user-large'}, 'four no_std checks')
    require('28 passed; 0 failed; 0 ignored;' in e.read('focused.log').decode('utf-8'), '28 actual focused tests')
    retired = e.load('retirement/control.json')
    require(retired['compile_exit_code'] == 0 and retired['test_exit_code'] == 101
        and retired['mechanism_removal_proven'] is True and 'left: Ok(Applied)' in retired['stderr']
        and 'right: Ok(RetiringTcp)' in retired['stderr'], 'actual original-pool retirement necessity')
    for name in ['service-controls', 'abi-controls', 'supervised-controls', 'file-controls']:
        controls(e.load(name + '/controls.json')['controls'], 4, 101)
    for name in ['sdk-controls', 'cli-controls']:
        controls(e.load(name + '/controls.json')['controls'], 4, 1)
    dns = e.load('dns-sdk/sdk.json')
    require(code(dns['test']) == 0 and 'MANUAL_DNS_SDK_OK checks=293' in text(dns['test']), 'manual DNS SDK projection')
    sdk = e.load('control-sdk/sdk.json')
    require(sdk['checks'] == 1339 and sdk['calls'] == 58 and code(sdk['native_test']) == 0
        and code(sdk['freestanding']) == 0 and sdk['elf']['executed'] is False, 'actual control SDK scope')
    cli = e.load('cli/dhcp-control-acceptance.json')
    require(code(cli['native']) == 0 and 'checks=1545' in text(cli['native']), 'all original and manual CLI checks')
    controls(cli['native_controls'], 3, 1)
    controls(e.load('deadline/dhcp-deadline-acceptance.json')['controls'], 4, 1)
    output = e.load('output/output-record-acceptance.json')
    require(set(output['apps']) == {'ip', 'netcfg'}, 'both original command outputs')
    for app in output['apps'].values():
        controls(app['controls'], 3, 1)
    built = e.load('cli-build/build.json')
    import user_dns_pipeline_ring3_acceptance as loader
    require(loader.elf_audit(e.read('cli-build/netcfg.elf')) == built['elf'], 'actual CLI ELF metadata and bytes')
    require(built['elf']['bytes'] <= 16384 and built['elf']['wx'] is False
        and not built['elf']['undefined'] and not built['elf']['needed']
        and len(built['allocated_corruption_rejected']) == 12, 'original loader/allocated-byte CLI bounds')
    netd = e.load('netd/netd.json')
    require(loader.elf_audit(e.read('netd/netd.elf')) == netd['elf'], 'actual netd ELF metadata and bytes')
    require(netd['checks'] == 317 and code(netd['native']) == 0
        and netd['elf']['bytes'] <= 16384 and not netd['elf']['undefined']
        and not netd['elf']['needed'] and netd['elf']['wx'] is False, 'actual bounded netd manual coordination')
    controls(netd['controls'], 4, 1)
    compat = e.load('netd-compat/net-service-acceptance.json')
    require(compat['checks'] == 4793 and code(compat['native']) == 0, 'all netd compatibility checks')
    controls(compat['controls'], 37, 1); controls(compat['supervision_controls'], 5, 1)
    request = e.load('request/request.json')
    require(request['checks'] == 2077 and request['file_io'] is False and request['ring3'] is False
        and code(request['freestanding']) == 0 and request['elf_bytes'] <= 16384, 'precise desired record codec boundary')
    require(len(request['controls']) == 5 and request['controls'][0]['name'] == 'positive'
        and code(request['controls'][0]['test']) == 0, 'positive actual request codec')
    controls(request['controls'][1:], 4, 1)
    default_kernel(e, frozen)
    image = e.load('default-image/image.json')
    boot = e.load('default-smoke/boot.json'); raw = boot['stdout']; command = boot['command']
    require(boot['exit_code'] == 33 and ',restrict=on' in command[command.index('-netdev') + 1], 'actual restricted guest execution')
    require(re.findall(r'^NETWORK_BOOT_SHELL_EXIT status=(\d+)$', raw, re.M) == ['7', '0'], 'ordered console restart/shutdown')
    grants = re.findall(r'^NETD_MANUAL_GRANT pid=(\d+) generation=(\d+) inherited=false query=false sockets=false$', raw, re.M)
    require(len(grants) == 1 and 'dhcp_only=false' in raw
        and 'query=denied udp=denied tcp443=denied' in raw
        and 'NETD_SUPERVISION phase=Ready ' in raw, 'exact live supervised authority and isolation')
    for marker in ['SERVICE_RESOURCES_BALANCED', 'USER_ACCEPTANCE_OK', 'EXTERNAL_DMA_RECLAIM pages=3',
                   'NETWORK_BOOT_STOPPED services=idle time_socket=closed', 'EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0']:
        require(raw.count(marker) == 1, 'actual guest cleanup: ' + marker)
    require('SERVICE_INIT_FAIL' not in raw and 'diag error=' not in raw, 'no hidden service/diagnostic failure')
    identity = e.load('default-smoke/identity.json')
    kernel = 'default-image/' + image['kernel']
    require(e.files[kernel]['sha256'] == image['kernel_sha256'] == identity['kernel_sha256'], 'actual booted kernel bytes')
    shared_command = e.load('shared-execution.json')['command']
    original = Path(shared_command[shared_command.index('--out-dir') + 1]).resolve()
    require(original.is_relative_to(ROOT / 'target')
        and Path(identity['image']).resolve() == original / 'default-image'
        and Path(command[command.index('-kernel') + 1]).resolve() == original / kernel,
        'exact executed default kernel path')
    require(contract.digest(Path(command[0])) == image['qemu_sha256'], 'actual QEMU identity')
    disk = e.folder / 'default-image' / image['disk']
    with disk.open('rb') as handle:
        handle.seek(1048576); volume = handle.read(1048576)
    require(hashlib.sha256(volume).hexdigest() == image['boot_volume_sha256'] == identity['boot_volume_sha256'], 'actual immutable boot volume')
    with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
        payload = archive.extractfile('bin/netd').read()
    require(hashlib.sha256(payload).hexdigest() == identity['netd_sha256']
        == e.files['default-image/users/netd']['sha256'], 'exact loaded netd ELF')
    require('-DEL_NETD_MANUAL_CONFIG=1' in e.load('default-image/netd-build.json')['command'], 'actual netd manual Read build')
    import default_boot_verify
    default_boot_verify.regressions(e, {n: row['sha256'] for n, row in frozen.items()})
    return dict(rust_tests=1432, focused_tests=28, guest_boots=7, record_checks=2077,
                complete_category_3_4=False, complete_network_plan=False, manual_apply_ring3=False)


def tamper(e):
    # Semantic in-memory mutations, with the physical artifact census still
    # validated normally. These are not adversarial archive-authentication claims.
    rejected = []
    cases = [('scope', 'formal.json', lambda v: v.update(complete_category_3_4=True)),
        ('test-count', 'native/native.json', lambda v: v['identities'].pop()),
        ('control-exit', 'file-controls/controls.json', lambda v: v['controls'][0]['test'].update(exit_code=0)),
        ('record-count', 'request/request.json', lambda v: v.update(checks=2076)),
        ('guest-authority', 'default-smoke/boot.json', lambda v: v.update(stdout=v['stdout'].replace('NETD_MANUAL_GRANT ', 'REMOVED_GRANT '))),
        ('guest-cleanup', 'default-smoke/boot.json', lambda v: v.update(stdout=v['stdout'].replace('EXTERNAL_DMA_RECLAIM pages=3', 'REMOVED_DMA'))),
        ('kernel-clippy', 'default-image/kernel-build.json', lambda v: v['clippy'].update(exit_code=1)),
        ('kernel-features', 'default-image/kernel-build.json', lambda v: v['features'].pop()),
        ('kernel-source', 'default-image/kernel-build.json',
            lambda v: v['source'].__setitem__(next(iter(v['source'])), '0' * 64))]
    for name, path, change in cases:
        value = e.load(path); change(value)
        try:
            audit(Evidence(e.folder, {path: value}))
        except (AssertionError, KeyError, ValueError):
            rejected.append(name)
        else:
            raise AssertionError('semantic corruption was accepted: ' + name)
    return rejected


def run(folder, roundtrip, receipt):
    folder, roundtrip, receipt = folder.resolve(), roundtrip.resolve(), receipt.resolve()
    require(folder.is_relative_to(ROOT / 'target') and not roundtrip.exists()
        and roundtrip.is_relative_to(ROOT / 'target') and not receipt.exists()
        and receipt.is_relative_to(ROOT / 'docs'), 'fresh bounded export/receipt')
    result = audit(Evidence(folder), current=True)
    refused = tamper(Evidence(folder))
    roundtrip.mkdir(parents=True)
    archive_path = roundtrip / 'evidence.tar.gz'
    with tarfile.open(archive_path, 'w:gz') as archive:
        for p in sorted(folder.rglob('*')):
            if p.is_file():
                archive.add(p, arcname=p.relative_to(folder).as_posix(), recursive=False)
    imported = roundtrip / 'imported'; imported.mkdir()
    names = set()
    with tarfile.open(archive_path) as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            target = imported.joinpath(*name.parts).resolve()
            require(member.isfile() and not name.is_absolute() and '..' not in name.parts
                and target.is_relative_to(imported) and member.name not in names, 'safe unique regular import')
            names.add(member.name); target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, target.open('xb') as destination:
                shutil.copyfileobj(source, destination, 1048576)
    require(audit(Evidence(imported)) == result, 'full reimported semantic audit')
    value = dict(schema='elara.manual-config-foundation-acceptance.v1', status='milestone_passed',
        **result, formal=str(folder.relative_to(ROOT)), roundtrip=str(roundtrip.relative_to(ROOT)),
        archive_sha256=contract.digest(archive_path), archive_members=len(names),
        semantic_refusals=refused, windows_configuration_changes=0)
    contract.save(receipt, value)
    print('MANUAL_FOUNDATION_EVIDENCE_OK rust_tests=1432 roundtrip=true complete_category_3_4=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--roundtrip', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    run(args.out_dir, args.roundtrip, args.receipt)
