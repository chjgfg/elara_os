"""Same-source public CLI VFS denial and independently granted UDP milestone.

All guest sockets use the existing private Ethernet fixture on 127.0.0.1.
This joins fresh native, original fixed compatibility and three VFS boots.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True
import build_cache
import cli_vfs_denied_acceptance as guest
import dhcp_shell_nss_fixed as fixed
import tcp6_rx_mainline as native
import tcp6_rx_wire as native_wire

ROOT = native.ROOT
require, read, save, sha = native.check, native.read, native.save, native.sha
SCHEMA = 'elara.cli-vfs-denied-mainline.v1'
BASE = '3265ca3929fac606b381f702121eeb59dbf899d9'
PRIOR = 'docs/network-tcp6-rx-mainline-acceptance-2026-12-05.json'
PRIOR_SHA = '8e511e32b93ccfeec9064f53ddea7c28d0658fd1007dc92398aecc423f7a50c6'
COUNTS = dict(shared=1094, retained=1094, added=0, no_std=3, c_suites=11,
              c_controls=25, rust_mechanism_controls_this_batch=0,
              guest_boots=5, kernel_successes=4, selector_kernel_failures=1,
              restored_vfs_predicate_failures=1, fresh_boots_on_replay=0)
LIMITS = ['public Internet reachability', 'TLS/HTTPS', 'per-frame exact TaskKey attribution',
          'DHCP lifecycle rerun', 'automatic NSS publication and permission integration',
          'TCP6 mechanism-control rerun', 'complete network subsystem']
PROTECTED = ROOT/'target/network-tcp6-rx-mainline-2026-12-05-r6/protected-shell.json'


def prior():
    subprocess.run(['git', 'merge-base', '--is-ancestor', BASE, 'HEAD'], cwd=ROOT, check=True)
    raw = subprocess.check_output(['git', 'show', BASE+':'+PRIOR], cwd=ROOT)
    value = json.loads(raw)
    require(hashlib.sha256(raw).hexdigest() == PRIOR_SHA and value['status'] == 'milestone_passed',
            'exact committed TCP6 prior receipt')
    names = value['native']['identities']
    require(len(names) == len(set(names)) == 1094, 'exact committed 1094 prior test identities')
    return dict(commit=BASE, receipt=PRIOR, sha256=PRIOR_SHA, identities=names)


def protection(expected):
    require(expected == read(PROTECTED) and len(expected) == 11
            and all(sha(ROOT/path) == digest for path, digest in expected.items()),
            'eleven protected Shell files unchanged')


def freeze(output):
    require(not output.exists(), 'fresh formal output only')
    before = native.snapshot()
    protected = read(PROTECTED)
    protection(protected)
    output.mkdir(parents=True)
    archive = output/'frozen-sources.zip'
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as bundle:
        for path, digest in before['entries'].items():
            data = (ROOT/path).read_bytes()
            require(hashlib.sha256(data).hexdigest() == digest, 'stable source while freezing')
            bundle.writestr(path, data)
    value = dict(schema=SCHEMA+'.freeze', source=before, prior=prior(),
                 protected_shell=protected, archive=native.ref(archive))
    save(output/'frozen.json', value)
    frozen(output)
    print('CLI_VFS_FREEZE_OK files='+str(before['files'])+' source='+before['sha256'], flush=True)


def frozen(output):
    value = read(output/'frozen.json')
    require(value['schema'] == SCHEMA+'.freeze' and value['source'] == native.snapshot()
            and value['prior'] == prior(), 'current frozen VFS source and committed prior')
    protection(value['protected_shell'])
    archive = ROOT/value['archive']['path']
    require(value['archive'] == native.ref(archive), 'exact original source archive artifact')
    with zipfile.ZipFile(archive) as bundle:
        require(bundle.namelist() == list(value['source']['entries']), 'exact unique source archive members')
        for path, digest in value['source']['entries'].items():
            require(hashlib.sha256(bundle.read(path)).hexdigest() == digest, 'original-byte source archive round trip')
    return value


def source_subset(record, source):
    require(all(source['entries'].get(path) == digest for path, digest in record['entries'].items()),
            'same frozen source for every stage')


def artifacts(output):
    return {path.relative_to(ROOT).as_posix(): dict(bytes=path.stat().st_size, sha256=sha(path))
            for path in sorted(output.rglob('*')) if path.is_file()
            and path not in [output/'verification.json', output/'delivery.json']}


def stage_owned(value, directory, label):
    visited = set()
    def evidence_path(name):
        if not isinstance(name, str):
            return False
        try:
            return (ROOT/Path(name)).resolve().is_relative_to((ROOT/'target').resolve())
        except (OSError, ValueError):
            return False
    def path_guard(name):
        path = Path(name)
        require(not path.is_absolute() and '..' not in path.parts and path.as_posix() == name
                and (ROOT/path).resolve().is_relative_to(directory.resolve()),
                'fresh '+label+' stage owns all evidence references')
        target = ROOT/path
        if target.suffix == '.json' and target.is_file() and name not in visited:
            visited.add(name)
            walk(read(target))
    def walk(item):
        if isinstance(item, dict):
            for key, child in item.items():
                if evidence_path(key):
                    path_guard(key)
                if key in ['path', 'disk'] and evidence_path(child):
                    path_guard(child)
                walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)
    walk(value)


def validate(value, output):
    require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed', 'formal bounded VFS milestone')
    require(value['source'] == native.snapshot(), 'formal current VFS source')
    require(value['prior'] == prior(), 'formal exact committed TCP6 prior')
    require(value['counts'] == COUNTS and all(type(v) is int for v in value['counts'].values())
            and value['not_verified'] == LIMITS,
            'precise VFS counts and limitations')
    require(type(value['windows_network_changes']) is int and value['windows_network_changes'] == 0
            and type(value['public_acceptance_connections']) is int and value['public_acceptance_connections'] == 0,
            'strict private VFS host boundary')
    require(value['native']['identities'] == value['prior']['identities'],
            'exact retained 1094 shared identities without new Rust tests')
    require(value['fixed']['guest_boots'] == 2 and value['fixed']['domain_profile'] == 'rootdot254',
            'two fresh original rootdot254 compatibility boots')
    require(value['guest']['guest_boots'] == 3 and len(value['guest']['groups']) == 3,
            'three fresh same-kernel VFS boots')
    for label in ['native', 'fixed', 'guest']:
        stage_owned(value[label], output/label, label)
    require(value['freeze'] == frozen(output), 'formal exact frozen archive and protection record')
    native_wire.audit_native(value['native'], value['source'])
    source_subset(value['fixed']['source'], value['source'])
    fixed.validate(value['fixed'])
    require(value['fixed']['replay_controls'] == fixed.tamper(value['fixed']),
            'all original fixed receipt controls retained')
    source_subset(value['guest']['source'], value['source'])
    guest.validate(value['guest'])
    require(value['guest']['replay_controls'] == guest.tamper(value['guest']),
            'all independent VFS receipt controls retained')
    require(value['guest'] == read(output/'guest/guest.json')
            and value['native'] == read(output/'native/native.json')
            and value['fixed'] == read(output/'fixed/acceptance.json'), 'exact complete durable stage records')
    require(value['artifacts'] == artifacts(output), 'complete VFS current-batch artifact manifest')


def receipt_controls(value, output):
    mutations = []
    def change(name, reason, action):
        candidate = copy.deepcopy(value)
        action(candidate)
        mutations.append((name, reason, candidate))
    change('unfinished', 'formal bounded VFS milestone', lambda x: x.update(status='development_passed'))
    change('source', 'formal current VFS source', lambda x: x['source'].update(sha256='0'*64))
    change('prior', 'formal exact committed TCP6 prior', lambda x: x['prior'].update(sha256='0'*64))
    change('counts', 'precise VFS counts and limitations', lambda x: x['counts'].update(added=25))
    change('public-claim', 'strict private VFS host boundary', lambda x: x.update(public_acceptance_connections=1))
    change('host-change', 'strict private VFS host boundary', lambda x: x.update(windows_network_changes=1))
    change('test-identities', 'exact retained 1094 shared identities without new Rust tests',
           lambda x: x['native']['identities'].pop())
    change('compat-profile', 'two fresh original rootdot254 compatibility boots',
           lambda x: x['fixed'].update(domain_profile='default'))
    change('missing-vfs-boot', 'three fresh same-kernel VFS boots', lambda x: x['guest'].update(guest_boots=2))
    change('foreign-native-artifact', 'fresh native stage owns all evidence references',
           lambda x: x['native']['shared']['artifact'].update(
               path='target/network-tcp6-rx-mainline-2026-12-05-r6/native/shared.exe'))
    change('absolute-foreign-fixed-observation', 'fresh fixed stage owns all evidence references',
           lambda x: x['fixed']['groups'][0]['observation'].update(
               path=str(ROOT/'target/network-tcp6-rx-mainline-2026-12-05-r6/tcp6-intx/raw-guests.json')))
    change('frozen-record', 'formal exact frozen archive and protection record',
           lambda x: x['freeze']['archive'].update(sha256='0'*64))
    change('artifact-manifest', 'complete VFS current-batch artifact manifest',
           lambda x: x['artifacts'].pop(next(iter(x['artifacts']))))
    result = []
    for name, reason, changed in mutations:
        try:
            validate(changed, output)
        except AssertionError as error:
            require(str(error) == reason, 'designated formal VFS receipt rejection '+name+': '+str(error))
            result.append(dict(name=name, rejected=reason))
        else:
            raise AssertionError('accepted forged formal VFS receipt '+name)
    return result


def formal(stage, output, receipt):
    freeze_record = frozen(output)
    if stage == 'aggregate':
        require(receipt and receipt.resolve().parent == (ROOT/'docs').resolve() and not receipt.exists(),
                'new formal VFS receipt under docs')
        value = dict(schema=SCHEMA, status='milestone_passed', source=freeze_record['source'],
                     prior=prior(), counts=COUNTS, not_verified=LIMITS,
                     windows_network_changes=0, public_acceptance_connections=0, freeze=freeze_record,
                     native=read(output/'native/native.json'), fixed=read(output/'fixed/acceptance.json'),
                     guest=read(output/'guest/guest.json'), artifacts=artifacts(output))
        validate(value, output)
        value['receipt_controls'] = receipt_controls(value, output)
        save(receipt, value)
    else:
        require(receipt and receipt.is_file(), 'existing formal VFS receipt')
        value = read(receipt)
    validate(value, output)
    require(value['receipt_controls'] == receipt_controls(value, output)
            and len(value['receipt_controls']) == 13, 'thirteen designated formal VFS receipt controls')
    print('CLI_VFS_MAINLINE_RECEIPT_OK shared=1094 retained=1094 added=0 guest_boots=5 kernel33=4 kernel35=1 vfs_predicate_failures=1 fresh_boots=0 windows_network_changes=0', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=['freeze', 'native', 'fixed', 'guest', 'aggregate', 'verify'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--receipt', type=Path)
    args = parser.parse_args()
    output = native.owned(args.output)
    build_cache.checked_cache(build_cache.CACHE_ROOT)
    if args.stage == 'freeze':
        freeze(output)
        return
    frozen(output)
    if args.stage in ['aggregate', 'verify']:
        formal(args.stage, output, args.receipt)
        return
    stage_output = output/args.stage
    require(not stage_output.exists(), 'fresh execution stage only')
    if args.stage == 'native':
        stage_output.mkdir()
        native.n.OUT = stage_output
        native.native(stage_output)
        value = read(stage_output/'native.json')
        require(value['identities'] == prior()['identities'], 'exact fresh retained 1094 shared identities')
        native_wire.audit_native(value, native.snapshot())
        print('CLI_VFS_NATIVE_OK shared=1094 retained=1094 added=0 no_std=3 c_suites=11 c_controls=25', flush=True)
    else:
        script = 'dhcp_shell_nss_fixed.py' if args.stage == 'fixed' else 'cli_vfs_denied_acceptance.py'
        command = [sys.executable, '-X', 'utf8', '-B', '-u', str(ROOT/'tools/network'/script),
                   '--output-dir', str(stage_output), '--cache-root', str(build_cache.CACHE_ROOT)]
        if args.stage == 'fixed':
            command.extend(['--domain-profile', 'rootdot254'])
        subprocess.run(command, cwd=ROOT, env=native.environment(), check=True)
    frozen(output)
    print('CLI_VFS_STAGE_OK stage='+args.stage, flush=True)


if __name__ == '__main__':
    main()
