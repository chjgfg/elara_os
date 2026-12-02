"""Collect EDNS native evidence and four original NSS compatibility boots.

Only --full compiles or boots. Default verification replays saved evidence.
The guest network is QEMU's private hub, with no host network administration.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import config_ring3_acceptance as config
import user_dns_edns_acceptance as parser
import user_dns_edns_resolver_acceptance as resolver
import user_dns_edns_pipeline_acceptance as pipeline
import user_nss_edns_acceptance as edns_nss
import user_nss_acceptance as nss
import user_nss_integration as original_nss
import user_dns_pipeline_integration as observations
import user_dns_pipeline_ring3_acceptance as fixture

n, u, ROOT = nss.n, nss.u, nss.ROOT
SCHEMA = 'elara.network-user-edns-integration.v1'
RECEIPT = ROOT / 'docs/network-user-edns-acceptance-2026-12-02.json'
NATIVE = {
    'parser': parser, 'resolver': resolver,
    'pipeline': pipeline, 'nss': edns_nss,
}
CONTRACTS = [
    'src/user_runtime/sdk/net/resolver/README.md',
    'src/user_runtime/sdk/net/pipeline/README.md',
    'src/user_runtime/sdk/net/nss/README.md',
]
RAW_KEYS = frozenset(['command', 'exit_code', 'seconds', 'stdout',
                      'uart_commands', 'uart_controls'])


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as output:
        json.dump(value, output, ensure_ascii=False, indent=2)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8')) == value,
              'durable complete JSON roundtrip')


def artifact(name):
    path = (ROOT / name).resolve()
    n.require(path.is_relative_to((ROOT / 'target').resolve()) and path.is_file(),
              'existing evidence inside this worktree target')
    return path


def historical(receipt):
    return {p.relative_to(ROOT).as_posix(): sha(p)
            for p in sorted((ROOT / 'docs').glob('network*-acceptance*.json'))
            if p.resolve() != receipt.resolve()}


def contracts():
    return {name: sha(ROOT / name) for name in CONTRACTS}


def identity(group, ordinal):
    return dict(denied=group['denied'], ordinal=ordinal, mode='intx',
                source_sha256=group['build']['source']['sha256'],
                kernel_sha256=group['build']['artifact']['sha256'],
                app_sha256=group['app']['sha256'])


def check_observation(observation, run, expected):
    n.require(set(run) == RAW_KEYS | {'independent_wire'},
              'only independent wire may extend original boot result')
    n.require(observation['schema'] == 'elara.network-pipeline-boot-observation.v1'
              and set(observation['result']) == RAW_KEYS,
              'complete original six-key capture')
    raw = {key: run[key] for key in RAW_KEYS}
    # Reuse the existing exact UART-only command rewrite validator.
    checked = dict(observation, schema='elara.network-config-boot-observation.v1')
    config.observation_guard(checked, raw, expected)


def guest(args, out, denied):
    app = nss.users(args.qemu, args.zig, denied)
    binary = app.build_kernel(output=out, features=['network-user-dns-probe'])
    build = json.loads((out / 'kernel-build.json').read_text(encoding='utf-8'))
    group = dict(denied=denied, mode='intx', build=build,
                 app_artifact=(out / 'users/network').relative_to(ROOT).as_posix(),
                 app=fixture.elf_audit((out / 'users/network').read_bytes()),
                 boot_records=[])
    original = app.capture_vm

    def capture(command, expected_exit, on_line=None):
        requested = list(map(str, command))
        observations.private_command(requested, binary)
        n.require(Path(requested[0]).resolve() == args.qemu.resolve()
                  and sha(binary) == build['artifact']['sha256'],
                  'selected QEMU and unchanged built kernel before startup')
        ordinal = len(group['boot_records']) + 1
        path = out / ('boot-observation-' + str(ordinal) + '.json')
        result = observations.capture_observed(
            original, command, expected_exit, on_line, path, identity(group, ordinal))
        group['boot_records'].append(path.relative_to(ROOT).as_posix())
        n.require(set(result) == RAW_KEYS, 'original capture complete before wire decoding')
        return result

    app.capture_vm = capture
    group['boots'] = nss.guests(app, binary, out, 'intx', denied)
    save(out / 'guest.json', group)
    return group


def validate(value, receipt):
    n.require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed',
              'completed EDNS native and original NSS compatibility batch')
    n.require(value['source'] == u.snapshot() and value['contracts'] == contracts(),
              'unchanged complete executed source and module contracts')
    n.require(value['historical_receipts'] == historical(receipt),
              'all historical receipts retain exact original bytes')
    n.require(set(value['native_receipts']) == set(NATIVE), 'all four EDNS native layers')
    for name, module in NATIVE.items():
        entry = value['native_receipts'][name]
        path = artifact(entry['path'])
        n.require(sha(path) == entry['sha256'], 'exact executed native receipt ' + name)
        module.verify(path)
    evidence = value['legacy_nss']
    original_nss.validate(dict(
        status='milestone_passed', source=value['source'],
        executed=dict(source=value['source'], evidence=evidence),
        historical_receipts=value['historical_receipts'],
        full_guest_boots=4, host_network_configuration_changes=False))
    for group in evidence['guests']:
        kernel = artifact(group['build']['artifact']['path'])
        n.require(sha(kernel) == group['build']['artifact']['sha256']
                  == group['boots']['kernel_sha256'], 'same executed kernel artifact')
        raw = artifact(group['app_artifact']).read_bytes()
        n.require(fixture.elf_audit(raw) == group['app'], 'strict original NSS executable')
        n.require(len(group['boot_records']) == 2, 'both immediate original boot observations')
        for ordinal, run in enumerate(group['boots']['runs'], 1):
            path = artifact(group['boot_records'][ordinal - 1])
            observation = json.loads(path.read_text(encoding='utf-8'))
            check_observation(observation, run, identity(group, ordinal))
            observations.private_command(run['command'], kernel)
    app = value['legacy_pipeline_app']
    raw = artifact(app['artifact']).read_bytes()
    n.require(fixture.elf_audit(raw) == app['elf']
              and fixture.elf_controls(raw) == app['elf_controls']
              and app['build']['exit'] == 0, 'original pipeline executable capacity')
    n.require(value['full_guest_boots'] == 4 and value['edns_guest_boots'] == 0
              and value['new_public_connections'] == 0
              and value['host_network_configuration_changes'] is False
              and value['dnssec_validated'] is False, 'precise native and legacy compatibility scope')


def full(args, receipt, out):
    n.require(not receipt.exists() and receipt.parent == (ROOT / 'docs').resolve(),
              'new formal receipt without overwriting history')
    n.require(not out.exists() and out.is_relative_to((ROOT / 'target').resolve()),
              'fresh evidence directory inside target')
    n.require(args.zig.is_file() and args.qemu.is_file(), 'existing selected compilers and QEMU')
    out.mkdir(parents=True)
    source, history, docs = u.snapshot(), historical(receipt), contracts()
    save(out / 'inputs.json', dict(source=source, historical_receipts=history, contracts=docs))
    native = {}
    for name, module in NATIVE.items():
        directory = out / ('native-' + name)
        command = n.run_chain([sys.executable, '-X', 'utf8', '-B', '-u',
            Path(module.__file__), '--zig', args.zig, '--output-dir', directory],
            env=n.environment())
        path = directory / 'native.json'
        module.verify(path)
        native[name] = dict(path=path.relative_to(ROOT).as_posix(),
                            sha256=sha(path), command=command)
        save(out / ('stage-' + name + '.json'), native[name])
    nss.OUT = out / 'legacy-nss'
    nss.OUT.mkdir()
    evidence = dict(native=nss.native(args.zig), controls=nss.controls(args.zig),
                    records=nss.records.native(args.zig, nss.OUT / 'records'))
    save(nss.OUT / 'native.json', evidence)
    pipeline_args = argparse.Namespace(zig=args.zig, runtime_source=fixture.SDK / 'runtime.c')
    old_app = fixture.build_app(pipeline_args, out / 'legacy-pipeline')
    old_app['artifact'] = (out / 'legacy-pipeline/network').relative_to(ROOT).as_posix()
    save(out / 'legacy-pipeline.json', old_app)
    evidence['guests'] = [guest(args, nss.OUT / ('denied' if denied else 'allowed'), denied)
                          for denied in [False, True]]
    value = dict(schema=SCHEMA, status='milestone_passed', source=source, contracts=docs,
        historical_receipts=history, native_receipts=native, legacy_nss=evidence,
        legacy_pipeline_app=old_app, full_guest_boots=4, edns_guest_boots=0,
        new_public_connections=0, host_network_configuration_changes=False, dnssec_validated=False,
        scope='explicit EDNS native APIs plus original NSS Ring3 compatibility',
        pending=['EDNS guest wire', 'DNSSEC', 'interactive NSS', 'DHCP DNS publication',
                 'complete network subsystem and user NET'])
    validate(value, receipt)
    save(receipt, value)
    print('USER_EDNS_INTEGRATION_OK layers=4 legacy_nss_boots=4 edns_boots=0', flush=True)


def main():
    options = argparse.ArgumentParser(description=__doc__)
    mode = options.add_mutually_exclusive_group()
    mode.add_argument('--full', action='store_true')
    mode.add_argument('--verify-receipt', type=Path)
    options.add_argument('--receipt', type=Path, default=RECEIPT)
    options.add_argument('--output-dir', type=Path, default=ROOT / 'target/network-user-edns-full')
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    options.add_argument('--zig', type=Path, default=platform / 'zig-x86_64-windows-0.14.1/zig.exe')
    options.add_argument('--qemu', type=Path, default=platform / 'qemu-20260811/qemu-system-x86_64.exe')
    args = options.parse_args()
    receipt = (args.verify_receipt or args.receipt).resolve()
    if args.full:
        full(args, receipt, args.output_dir.resolve())
    else:
        validate(json.loads(receipt.read_text(encoding='utf-8')), receipt)
        print('USER_EDNS_RECEIPT_OK recorded_nss_boots=4 fresh_boots=0 sha256=' + sha(receipt), flush=True)


if __name__ == '__main__':
    main()
