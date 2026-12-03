"""Replay and export complete saved lease-lifetime evidence without starting VMs."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile
sys.dont_write_bytecode = True
import netd_renewal_acceptance as acceptance
import netd_renewal_control as control
import netd_renewal_wire as wire

ROOT, require, sha = acceptance.ROOT, acceptance.require, acceptance.sha


def artifact(reference):
    path = acceptance.config.artifact(reference['path'])
    require(sha(path) == reference['sha256'], 'actual saved artifact hash: ' + reference['path'])
    return path


def source_guard(source):
    require(set(source) == {'sha256', 'files', 'entries'}, 'exact original unified IRQ source inventory schema')
    entries = source['entries']
    require(type(source['files']) is int and len(entries) == source['files'], 'complete original frozen source inventory')
    encoded = json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()
    require(hashlib.sha256(encoded).hexdigest() == source['sha256'], 'original unified IRQ source inventory digest')


def raw_guard(value):
    path = artifact(value['raw_observation'])
    raw = json.loads(path.read_text(encoding='utf-8'))
    acceptance.config.observation_guard(raw, value['run'], value['identity'])
    return acceptance.config.observation_controls(raw, value['run'], value['identity'])


def volume_guard(value, apps):
    volume = value['volume']; disk = acceptance.config.artifact(volume['disk'])
    with disk.open('rb') as stream:
        stream.seek(1024*1024); data = stream.read(volume['bytes'])
    require(hashlib.sha256(data).hexdigest() == volume['sha256'], 'actual executed boot archive hash')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
        members = archive.getmembers()
        require(len(members) == len({x.name for x in members}), 'no duplicate or shadowed executed archive members')
        for name, app in apps.items():
            matches = [x for x in members if x.name == 'bin/'+name]
            require(len(matches) == 1 and archive.extractfile(matches[0]).read() == acceptance.config.artifact(app['path']).read_bytes(), 'actual boot volume contains audited '+name)
    return disk


def replay(receipt_path):
    receipt = json.loads(receipt_path.read_text(encoding='utf-8'))
    require(receipt['schema'] == 'elara.netd-renewal-acceptance.v1' and receipt['status'] == 'milestone_passed', 'exact lifetime milestone schema')
    source_guard(receipt['source'])
    require(receipt['guest_boots'] == 5 and [g['scenario'] for g in receipt['groups']] == list(acceptance.SCENARIOS), 'four distinct lifetimes and one real necessity control')
    for name in ('old_tcp_retirement_verified', 'new_tcp_recovery_verified', 'independent_supervision_verified',
                 'lease_persistence_verified', 'file_nss_publication_verified', 'host_network_configuration_changes'):
        require(receipt[name] is False, 'scope boundary preserved: '+name)
    require(receipt['public_network_connections'] == 0, 'fixture DNS never claimed as public reachability')
    binary = artifact(receipt['build']['artifact'])
    require(receipt['build']['source'] == receipt['source'] and receipt['build']['features'] == ['network-netd-renewal-probe'], 'same frozen original kernel feature')
    files = {receipt_path.resolve(), binary}
    output_native = receipt['output_native']
    require(output_native['build']['exit'] == 0 and output_native['run']['exit'] == 0
            and 'NETD_RENEWAL_OUTPUT_NATIVE_OK checks=646 ' in output_native['run']['output'],
            'actual probe output handling passed all saved native assertions')
    require([value['name'] for value in output_native['controls']] == ['partial-offset', 'original-deadline', 'zero-write']
            and all(value['build']['exit'] == 0 and value['run']['exit'] == 1
                    and 'OUTPUT_ASSERT line=' in value['run']['output'] for value in output_native['controls']),
            'all output controls compiled and failed actual semantic assertions')
    files.update(artifact(value) for value in output_native['artifacts'])
    for name, app in receipt['apps'].items():
        path = acceptance.config.artifact(app['path'])
        require(acceptance.config.elf.elf_audit(path.read_bytes()) == app['audit'], 'actual original audited ELF '+name)
        files.add(path)
    wire_count = raw_count = 0
    for group in receipt['groups']:
        path = artifact(group['observation']); files.add(path)
        value = json.loads(path.read_text(encoding='utf-8'))
        require(value['source'] == receipt['source'] and value['build'] == receipt['build'] and value['apps'] == receipt['apps'], 'source, kernel and actual application identities agree')
        require(not value['fixture_errors'] and value['scenario'] == group['scenario'], 'exact successful private wire observation')
        require(value['identity'] == dict(scenario=value['scenario'], source_sha256=receipt['source']['sha256'], kernel_sha256=sha(binary)), 'actual executed kernel identity')
        raw_controls = raw_guard(value); files.add(artifact(value['raw_observation']))
        historical = Path(receipt['execution_root']) / receipt['build']['artifact']['path']
        acceptance.command_guard(value['run']['command'][:-2], historical, Path(value['run']['command'][0]), value['port'])
        require(value['run']['uart_commands'] == acceptance.commands(value['scenario']) + receipt['original_uart_commands'], 'exact original Shell commands including lifetime probe')
        basic = acceptance.basic(value['run'], value['scenario'], value['backend_events'])
        verified = wire.verify(value['run']['stdout'], value['scenario'], value['backend_events'])
        controls = wire.controls(value['run']['stdout'], value['scenario'], value['backend_events'])
        require(all(group[k] == basic[k] for k in basic) and group['wire'] == verified and group['wire_controls'] == controls and group['observation_controls'] == raw_controls, 'independently recomputed actual evidence and all controls')
        wire_count += len(controls); raw_count += len(raw_controls)
        files.add(volume_guard(value, receipt['apps']))
    negative_path = artifact(receipt['necessity']); files.add(negative_path)
    negative = json.loads(negative_path.read_text(encoding='utf-8'))
    require(negative['source'] == receipt['source'], 'same frozen production source in missing-Poll control')
    historical_disk = Path(receipt['execution_root']) / negative['volume']['disk']
    acceptance.command_guard(negative['run']['command'][:-2], historical,
                             Path(negative['run']['command'][0]), negative['port'], historical_disk)
    require(negative['run']['uart_commands'] == acceptance.commands('t1') + receipt['original_uart_commands'],
            'exact same Shell command sequence for isolated missing-Poll control')
    raw_guard(negative); files.add(artifact(negative['raw_observation']))
    candidate = artifact(negative['candidate']); files.add(candidate)
    require(candidate.read_text(encoding='utf-8') == negative['candidate']['text'], 'exact isolated actual netd variant')
    original = negative['candidate']['original']; expected = receipt['source']['entries'][original]
    require(expected == negative['candidate']['original_sha256'], 'variant traces to actual original policy')
    original_text = (ROOT / original).read_text(encoding='utf-8')
    require(negative['candidate']['text'] == original_text.replace('state->action=EL_DHCP_POLL;', 'state->action=state->mode==NETD_BOUND?EL_DHCP_STATUS:EL_DHCP_POLL;'), 'only actual Bound polling gate omitted')
    control_elf = acceptance.config.artifact(negative['elf']['path']); files.add(control_elf)
    require(acceptance.config.elf.elf_audit(control_elf.read_bytes()) == negative['elf']['audit'], 'actual control ELF unchanged loader gate')
    control_disk = volume_guard(negative, dict(netd=dict(path=negative['elf']['path']), net_renewal=receipt['apps']['net_renewal']))
    files.add(control_disk)
    normal_disk = acceptance.config.artifact(value['volume']['disk'])
    archives = []
    for disk in (normal_disk, control_disk):
        with disk.open('rb') as stream:
            stream.seek(1024*1024); data = stream.read(1024*1024)
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as archive:
            archives.append({member.name: (member.mode, member.type,
                             None if member.name == 'bin/netd' else archive.extractfile(member).read())
                             for member in archive.getmembers()})
    require(archives[0] == archives[1], 'necessity image changes only the actual netd ELF')
    control.verify(negative, acceptance)
    print('NETD_RENEWAL_REPLAY_OK boots=5 wire_controls='+str(wire_count)+' raw_controls='+str(raw_count), flush=True)
    return receipt, files


def export(receipt_path, destination, import_dir):
    receipt, files = replay(receipt_path)
    files.update(ROOT / name for name in receipt['source']['entries'])
    files.update(p for dirname in ('src', 'tools', 'tests') for p in (ROOT / dirname).rglob('*.md'))
    files.add(ROOT / 'docs/network-shell-acceptance-2026-12-02.json')
    for name in ('docs/network.md', 'docs/network-resume.md', 'docs/network-netd-renewal-2026-12-03.json', 'AGENTS.md'):
        path = ROOT / name
        if path.is_file(): files.add(path)
    for name, digest in receipt['source']['entries'].items():
        path = ROOT / name
        require(path.is_file() and sha(path) == digest, 'source archive matches frozen evidence '+name)
    manifest = {p.relative_to(ROOT).as_posix(): dict(bytes=p.stat().st_size, sha256=sha(p)) for p in sorted(files)}
    require(destination.is_relative_to(ROOT / 'target') and not destination.exists(), 'new local export under target')
    with zipfile.ZipFile(destination, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(files): archive.write(path, path.relative_to(ROOT).as_posix())
        archive.writestr('evidence-bundle.json', json.dumps(dict(schema='elara.netd-renewal-bundle.v1', receipt=receipt_path.relative_to(ROOT).as_posix(), files=manifest), ensure_ascii=False, indent=2))
    with zipfile.ZipFile(destination) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)) == len(files)+1, 'unique complete reimport inventory')
        for name, value in manifest.items():
            data = archive.read(name)
            require(len(data) == value['bytes'] and hashlib.sha256(data).hexdigest() == value['sha256'], 'export roundtrip '+name)
        if import_dir:
            require(import_dir.is_relative_to(ROOT / 'target') and not import_dir.exists(), 'new bounded local import directory')
            for name in names:
                require((import_dir / name).resolve().is_relative_to(import_dir), 'no archive traversal')
            archive.extractall(import_dir)
    if import_dir:
        subprocess.run([sys.executable, '-X', 'utf8', '-B', '-u', str(import_dir / 'tools/network/netd_renewal_evidence.py'),
                        '--receipt', str(import_dir / receipt_path.relative_to(ROOT))], check=True, cwd=import_dir)
    print('NETD_RENEWAL_EXPORT_OK files='+str(len(files))+' bytes='+str(destination.stat().st_size)+' reimport='+str(bool(import_dir)), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, required=True)
    parser.add_argument('--export', type=Path)
    parser.add_argument('--import-dir', type=Path)
    args = parser.parse_args()
    receipt = args.receipt.resolve()
    if args.export:
        export(receipt, args.export.resolve(), args.import_dir.resolve() if args.import_dir else None)
    else:
        replay(receipt)


if __name__ == '__main__':
    main()
