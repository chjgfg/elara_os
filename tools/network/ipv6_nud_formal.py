"""Frozen original-cache NUD increment: native controls, real NIC and default regression."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import argparse
import json
import shutil
import subprocess
import sys
import tarfile
import zlib
sys.dont_write_bytecode = True
import manual_config_foundation_acceptance as base

ROOT, save, digest, execute = base.ROOT, base.save, base.digest, base.execute
ROSTER = 'tools/network/ipv6_nud_tests.json'
BASELINE = 'dceffa67d0698e962ea020439d87322068aca9b7'
CONTRACT = 'docs/network-ipv6-nud-contract.md'
RECEIPT = 'docs/network-ipv6-nud-acceptance-2026-12-30.json'
STEPS = {'native', 'controls0', 'controls1', 'controls2', 'guest', 'regressions', 'default'}
TRACKED = {
    'tools/network/manual_config_default_smoke.py',
    'docs/network.md', 'docs/network-resume.md', CONTRACT, RECEIPT,
    'src/network/engine.rs', 'src/network/engine/ipv6_addressing/data_tests.rs',
    'src/network/engine/ipv6_nd/mod.rs', 'src/network/engine/ipv6_ra/mod.rs',
    'src/network/engine/ipv6_ra/tests.rs', 'src/network/ipv6/mod.rs',
    'src/network/ipv6/nd/mod.rs', 'src/network/ipv6/nd/tests.rs',
    'src/network/ipv6/ra/mod.rs', 'src/network/mod.rs', 'src/network/types.rs',
    'src/network_runtime/sockets/mod.rs', 'src/network_runtime/sockets/tests.rs',
    'src/user_runtime/baremetal/Cargo.toml', 'src/user_runtime/baremetal/external/mod.rs',
    'src/user_runtime/baremetal/main.rs', 'src/user_runtime/baremetal/platform_entropy.rs',
}
PREFIXES = ('src/network/engine/ipv6_nud/', 'src/network/ipv6/nud/',
            'src/network_runtime/sockets/nud_entropy/', 'src/network_runtime/sockets/udp6/nud_tests/',
            'src/user_runtime/baremetal/external/nud/', 'tools/network/ipv6_nud_')


def inputs(contract=CONTRACT, receipt=RECEIPT):
    result = base.inputs()
    result.pop(receipt, None)
    result[contract] = dict(bytes=(ROOT/contract).stat().st_size, sha256=digest(ROOT/contract))
    return dict(sorted(result.items()))


def ownership(tracked=TRACKED, prefixes=PREFIXES):
    protected = json.loads((ROOT/'target/network-manual-apply/lease-block-formal-r1/ownership.json').read_bytes())['protected']
    assert len(protected) == 47
    assert all(digest(ROOT/n) == h for n, h in protected.items())
    changed = set(subprocess.check_output(['git', 'ls-files', '-m', '-o', '--exclude-standard'], cwd=ROOT, text=True).splitlines())
    owned = []
    for name in sorted(changed):
        if name in protected: continue
        assert name in tracked or name.startswith(prefixes), 'unclassified change '+name
        assert (ROOT/name).is_file(); owned.append(name)
    return dict(files=owned, protected=protected)


def expected():
    return dict(schema='elara.ipv6-nud-results.v1', status='results_passed', baseline=BASELINE,
                shared_tests=1481, no_std=4, business_controls=20, worker_source_conditions=3,
                nud_boots=2, regression_boots=6, default_boots=1, total_boots=9,
                public_connections=0, windows_configuration_changes=0,
                complete_ipv6=False, complete_nud=False, default_nud_enabled=False, complete_network_plan=False)


def toolchain():
    import netd_supervision_acceptance as original
    result = {}
    for name, command in [('rustc', [shutil.which('rustc'), '-Vv']),
                          ('cargo', [shutil.which('cargo'), '-V']),
                          ('qemu', [str(original.QEMU), '--version']),
                          ('zig', [str(original.ZIG), 'version'])]:
        path = Path(command[0]); assert path.is_file()
        value = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True)
        actual = path.resolve()
        if name in ('rustc', 'cargo') and actual.name.lower() == 'rustup.exe':
            actual = Path(subprocess.check_output([str(actual), 'which', name], cwd=ROOT).decode('utf-8').strip())
            assert actual.is_file()
        result[name] = dict(command=command, path=str(actual.resolve()), sha256=digest(actual),
                            launcher_path=str(path), launcher_sha256=digest(path),
                            version=value.stdout.decode('utf-8'))
    return result


def roster(frozen):
    return json.loads(frozen[ROSTER])['identities']


def worker(kind, out, *, spec=sys.modules[__name__]):
    if kind == 'native':
        import tls_provider_acceptance as native
        scope = json.loads((out/'ownership.json').read_bytes())
        native.native(out/'native', expected_tests=spec.expected()['shared_tests'],
                      extra_rust=[n for n in scope['files'] if n.endswith('.rs')])
        report = json.loads((out/'native/native.json').read_bytes())
        assert report['identities'] == spec.roster({ROSTER: (ROOT/ROSTER).read_bytes()}), 'exact shared test roster'
        dep = report['dependency']
        shutil.copyfile(ROOT/dep['path'], out/'native/libsmoltcp.rlib')
        assert digest(out/'native/libsmoltcp.rlib') == dep['sha256']
        if 'query6' in spec.STEPS:
            subprocess.run([sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network/config_acceptance.py',
                            '--native-only', '--out-dir', out/'sdk', '--zig', toolchain()['zig']['path']],
                           cwd=ROOT, check=True)
        if 'managed6' in spec.STEPS:
            subprocess.run([sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network/ipv6_managed_native.py',
                            '--out-dir', out/'managed-native'], cwd=ROOT, check=True)
    elif kind in ('managed6', 'denied6'):
        import ipv6_managed_guest as managed
        managed.run(out/kind, denied=kind == 'denied6')
    elif kind.startswith('controls'):
        import ipv6_nud_controls as controls
        dep = json.loads((out/'native/native.json').read_bytes())['dependency']
        library = ROOT/dep['path']; assert digest(library) == dep['sha256']
        controls.run(out/'controls', library, part=int(kind.removeprefix('controls')), roster=getattr(spec, 'CASES', controls.CASES))
    elif kind in ('guest', 'learning', 'router', 'slaac', 'query6'):
        import ipv6_nud_guest as guest
        prefix = kind == 'slaac' and getattr(spec, 'PREFIX_RECOVERY', False)
        guest.run(out/kind, learning=kind == 'learning', router=kind == 'router',
                  slaac=kind == 'slaac' and not prefix, prefix=prefix, query6=kind == 'query6')
    elif kind == 'regressions':
        import netd_supervision_acceptance as regression
        regression.regressions(out/'regressions')
    elif kind == 'default':
        import default_boot as boot
        import manual_config_default_smoke as smoke
        boot.run(out/'default-image', build_only=True)
        smoke.run(out/'default-image', out/'default-smoke')
        manifest = json.loads((out/'default-image/image.json').read_bytes())
        disk = out/'default-image'/manifest['disk']
        compressed = zlib.compress(disk.read_bytes(), 9)
        assert zlib.decompress(compressed) == disk.read_bytes()
        (out/'default-image/disk.raw.zlib').write_bytes(compressed)
    else:
        raise ValueError(kind)


def products(out):
    suffixes = {'.json', '.log', '.rs', '.gz', '.zlib', '.bin', '.elf', '.rlib', '.so'}
    return [p for p in sorted(out.rglob('*')) if p.is_file()
            and 'compiler-temp' not in p.relative_to(out).parts
            and (p.suffix in suffixes or 'users' in p.relative_to(out).parts)]


def prepare(out, *, spec=sys.modules[__name__]):
    out = out.resolve()
    assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() == spec.BASELINE
    scope, frozen, versions = spec.ownership(), spec.inputs(), toolchain()
    out.mkdir(); save(out/'ownership.json', scope); save(out/'inputs.json', frozen)
    save(out/'toolchain.json', versions)
    with tarfile.open(out/'frozen-inputs.tar.gz', 'x:gz') as archive:
        for name in frozen: archive.add(ROOT/name, arcname=name, recursive=False)
    state = spec.expected(); state['status'] = 'running'; save(out/'formal.json', state)
    print('NUD_FREEZE_READY inputs='+str(len(frozen))+' owned='+str(len(scope['files']))+' protected=47', flush=True)


def finalize(out, *, spec=sys.modules[__name__]):
    out = out.resolve()
    assert json.loads((out/'formal.json').read_bytes())['status'] == 'running'
    frozen = json.loads((out/'inputs.json').read_bytes())
    versions = json.loads((out/'toolchain.json').read_bytes())
    scope = json.loads((out/'ownership.json').read_bytes())
    for name in spec.STEPS:
        row = json.loads((out/(name+'-execution.json')).read_bytes())
        assert row['name'] == name and row['exit_code'] == 0
        assert row['log_sha256'] == digest(out/row['log'])
    assert frozen == spec.inputs(), 'frozen input drift'
    assert versions == toolchain(), 'toolchain identity drift'
    assert all(digest(ROOT/n) == h for n, h in scope['protected'].items())
    result = spec.expected()
    save(out/'formal.json', result)
    save(out/'evidence-members.json', {p.relative_to(out).as_posix(): dict(bytes=p.stat().st_size, sha256=digest(p))
                                      for p in products(out)})
    print('NUD_FORMAL_RESULTS_OK shared={shared_tests} controls={business_controls} boots={total_boots} full_ipv6=false'.format(**result), flush=True)


def run_step(kind, out, *, spec=sys.modules[__name__]):
    out = out.resolve()
    assert json.loads((out/'formal.json').read_bytes())['status'] == 'running'
    assert json.loads((out/'inputs.json').read_bytes()) == spec.inputs(), 'frozen input drift before step'
    assert json.loads((out/'toolchain.json').read_bytes()) == toolchain(), 'toolchain drift before step'
    execute(out, kind, [sys.executable, '-X', 'utf8', '-B', '-u', Path(spec.__file__).resolve(),
                        '--out-dir', out, '--worker', kind])
    assert json.loads((out/'inputs.json').read_bytes()) == spec.inputs(), 'frozen input drift after step'


def run(out):
    prepare(out); out = out.resolve()
    state = expected(); state['status'] = 'running'
    py = [sys.executable, '-X', 'utf8', '-B', '-u', Path(__file__).resolve(), '--out-dir', out, '--worker']
    try:
        execute(out, 'native', py+['native'])
        def control_lane():
            return [execute(out, name, py+[name]) for name in ['controls0', 'controls1', 'controls2']]
        def guest_lane():
            return [execute(out, name, py+[name]) for name in ['guest', 'regressions', 'default']]
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(control_lane), pool.submit(guest_lane)]
            for job in jobs: job.result()
        finalize(out)
    except BaseException as error:
        state.update(status='failed', error=repr(error)); save(out/'formal.json', state); raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--out-dir', type=Path, required=True)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--worker', choices=sorted(STEPS))
    action.add_argument('--prepare', action='store_true')
    action.add_argument('--finalize', action='store_true')
    action.add_argument('--step', choices=sorted(STEPS)); args = parser.parse_args()
    if args.worker: worker(args.worker, args.out_dir.resolve())
    elif args.prepare: prepare(args.out_dir)
    elif args.finalize: finalize(args.out_dir)
    elif args.step: run_step(args.step, args.out_dir)
    else: run(args.out_dir)
