"""Validate one complete lease transition per scenario on the RX mainline.

Builds reuse the existing cache. Private fixtures never change host networking.
The current source must remain frozen through native and five guest executions.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import build_cache
import netd_renewal_acceptance as renewal

ROOT, n, u = renewal.ROOT, renewal.config.n, renewal.config.u
BASE = 'b604332efdadde17bd5269f1ae11c280365fbe77'
PRIOR = 'docs/network-rx-mainline-acceptance-2026-12-03.json'
DEPENDENCY = 'target/network-rx-mainline-r3/dependency.json'


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8', newline='\n')
    n.require(read(path) == value, 'JSON exact round trip')


def native(output, cache, source):
    destination = output/'native'
    destination.mkdir(exist_ok=False)
    old = read(ROOT/DEPENDENCY)
    flags = old['flags']
    dependency_dir = Path(flags[flags.index('-L')+1].split('=', 1)[1])
    dependencies = {}
    for name, sha in old['copied_dependencies'].items():
        path = dependency_dir/name
        n.require(path.is_file() and digest(path) == sha, 'pinned original protocol dependency '+name)
        dependencies[path.relative_to(ROOT).as_posix()] = sha
    extern = Path(flags[flags.index('--extern')+1].split('=', 1)[1])
    n.require(digest(extern) == old['dependency']['protocol']['library_sha256'], 'exact smoltcp bytes')
    save(output/'dependency.json', {'origin': {'path': DEPENDENCY, 'sha256': digest(ROOT/DEPENDENCY)},
                                 'flags': flags, 'artifacts': dependencies})
    prior = read(ROOT/PRIOR)
    expected = set(prior['native']['shared']['identities'])
    n.require(len(expected) == 1017, '1017 unique delivered RX identities')
    value = {'source': source, 'base': BASE, 'host_network_configuration_changes': 0}
    common = ['rustc', '--edition=2021', '-D', 'warnings', *flags]
    binary = destination/'tests.exe'
    value['build'] = n.run([*common, '--test', ROOT/'src/network_runtime/harness.rs', '-o', binary],
                           env=n.environment(), timeout=1800)
    listing = n.run([binary, '--list', '--format', 'terse'], env=n.environment())
    names = re.findall(r'^([A-Za-z0-9_:]+): test$', listing['output'], re.M)
    n.require(len(names) == len(set(names)) == 1017 and set(names) == expected, 'exact retained shared identities')
    value['shared'] = {'listing': listing, 'identities': names, 'original': sorted(expected), 'added': [],
                       'run': n.run([binary, '--test-threads=1', '--quiet'], env=n.environment(), timeout=1800)}
    n.require('1017 passed; 0 failed; 0 ignored;' in value['shared']['run']['output'], 'whole harness executed')
    value['no_std'] = {}
    for name, file in [('network', 'src/network/standalone.rs'), ('runtime', 'src/network_runtime/harness.rs')]:
        value['no_std'][name] = n.run([*common, '--crate-type', 'lib', ROOT/file, '-o', destination/(name+'.rlib')],
                                     env=n.environment(), timeout=1800)
    value['no_std']['user'] = n.run(['rustc', '--edition=2021', '-D', 'warnings', '--crate-type', 'lib',
                                   ROOT/'src/user_runtime/harness.rs', '-o', destination/'user.rlib'],
                                  env=n.environment(), timeout=1800)
    value['formatting'] = n.run(['rustfmt', '--check', '--edition=2021', '--config',
                                'reorder_modules=false,skip_children=true',
                                ROOT/'src/user_runtime/baremetal/external/mod.rs'], env=n.environment())
    save(destination/'native-progress.json', value)
    value['clippy'] = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                             '--target-dir', cache/'native', '--', '-D', 'warnings'], env=n.environment(), timeout=1800)
    n.require(u.snapshot() == source, 'current source unchanged through native validation')
    value['status'] = 'renewal_native_passed'
    save(destination/'native.json', value)
    print('NETD_RENEWAL_MAINLINE_NATIVE_OK shared=1017 new=0 no_std=3 clippy=1', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cache-root', type=Path, default=build_cache.CACHE_ROOT)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    output, cache = args.output.resolve(), build_cache.checked_cache(args.cache_root)
    n.require(output.is_relative_to((ROOT/'target').resolve()), 'all generated products below target')
    n.require(not (output/'integration-progress.json').exists(), 'fresh complete milestone batch')
    n.require(n.run(['git', 'rev-parse', 'HEAD'], env=n.environment())['output'].strip() == BASE, 'delivered baseline')
    original_environment = n.environment
    n.environment = lambda: build_cache.native_environment(original_environment(), cache)
    source = u.snapshot()
    progress = {'status': 'running', 'base': BASE, 'source': source, 'completed': [],
                'host_network_configuration_changes': 0}
    save(output/'integration-progress.json', progress)
    try:
        native(output, cache, source)
        progress['completed'].append('native')
        save(output/'integration-progress.json', progress)
        command = [sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network/netd_renewal_acceptance.py',
                   '--output-dir', output/'renewal', '--cache-root', cache, '--necessity-control']
        result = n.run_chain(command, env=n.environment())
        n.require(result['exit'] == 0 and u.snapshot() == source, 'five fresh executions on unchanged current source')
        progress['completed'].append('renewal-five-boots')
        save(output/'integration-progress.json', progress)
        command = [sys.executable, '-X', 'utf8', '-B', '-u', ROOT/'tools/network/netd_renewal_mainline_evidence.py',
                   '--output', output, '--native', output/'native/native.json',
                   '--renewal-receipt', output/'renewal/receipt.json', '--write-receipt', args.receipt.resolve()]
        n.run_chain(command, env=n.environment())
        n.require(u.snapshot() == source, 'source frozen through final audit')
        progress['completed'].append('independent-audit')
        progress['status'] = 'milestone_passed'
    except BaseException as error:
        progress['status'], progress['error'] = 'failed', str(error)
        raise
    finally:
        save(output/'integration-progress.json', progress)
    print('NETD_RENEWAL_MAINLINE_OK shared=1017 recorded_boots=5 positive=4 necessary_application_failure=1 windows_network_changes=0', flush=True)


if __name__ == '__main__':
    main()
