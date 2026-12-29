"""Compare the committed and working IPv4 DHCP test without a stack override.

Sources are expanded in memory by the existing retirement-control inliner.
Only compiler products and the reproducible diagnostic receipt go under target.
This probe is not a manual-configuration or Ring3 acceptance test.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

import tcp_retirement_acceptance as retirement

ROOT = retirement.ROOT
TEST = 'network::dhcp::tests::dhcp_exchange_applies_address_route_and_real_udp'
BASELINE = '8fc0e980f23ef7286d7c58c47a8f7887d72e78ec'


def run(out: Path):
    out = out.resolve()
    if not out.is_relative_to(ROOT / 'target') or out.exists():
        raise ValueError('use a new diagnostic directory under target')
    previous = json.loads((ROOT / 'target/network-dhcp-policy/formal-r1/native/native.json')
                          .read_text(encoding='utf-8'))['dependency']
    library = ROOT / previous['path']
    if hashlib.sha256(library.read_bytes()).hexdigest() != previous['sha256']:
        raise ValueError('original protocol library hash mismatch')
    out.mkdir(parents=True)
    env = os.environ.copy()
    env.pop('RUST_MIN_STACK', None)
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    tree = retirement.sources()
    archive = subprocess.check_output(
        ['git', 'archive', '--format=tar', BASELINE, 'src/network'], cwd=ROOT)
    committed = {name: text for name, text in tree.items() if not name.startswith('src/network/')}
    with tarfile.open(fileobj=io.BytesIO(archive)) as stored:
        for member in stored.getmembers():
            if member.isfile() and member.name.endswith('.rs'):
                committed[member.name] = stored.extractfile(member).read().decode('utf-8').replace('\r\n', '\n')
    unboxed = dict(tree)
    fixture = unboxed['src/network/dhcp/tests.rs']
    if fixture.count('Box<Network>') != 4 or fixture.count('Box::new(Network::new().unwrap())') != 1:
        raise ValueError('expected four fixture owner signatures and one allocation')
    fixture = fixture.replace('Box<Network>', 'Network')
    fixture = fixture.replace('Box::new(Network::new().unwrap())', 'Network::new().unwrap()')
    fixture = fixture.replace('boxed::Box, ', '')
    unboxed['src/network/dhcp/tests.rs'] = fixture
    original_harness = retirement.HARNESS
    results = {}
    try:
        retirement.HARNESS = 'src/network/mod.rs'
        for label, sources in [('committed', committed), ('working', tree),
                               ('without-heap-owner', unboxed)]:
            source = 'pub mod network {\n' + retirement.inline(sources, focused=False) + '\n}\n'
            source_bytes = source.encode('utf-8')
            (out / (label + '-source.rs')).write_bytes(source_bytes)
            binary = out / (label + '.exe')
            command = ['rustc', '--edition=2021', '--test', '-C', 'debuginfo=2',
                       '--crate-name', 'manual_stack_probe', '--extern', 'smoltcp=' + str(library),
                       '-L', 'dependency=' + str(library.parent), '-', '-o', str(binary)]
            print('STACK_PROBE_BUILD', label, flush=True)
            build = subprocess.run(command, input=source_bytes, cwd=ROOT, env=env, check=False, timeout=300)
            if build.returncode:
                raise RuntimeError('diagnostic compilation failed: ' + label)
            print('STACK_PROBE_RUN', label, 'RUST_MIN_STACK=unset', flush=True)
            tested = subprocess.run([str(binary), TEST, '--exact', '--nocapture', '--test-threads=1'],
                                    cwd=ROOT, env=env, text=True, capture_output=True, check=False, timeout=30)
            print(tested.stdout, end='', flush=True)
            print(tested.stderr, end='', flush=True)
            results[label] = dict(exit_code=tested.returncode, stdout=tested.stdout,
                                  stderr=tested.stderr, command=command,
                                  source_sha256=hashlib.sha256(source_bytes).hexdigest(),
                                  binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    finally:
        retirement.HARNESS = original_harness
    overflow = lambda name: (results[name]['exit_code'] != 0
                             and 'has overflowed its stack' in results[name]['stderr'])
    proven = (overflow('committed') and overflow('without-heap-owner')
              and results['working']['exit_code'] == 0
              and 'test result: ok. 1 passed;' in results['working']['stdout'])
    receipt = dict(schema='elara.manual-config-stack-probe.v1', head=head, baseline=BASELINE,
                   fixture_heap_necessity_proven=proven,
                   rust_min_stack=None, test=TEST, results=results, formal_acceptance=False)
    path = out / 'probe.json'
    path.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    if json.loads(path.read_text(encoding='utf-8')) != receipt:
        raise AssertionError('diagnostic JSON roundtrip')
    print('STACK_PROBE_RESULT', {key: value['exit_code'] for key, value in results.items()}, flush=True)
    if not proven:
        raise AssertionError('expected baseline/heap-removal overflow and working success')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    run(parser.parse_args().out_dir)
