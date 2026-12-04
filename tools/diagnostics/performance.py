"""Three paired boots per diagnostics mode using the unchanged Ring3 workload."""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import statistics
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'target/diagnostics'
MODES = {'disabled': ('diagnostics-disabled-control',), 'base': (),
         'heavy': ('diagnostics-heavy-control',)}
ORDER = [('disabled', 'base', 'heavy'), ('base', 'heavy', 'disabled'), ('heavy', 'disabled', 'base')]
MODE_CONTRACTS = {
    'disabled': {'recording_enabled_after_initialization': False, 'trace_enabled': False,
                 'profile_enabled': False, 'profile_irq_stride_per_cpu': None},
    'base': {'recording_enabled_after_initialization': True, 'trace_enabled': False,
             'profile_enabled': False, 'profile_irq_stride_per_cpu': None},
    'heavy': {'recording_enabled_after_initialization': True, 'trace_enabled': True,
              'profile_enabled': True, 'profile_irq_stride_per_cpu': 10},
}

def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools/diagnostics' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def guest_metrics(stdout):
    rows = [line for line in stdout.splitlines() if line.startswith('USER_ACCEPTANCE_OK ')]
    require(len(rows) == 1, 'Exactly one original guest acceptance summary is required')
    before, marker, after = rows[0].partition(' cpu-irqs=[')
    require(bool(marker), 'Per-CPU original IRQ counters missing')
    interrupts, marker, trailing = after.partition('] ')
    require(bool(marker), 'Per-CPU IRQ counters malformed')
    fields = before.split()[1:] + trailing.split()
    result = {key: int(value) for key, value in (field.split('=', 1) for field in fields)}
    require(set(result) == {'ticks', 'switches', 'faults', 'free', 'migrations'}, 'Guest summary fields changed')
    counters = [int(value.strip()) for value in interrupts.split(',')]
    require(len(counters) == 2, 'Exactly two CPU counters required')
    result.update(cpu0_irqs=counters[0], cpu1_irqs=counters[1])
    result['irq_total'] = result['cpu0_irqs'] + result['cpu1_irqs']
    return result

def summary(values):
    require(len(values) == 3, 'Each mode requires three independent boots')
    return {'n': 3, 'minimum': min(values), 'maximum': max(values),
            'mean': statistics.mean(values), 'median': statistics.median(values),
            'sample_stdev': statistics.stdev(values)}

def validate_design():
    expected = set(MODES)
    require(expected == {'disabled', 'base', 'heavy'}, 'exactly three diagnostic modes are required')
    require(set(MODE_CONTRACTS) == expected, 'every diagnostic mode needs an explicit control contract')
    require(len(ORDER) == 3 and all(len(order) == 3 and set(order) == expected for order in ORDER),
            'three randomized complete mode orders are required')
    require(MODES['disabled'] == ('diagnostics-disabled-control',) and MODES['base'] == () and
            MODES['heavy'] == ('diagnostics-heavy-control',), 'mode feature controls changed')

def validate_mode_identity(mode, identity):
    require(mode in MODES, 'unknown diagnostic mode')
    require(identity.get('features') == list(MODES[mode]), 'built image does not match its declared mode')
    source = identity.get('source')
    require(isinstance(source, dict) and re.fullmatch(r'[0-9a-f]{64}', source.get('sha256', '')) is not None,
            'built image source identity is missing or malformed')
    return {'mode': mode, 'features': identity['features'],
            'contract': MODE_CONTRACTS[mode],
            'evidence': 'source-hashed build feature identity; heavy mode boot also requires its trusted trace/profile initialization to succeed'}

def copy_file(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    require(hashlib.sha256(source.read_bytes()).digest() == hashlib.sha256(destination.read_bytes()).digest(),
            'Trial copy changed bytes')

def run(root_receipt, normal_name):
    validate_design()
    report = load('diagnostics_report', 'report.py')
    acceptance = load('diagnostics_acceptance', 'acceptance.py')
    root = json.loads(root_receipt.read_text(encoding='utf-8'))
    require(root.get('schema') == 'elara.diagnostics.root.v1', 'Root regression receipt required')
    require(len(root.get('results', [])) == 2 and all(r['exit_code'] == 0 for r in root['results']),
            'Root strict clippy and full library regression must finish first')
    baseline_path = OUT / 'baseline/receipt.json'
    baseline = json.loads(baseline_path.read_text(encoding='utf-8'))
    require(baseline.get('status') == 'passed', 'Read-only original-kernel footprint baseline required')
    normal = OUT / normal_name
    normal_identity = json.loads((normal / 'identity.json').read_text(encoding='utf-8'))
    source = acceptance.a.snapshot()
    require(normal_identity['source'] == source, 'Normal image must be rebuilt after source freeze')
    directory = OUT / 'performance' / ('paired-' + str(time.time_ns()))
    directory.mkdir(parents=True)
    builds = {}
    for mode, features in MODES.items():
        output = directory / ('build-' + mode)
        shutil.copytree(normal / 'users', output / 'users')
        name = output.relative_to(OUT).as_posix()
        acceptance.build(name, features, reuse_users=True)
        identity = json.loads((output / 'identity.json').read_text(encoding='utf-8'))
        require(identity['source'] == source, 'Source changed while building a mode')
        mode_identity = validate_mode_identity(mode, identity)
        fixture = output / 'app/x86_64-unknown-none/release/elara-user-fixture'
        require(report.row(fixture)['sha256'] == baseline['fixture']['sha256'], 'Baseline and mode fixture ELF differ')
        builds[mode] = {'name': name, 'output': output, 'identity': identity, 'fixture': fixture,
                        'mode_identity': mode_identity,
                        'footprint': report.footprint(output / 'kernel/x86_64-unknown-none/release/elara-user-kernel')}
    trials = []
    for pair, order in enumerate(ORDER, 1):
        for mode in order:
            build = builds[mode]
            output = directory / ('run-' + str(pair) + '-' + mode)
            output.mkdir()
            copy_file(build['output'] / 'kernel.bin', output / 'kernel.bin')
            copy_file(build['fixture'], output / 'app/x86_64-unknown-none/release/elara-user-fixture')
            shutil.copytree(build['output'] / 'users', output / 'users')
            identity = copy.deepcopy(build['identity'])
            identity['artifacts'] += [report.row(output / 'kernel.bin'),
                report.row(output / 'app/x86_64-unknown-none/release/elara-user-fixture')]
            identity['artifacts'] += [report.row(p) for p in sorted((output / 'users').iterdir()) if p.is_file()]
            report.save(output / 'identity.json', identity)
            result = acceptance.run(output.relative_to(OUT).as_posix(), commands=list(acceptance.a.UART_COMMANDS), expected=33)
            require(result['source'] == source and result['observed_source'] == source, 'Source changed during a measured boot')
            for scenario in acceptance.a.SCENARIOS:
                require(re.search(r'^PASS ' + re.escape(scenario) + r'$', result['stdout'], re.M),
                        'Original business scenario missing: ' + scenario)
            require(result['uart_commands'] == acceptance.a.UART_COMMANDS, 'Measured workload changed')
            result['expected_exit'] = 33
            trials.append({'pair': pair, 'mode': mode, 'mode_identity': build['mode_identity'],
                           'kernel_sha256': report.digest_file(build['output'] / 'kernel.bin'),
                           'fixture_sha256': report.digest_file(build['fixture']),
                           'guest': guest_metrics(result['stdout']), 'result': result})
    require(acceptance.a.snapshot() == source, 'Source changed before measured receipt')
    statistics_by_mode = {}
    for mode in MODES:
        selected = [t for t in trials if t['mode'] == mode]
        statistics_by_mode[mode] = {'host_seconds': summary([t['result']['seconds'] for t in selected])}
        for metric in selected[0]['guest']:
            statistics_by_mode[mode][metric] = summary([t['guest'][metric] for t in selected])
    pairs = []
    for pair in range(1, 4):
        rows = {t['mode']: t for t in trials if t['pair'] == pair}
        reference = rows['disabled']['result']['seconds']
        pairs.append({'pair': pair, 'order': list(ORDER[pair - 1]),
                      'base_host_ratio_to_disabled': rows['base']['result']['seconds'] / reference,
                      'heavy_host_ratio_to_disabled': rows['heavy']['result']['seconds'] / reference})
    original = {s['name']: s['bytes'] for s in baseline['footprint']['allocated_sections']}
    current = {s['name']: s['bytes'] for s in builds['base']['footprint']['allocated_sections']}
    delta = {name: current.get(name, 0) - original.get(name, 0) for name in sorted(original.keys() | current.keys())}
    artifacts = [report.row(root_receipt), report.row(baseline_path)]
    for build in builds.values():
        artifacts += [report.row(build['output'] / 'identity.json'), build['footprint']['elf'], report.row(build['output'] / 'kernel.bin')]
    artifacts += [report.row(p) for p in sorted(directory.glob('run-*/boot-*.json'))]
    receipt = {'schema': 'elara.diagnostics.performance.v1', 'source': source, 'status': 'passed',
               'experimental_design': {'mode_contracts': MODE_CONTRACTS,
                   'pair_orders': [list(o) for o in ORDER], 'boots_per_mode': 3,
                   'mode_identity_is_build_evidence_not_runtime_sample_count': True,
                   'identical_fixture_required': True},
               'workload': {'business_scenarios': acceptance.a.SCENARIOS, 'uart_commands': acceptance.a.UART_COMMANDS,
                            'diagnostic_cli_commands': [], 'boots_per_mode': 3, 'pair_orders': [list(o) for o in ORDER]},
               'trials': trials, 'summary': statistics_by_mode, 'pairs': pairs, 'artifacts': artifacts,
               'footprint': {'original': baseline['footprint'], 'final_base': builds['base']['footprint'],
                             'section_byte_delta': delta,
                             'allocated_memory_byte_delta': sum(delta.values())},
               'limitations': ['QEMU TCG host wall time is environmental evidence, not native hardware latency or a hard realtime guarantee',
                               'disabled recording is toggled off after diagnostics initialization and its boot event; diagnostic code and reserved buffers remain in the binary',
                               'guest tick, switch and IRQ counts describe the identical business workload; they are not hardware-cycle precision',
                               'allocated ELF section deltas compare the original revision to the final base kernel with the identical fixture ELF']}
    report.save(directory / 'receipt.json', receipt)
    print('DIAGNOSTICS_PERFORMANCE_RECEIPT', directory / 'receipt.json', flush=True)
    print('DIAGNOSTICS_PERFORMANCE_SUMMARY', json.dumps(statistics_by_mode, ensure_ascii=False), flush=True)
    return 0

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root-receipt', type=Path, required=True)
    parser.add_argument('--normal', default='normal-final')
    args = parser.parse_args()
    require(args.root_receipt.resolve().is_relative_to(OUT.resolve()), 'Root evidence must stay under target/diagnostics')
    require(re.fullmatch(r'[a-z0-9-]{1,64}', args.normal) is not None, 'invalid normal build name')
    try:
        return run(args.root_receipt, args.normal)
    except Exception as error:
        report = load('diagnostics_report_failure', 'report.py')
        path = OUT / 'performance' / ('incomplete-' + str(time.time_ns()) + '.json')
        report.save(path, {'schema': 'elara.diagnostics.performance.v1', 'source': report.source(),
                          'status': 'incomplete', 'error_type': type(error).__name__, 'error': str(error),
                          'unverified': ['Nine matched measured boots have not completed; inspect preserved build and boot receipts']})
        print('DIAGNOSTICS_PERFORMANCE_INCOMPLETE', path, flush=True)
        raise

if __name__ == '__main__':
    raise SystemExit(main())
