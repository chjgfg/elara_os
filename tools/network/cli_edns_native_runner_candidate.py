"""Fresh native orchestration; candidate code never starts it implicitly.

Rust identities are derived from the newly committed NSS receipt. Original
NSS and CLI native suites retain separate real commands and source hashes.
"""
from __future__ import annotations

import importlib
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'src/user_runtime/sdk/net/net.h').is_file())
sys.path.insert(0, str(ROOT / 'tools/network'))
import build_cache
import cli_dns_entropy_mainline as historical
import nss_edns_mainline as nss

SCHEMA = 'elara.fixed-cli-edns-native.v1'
require, ref = nss.require, nss.ref
CLI_SUITES = ('bridge', 'fixed-boundary', 'fixed-chain', 'fixed-udp-only',
    'selected-sdk', 'legacy-nss', 'edns-nss', 'http11-chain', 'http11-sdk',
    'http-worker', 'legacy-sdk', 'entropy-fixed-chain',
    'entropy-selected-sdk', 'entropy-sdk')
CLI_CONTROLS = (
    'public-stderr-rejects-invalid-before-effects', 'selector-65-byte-bound',
    'helper-target-before-dns', 'final-dns-absolute-deadline',
    'dhcp-errors-never-fallback-or-success', 'http-exec-permission-diagnostic',
    'dhcp-http-worker-image', 'sdk-dhcp-loader-rejects-fixed-before-sources',
    'rootdot-parser-accepts-root', 'rootdot-helper-accepts-root',
    'rootdot-worker-accepts-root', 'rootdot-parser-preserves-raw',
    'rootdot-parser-final-label', 'rootdot-helper-dns-validation',
    'rootdot-worker-inner-label', 'rootdot254-parser-capacity',
    'rootdot254-helper-capacity', 'rootdot254-worker-capacity',
    'rootdot254-nss-semantic-capacity', 'rootdot254-sdk-capacity',
    'rootdot254-parser-normalized-limit', 'rootdot254-worker-normalized-limit',
    'rootdot254-sdk-normalized-limit', 'rootdot254-sdk-label-validation',
    'rootdot254-nss-raw-scan-capacity', 'entropy-fixed-stops-on-seed-error',
    'entropy-fixed-exact-raw-success', 'entropy-fixed-quality-validation',
    'entropy-fixed-retry-sleeps', 'entropy-fixed-completion-deadline',
    'entropy-dhcp-completion-deadline', 'entropy-dhcp-error-provenance',
    'entropy-dhcp-seed-before-ticket',
    'entropy-dhcp-source-order-before-seed',
)


def adapter():
    """Load only the separately reviewed installed CLI API adapter."""
    value = importlib.import_module('cli_edns_native_candidate')
    require(Path(value.__file__).resolve() ==
            ROOT / 'tools/network/cli_edns_native_candidate.py',
            'installed-reviewed-CLI-native-adapter-required')
    return value


def specs():
    """Require old rosters in order; permit named new controls afterward."""
    value = adapter()
    suites, controls = value.c_sources(), value.mechanism_cases()
    names = [name for name, _, _ in suites]
    cases = [case['name'] for case, _ in controls]
    require(tuple(names[:len(CLI_SUITES)]) == CLI_SUITES and
            len(names) == len(set(names)), 'all-original-fourteen-CLI-suites')
    require(tuple(cases[:len(CLI_CONTROLS)]) == CLI_CONTROLS and
            len(cases) == len(set(cases)), 'all-original-thirty-four-controls')
    return suites, controls


def rust_format(frozen):
    """Format actual candidate Rust, or retain prior checked Rust scope."""
    paths = [ROOT / name for name in frozen['candidates']['files']
             if name.endswith('.rs')]
    if not paths:
        paths = [ROOT / name for name in historical.RUST_FILES]
    return list(map(str, ['rustfmt', '--check', '--edition=2021', '--config',
        'reorder_modules=false,skip_children=true', *paths]))


def rust_run(output, frozen):
    """Reexecute the exact full committed Rust roster and strict builds."""
    base = nss.rust_context()
    environment, runner = base.environment(), base.n
    runner.OUT = output
    dependency_build = runner.run(base.native_base.dependency_command(),
                                env=environment, timeout=900)
    dependency = base.native_base.dependency_identity(dependency_build)
    flags = base.native_base.dependency_flags(dependency)
    binary = output / 'shared.exe'
    built = runner.run(base.rust_command(
        ROOT / 'src/network_runtime/harness.rs', binary, flags),
        env=environment, timeout=900)
    listed = runner.run([binary, '--list'], env=environment)
    tested = runner.run([binary, '--test-threads=1'],
                        env=environment, timeout=900)
    names = base.native_base.executed_names(tested['output'])
    require(names == base.native_base.listed_names(listed['output']) ==
            frozen['baseline']['identities'] and len(names) == len(set(names)),
            'exact-full-newly-committed-Rust-roster-rerun')
    value = dict(dependency_build=dependency_build, dependency=dependency,
        shared=dict(build=built, listing=listed, run=tested,
                    artifact=ref(binary)),
        identities=names, no_std=[])
    for index, source in enumerate(base.native_base.NO_STD):
        destination = output / ('no-std-' + str(index) + '.rlib')
        result = runner.run(base.rust_command(ROOT / source, destination,
            flags if index < 2 else [], library=True),
            env=environment, timeout=900)
        value['no_std'].append(dict(build=result, artifact=ref(destination)))
    value['clippy'] = runner.run(['cargo', 'clippy', '--offline', '--locked',
        '--all-targets', '--target-dir', build_cache.CACHE_ROOT / 'native',
        '--', '-D', 'warnings'], env=environment, timeout=1800)
    value['formatting'] = runner.run(rust_format(frozen), env=environment)
    value['diff_check'] = runner.run(nss.diff_command(frozen), env=environment)
    audit_rust(value, frozen)
    return value


def audit_rust(value, frozen):
    """Recompute commands, source/artifact identities and exact census."""
    base = nss.rust_context()
    shared = value['shared']
    names = base.native_base.executed_names(shared['run']['output'])
    require(names == value['identities'] ==
            base.native_base.listed_names(shared['listing']['output']) ==
            frozen['baseline']['identities'] and len(names) == len(set(names)),
            'exact-retained-fresh-Rust-census')
    dependency = base.native_base.dependency_identity(
        value['dependency_build'])
    require(dependency == value['dependency'],
            'actual-pinned-native-dependency')
    flags = base.native_base.dependency_flags(dependency)
    binary = ROOT / shared['artifact']['path']
    require(shared['artifact'] == ref(binary) and shared['build']['command'] ==
        list(map(str, base.rust_command(
            ROOT / 'src/network_runtime/harness.rs', binary, flags))) and
        shared['listing']['command'] == [str(binary), '--list'] and
        shared['run']['command'] == [str(binary), '--test-threads=1'] and
        all(shared[key]['exit'] == 0 for key in ('build', 'listing', 'run'))
        and f'{len(names)} passed; 0 failed; 0 ignored;' in
        shared['run']['output'], 'strict-shared-command-and-output')
    require(len(value['no_std']) == len(base.native_base.NO_STD) == 3,
            'three-original-no-std-builds')
    for index, record in enumerate(value['no_std']):
        destination = ROOT / record['artifact']['path']
        require(record['artifact'] == ref(destination) and
            record['build']['exit'] == 0 and record['build']['command'] ==
            list(map(str, base.rust_command(
                ROOT / base.native_base.NO_STD[index], destination,
                flags if index < 2 else [], library=True))),
            'actual-no-std-source-command-and-artifact')
    require(value['clippy']['exit'] == value['formatting']['exit'] ==
            value['diff_check']['exit'] == 0 and
            value['clippy']['command'] == list(map(str, [
                'cargo', 'clippy', '--offline', '--locked', '--all-targets',
                '--target-dir', build_cache.CACHE_ROOT / 'native',
                '--', '-D', 'warnings'])) and
            value['formatting']['command'] == rust_format(frozen) and
            value['diff_check']['command'] == nss.diff_command(frozen),
            'strict-Clippy-format-and-candidate-diff')


def cli_program(output, name, source, marker, zig, case=None):
    """Compile and run a real CLI suite or its designated business red."""
    source_path, binary = output / (name + '.c'), output / (name + '.exe')
    raw = source.encode('utf-8')
    with source_path.open('xb') as stream:
        require(stream.write(raw) == len(raw), 'complete-native-CLI-source')
    require(source_path.read_bytes() == raw, 'CLI-source-byte-roundtrip')
    if name == 'entropy-sdk':
        for path, text in historical.sdk_inputs(output).items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding='utf-8', newline='')
            require(path.read_text('utf-8') == text, 'real-SDK-input-readback')
        command = historical.sdk_command(output, binary)
        built = nss.run(command, output / (name + '-build.json'), 0)
    else:
        built = nss.run(nss.c_command(zig, binary),
                        output / (name + '-build.json'), 0, source)
    expected = 1 if case is not None else 0
    tested = nss.run([binary], output / (name + '-run.json'), expected)
    value = dict(name=name, source=ref(source_path), artifact=ref(binary),
        build=built, tests=tested, marker=marker, case=case)
    audit_cli(value, source, marker, zig, case=case)
    return value


def audit_cli(value, source, marker, zig, case=None):
    """Demand exact full stdout, compiled commands and original SDK inputs."""
    binary = ROOT / value['artifact']['path']
    source_path = ROOT / value['source']['path']
    require(value['source'] == ref(source_path) and
            source_path.read_bytes() == source.encode('utf-8') and
            value['artifact'] == ref(binary),
            'exact-CLI-native-source-artifact')
    command = (historical.sdk_command(binary.parent, binary)
               if value['name'] == 'entropy-sdk' else
               nss.c_command(zig, binary))
    if value['name'] == 'entropy-sdk':
        require(all(path.read_text('utf-8') == text for path, text in
                    historical.sdk_inputs(binary.parent).items()),
                'unchanged-real-SDK-header-attribution')
    expected = 1 if case is not None else 0
    build, tested = value['build'], value['tests']
    require(build['command'] == list(map(str, command)) and
            build['exit'] == 0 and tested['command'] == [str(binary)] and
            tested['exit'] == expected and not build['timed_out'] and
            not tested['timed_out'] and build['expected'] == 0 and
            tested['expected'] == expected and
            build['cwd'] == tested['cwd'] == str(ROOT),
            'strict-CLI-program-command-exit-and-deadline')
    env = {key: nss.environment()[key] for key in (
        'CARGO_TARGET_DIR', 'CARGO_INCREMENTAL', 'TEMP', 'TMP', 'TMPDIR',
        'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR')}
    require(build['cache_environment'] == tested['cache_environment'] == env,
            'only-original-D-cache-for-every-CLI-compiler')
    pattern = (historical.control_marker(case) if case is not None else
               marker + r'\r?\n?')
    require(value['case'] == case and value['marker'] == marker and
            re.fullmatch(pattern, tested['output']) is not None,
            'exact-original-CLI-business-output-or-designated-red')


def run(output, frozen):
    """Execute the fresh full native closure after formal execution gate."""
    import cli_edns_formal_candidate as formal
    formal.execution_gate(frozen, actual_execution=True)
    require(not output.exists(), 'fresh-native-evidence-directory')
    output.mkdir()
    zig = ROOT / frozen['tools']['zig']['path']
    suites, controls = specs()
    value = dict(schema=SCHEMA, status='native_development_passed',
        source=frozen['source'], baseline=frozen['baseline'],
        rust=rust_run(output, frozen), nss_suites=[], nss_controls=[],
        cli_suites=[], cli_controls=[], fresh_boots=0,
        host_network_configuration_changes=False, public_network_connections=0)
    for name, source, marker, cases in nss.suite_specs():
        record = nss.program(output, 'prior-' + name, source, zig, 0,
                             marker=marker)
        record['distinct_cases'] = cases
        value['nss_suites'].append(record)
    for case, source in nss.control_specs():
        value['nss_controls'].append(nss.program(
            output, 'prior-' + case['name'], source, zig, 1, case=case))
    for name, source, marker in suites:
        value['cli_suites'].append(cli_program(
            output, name, source, marker, zig))
    for case, source in controls:
        value['cli_controls'].append(cli_program(
            output, 'without-' + case['name'], source, '', zig, case=case))
    audit(value, frozen)
    require(formal.snapshot() == frozen['source'],
            'same-frozen-source-after-all-real-native-commands')
    nss.save(output / 'native.json', value)
    return value


def audit(value, frozen):
    """Replay original NSS controls and every retained/new CLI source."""
    require(value['schema'] == SCHEMA and value['status'] ==
            'native_development_passed' and value['source'] ==
            frozen['source'] and value['baseline'] == frozen['baseline'],
            'native-fresh-source-and-delivered-baseline')
    audit_rust(value['rust'], frozen)
    suites, controls = nss.suite_specs(), nss.control_specs()
    require([r['name'] for r in value['nss_suites']] ==
            ['prior-' + row[0] for row in suites] and
            [r['name'] for r in value['nss_controls']] ==
            ['prior-' + case['name'] for case, _ in controls],
            'every-original-NSS-program-and-designated-control')
    zig = ROOT / frozen['tools']['zig']['path']
    for record, (_, source, marker, cases) in zip(value['nss_suites'], suites):
        require(record['distinct_cases'] == cases,
                'NSS-original-distinct-census')
        nss.audit_program(record, source, zig, 0, marker=marker)
    seeded = nss.modules()[3]
    require(re.findall(r'^NSS_EDNS_SEEDED_CASE id=(.+)$',
            value['nss_suites'][3]['tests']['output'], re.M) == seeded.ROSTER,
            'exact-original-seeded-case-identities')
    for record, (case, source) in zip(value['nss_controls'], controls):
        nss.audit_program(record, source, zig, 1, case=case)
    suites, controls = specs()
    require([r['name'] for r in value['cli_suites']] ==
            [name for name, _, _ in suites] and
            [r['name'] for r in value['cli_controls']] ==
            ['without-' + case['name'] for case, _ in controls],
            'every-retained-and-new-CLI-program-and-control')
    for record, (_, source, marker) in zip(value['cli_suites'], suites):
        audit_cli(record, source, marker, zig)
    for record, (case, source) in zip(value['cli_controls'], controls):
        audit_cli(record, source, '', zig, case=case)
    require(value['fresh_boots'] == 0 and
            value['host_network_configuration_changes'] is False and
            value['public_network_connections'] == 0, 'native-scope-boundary')
