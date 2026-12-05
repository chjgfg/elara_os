"""Frozen phase-exact TCP6 half-close reader charging; original Runtime and private NIC.

Stages preserve Windows networking and use only the existing D: build cache.
Verification replays exact recorded artifacts without compiling or booting VMs.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True
import build_cache
import tcp6_rx_mainline as base
import cli_dns_entropy_mainline as dns
import tcp6_finwait_wire as oracle
import tcp6_fin_mainline as fin_legacy

ROOT, n, s = base.ROOT, base.n, base.s
rx, old6, closure, native_base = base.rx, base.old6, base.closure, base.native_base
previous = dns.previous
read, save, sha, require = base.read, base.save, base.sha, base.check
check, ref, owned, environment = require, base.ref, base.owned, base.environment
rust_command = base.rust_command
c_adapter, c_suites, c_controls = dns.c_adapter, dns.c_suites, dns.c_controls
sdk_inputs, sdk_command, control_marker = dns.sdk_inputs, dns.sdk_command, dns.control_marker
SCHEMA = 'elara.tcp6-finwait-two-combinations.v1'
BASE = 'ecbb40f4f2984d4a313e72c693c4dcdb4ee7b138'
PRIOR = 'docs/network-tcp6-fin-rx-mainline-acceptance-2026-12-05.json'
PRIOR_SHA = '38dd4c858bee1ec0a03cd5eadf29de9b6e13b98459f65d20cd1ca97ffdcfd0de'
MARKER = 'ring3_tcp6_finwait_exact_phase_actual_owner_and_payload'
KINDS = [*fin_legacy.KINDS, 'tcp6-finwait-inherited', 'tcp6-finwait-creator',
         'tcp6-finwait1-preview-control', 'tcp6-finwait1-charge-control',
         'tcp6-finwait2-preview-control', 'tcp6-finwait2-charge-control']
LIMITS = ['FinWait1/Data, FinWait2/pure ACK and FIN in both half-closed phases remain worker-owned',
          'TCP6 FIN with payload, all other non-Established states, RST, listeners and half-open sockets',
          'TCP6 extensions/fragments and fragment reassembly ownership',
          'Echo RX ownership and CPU attribution', 'fair receive scheduling and SMP/multiqueue',
          'public IPv6, physical NICs and RA/SLAAC full user ABI',
          'process-local bound for blocking IPC or FIN confirmation (runner global timeout applies)',
          'TLS/HTTPS and remaining network coverage matrix', 'old residual directory cleanup']
RUST_FILES = list(dict.fromkeys([*fin_legacy.RUST_FILES, *base.FORMAT_RUST,
    'src/network/ingress/mod.rs', 'src/network/tcp/channels/mod.rs',
    'src/network/tcp/channels/ingress/mod.rs',
    'src/network/tcp/channels/ingress/tests6/finwait.rs',
    'src/network_runtime/sockets/tcp_rx/finwait6_tests.rs',
    'src/network_runtime/sockets/tcp_rx/state_observation_tests.rs',
    'src/user_runtime/baremetal/socket_probe/tcp6_rx/phase.rs']))
ADDED_RUST = ['network::tcp::channels::ingress::tests6::finwait::tcp6_finwait_all_low_twelve_flags_cannot_expand_the_two_combination_policy',
 'network::tcp::channels::ingress::tests6::finwait::tcp6_finwait_exact_phase_and_kind_keep_epoch_address_tuple_pending_and_ambiguity',
 'network::tcp::channels::ingress::tests6::finwait::tcp6_finwait_typed_matrix_keeps_legacy_accept_and_observer_semantics',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::finwait::tcp6_finwait1_ack_wait_retries_once_before_original_poll_changes_phase',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::finwait::tcp6_finwait1_data_cross_combination_uses_actual_worker_wait',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::finwait::tcp6_finwait2_ack_and_both_fin_phases_stay_worker_with_actual_wait',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::finwait::tcp6_finwait2_data_wait_uses_reader_and_delivers_exact_bytes',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::finwait::tcp6_finwait_both_phases_dup_fork_exit_charge_actual_live_inherited_reader',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::finwait::tcp6_finwait_both_read_phases_do_not_borrow_exhausted_worker_credit',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::finwait::tcp6_finwait_frame_budget_foreign_runtime_and_revocation_keep_original_guards',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::state_observation::tcp6_state_observer_invalid_and_closed_objects_return_error',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::state_observation::tcp6_state_observer_never_spends_runtime_credit_or_advances_protocol',
 'network_runtime::tests::socket_tests::tcp6_rx_tests::state_observation::tcp6_state_observer_waits_for_original_poll_before_fin_ack_transition']
# Each inherited mechanism keeps its original test and diagnostic. Only the
# authority anchor moves to the typed phase implementation introduced here.
MECHANISM_CASES = copy.deepcopy(fin_legacy.MECHANISM_CASES)
for _case in MECHANISM_CASES:
    if _case['name'] in ('established-state', 'fin-post-close-wait'):
        _case['old'] = '(Slot::Active(id), State::Established, _) => ReadBinding6::Reader {'
        _case['new'] = (
            '(Slot::Active(id), State::Established, _) | '
            '(Slot::Active(id), State::FinWait1, Tcp6IngressKind::Data) => ReadBinding6::Reader {'
            if _case['name'] == 'established-state' else
            '(Slot::Active(id), State::Established | State::CloseWait, _) => ReadBinding6::Reader {')
    elif _case['name'] == 'description-eligibility':
        _case['old'] = _case['old'].replace(
            '|| !matches!(self.stream_peer_access(d), Ok(TcpAccess::Allowed))', '|| !peer_allowed')
        _case['new'] = _case['new'].replace(
            '|| !matches!(self.stream_peer_access(d), Ok(TcpAccess::Allowed))', '|| !peer_allowed')
MECHANISM_CASES += [{'assertion': 'left: Ok(Wait',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'name': 'finwait1-ack-reader',
  'new': '',
  'old': '                (Slot::Active(id), State::FinWait1, Tcp6IngressKind::Ack) => ReadBinding6::Reader '
         '{\n'
         '                    channel: Channel(id),\n'
         '                    phase: ReadPhase6::FinWait1,\n'
         '                },\n',
  'secondary_assertion': 'right: Ok(Processed { result: Ok(Tcp), charged: 60 })',
  'test': 'network_runtime::tests::socket_tests::tcp6_rx_tests::finwait::tcp6_finwait_both_read_phases_do_not_borrow_exhausted_worker_credit'},
 {'assertion': 'left: Ok(Wait',
  'file': 'src/network/tcp/channels/ingress/ipv6.rs',
  'name': 'finwait2-data-reader',
  'new': '',
  'old': '                (Slot::Active(id), State::FinWait2, Tcp6IngressKind::Data) => {\n'
         '                    ReadBinding6::Reader {\n'
         '                        channel: Channel(id),\n'
         '                        phase: ReadPhase6::FinWait2,\n'
         '                    }\n'
         '                }\n',
  'secondary_assertion': 'right: Ok(Processed { result: Ok(Tcp), charged: 63 })',
  'test': 'network_runtime::tests::socket_tests::tcp6_rx_tests::finwait::tcp6_finwait_both_read_phases_do_not_borrow_exhausted_worker_credit'}]

MECHANISM_CASES.append({'assertion': 'right: Err(InvalidState)',
 'file': 'src/network/tcp/channels/ingress/ipv6.rs',
 'name': 'halfclosed-read-peer-phase',
 'new': 'if false && socket.state() != expected {',
 'old': 'if socket.state() != expected {',
 'test': 'network::tcp::channels::ingress::tests6::finwait::tcp6_finwait_typed_matrix_keeps_legacy_accept_and_observer_semantics'})

def phase_charge_case(phase):
    """Remove actual admission attribution only in the exact live Pool phase."""
    case = copy.deepcopy(next(c for c in MECHANISM_CASES if c['name'] == 'fin-actual-reader-charge'))
    case['name'] = 'finwait'+str(phase)+'-actual-reader-charge'
    case['new'] = r'''let selected = self.rx_attribution(runtime, interface, bytes, owner);
        let force_worker = match selected {
            RxAttribution::Stream6 { object, .. } => matches!(
                self.tcp_state(object), Ok(crate::network::tcp::State::FinWaitPHASE)
            ),
            _ => false,
        };
        let charged_owner = if force_worker { owner } else { selected.owner() };'''.replace('FinWaitPHASE', 'FinWait'+str(phase))
    case['test'] = ADDED_RUST[3 if phase == 1 else 6]
    case['assertion'] = ('TCP6 FIN-ACK waits for the reader before original poll' if phase == 1
                         else 'TCP6 half-closed data waits for its original reader')
    return case


GUEST_CASES = [phase_charge_case(1), phase_charge_case(2)]


def prior():
    subprocess.run(['git', 'merge-base', '--is-ancestor', BASE, 'HEAD'], cwd=ROOT, check=True)
    raw = subprocess.check_output(['git', 'show', BASE+':'+PRIOR], cwd=ROOT)
    value = json.loads(raw)
    require(hashlib.sha256(raw).hexdigest() == PRIOR_SHA and value['status'] == 'milestone_passed',
            'exact committed FIN prior milestone')
    names = value['native']['identities']
    require(len(names) == len(set(names)) == 1115, '1115 committed prior shared identities')
    return dict(commit=BASE, receipt=PRIOR, sha256=PRIOR_SHA, identities=names)


def snapshot():
    return dns.snapshot()


def artifacts(directory):
    return base.artifacts(directory)


def format_command():
    return ['rustfmt', '--check', '--edition=2021', '--config',
            'reorder_modules=false,skip_children=true', *[ROOT/path for path in RUST_FILES]]


def cases():
    return copy.deepcopy(MECHANISM_CASES)


def freeze(output):
    require(not output.exists(), 'fresh formal output root')
    before = snapshot()
    protected = read(previous.PROTECTED)
    previous.protection(protected)
    require(ADDED_RUST and len(ADDED_RUST) == len(set(ADDED_RUST)), 'reviewed new Rust identities')
    c_suites()
    c_controls()
    output.mkdir(parents=True)
    bundle_path = output/'frozen-sources.zip'
    with zipfile.ZipFile(bundle_path, 'w', compression=zipfile.ZIP_DEFLATED) as bundle:
        for path, digest in before['entries'].items():
            data = (ROOT/path).read_bytes()
            require(hashlib.sha256(data).hexdigest() == digest, 'stable source during freeze')
            bundle.writestr(path, data)
    save(output/'frozen.json', dict(schema=SCHEMA+'.freeze', source=before, prior=prior(),
         protected_shell=protected, added_rust=ADDED_RUST, archive=base.ref(bundle_path)))
    frozen(output)
    print('TCP6_FINWAIT_FREEZE_OK files='+str(before['files'])+' source='+before['sha256'], flush=True)


def frozen(output):
    value = read(output/'frozen.json')
    require(value['schema'] == SCHEMA+'.freeze' and value['source'] == snapshot()
            and value['prior'] == prior() and value['added_rust'] == ADDED_RUST,
            'current exact frozen source and prior')
    previous.protection(value['protected_shell'])
    path = ROOT/value['archive']['path']
    require(value['archive'] == base.ref(path), 'frozen source ZIP artifact')
    with zipfile.ZipFile(path) as bundle:
        require(bundle.namelist() == list(value['source']['entries']), 'exact source ZIP members')
        for name, digest in value['source']['entries'].items():
            require(hashlib.sha256(bundle.read(name)).hexdigest() == digest, 'source original-byte round trip')
    return value


def native(output):
    before = snapshot()
    env, n = base.environment(), base.n
    n.OUT = output
    dependency_build = n.run(base.native_base.dependency_command(), env=env, timeout=900)
    dependency = base.native_base.dependency_identity(dependency_build)
    flags = base.native_base.dependency_flags(dependency)
    binary = output/'shared.exe'
    built = n.run(base.rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags), env=env, timeout=900)
    listed = n.run([binary, '--list'], env=env)
    ran = n.run([binary, '--test-threads=1'], env=env, timeout=900)
    names = base.native_base.executed_names(ran['output'])
    require(names == base.native_base.listed_names(listed['output'])
            and set(prior()['identities']).issubset(names)
            and sorted(set(names)-set(prior()['identities'])) == sorted(ADDED_RUST),
            'exact retained 1115 and reviewed new shared identities')
    value = dict(schema=SCHEMA+'.native', status='native_development_passed', source=before,
                 baseline=prior(), dependency_build=dependency_build, dependency=dependency,
                 shared=dict(build=built, listing=listed, run=ran, artifact=base.ref(binary)),
                 identities=names, added=sorted(ADDED_RUST), no_std=[], c_native=[], c_controls=[])
    for index, source in enumerate(base.native_base.NO_STD):
        dest = output/('no-std-'+str(index)+'.rlib')
        result = n.run(base.rust_command(ROOT/source, dest, flags if index < 2 else [], library=True),
                       env=env, timeout=900)
        value['no_std'].append(dict(build=result, artifact=base.ref(dest)))
    for name, source, marker in c_suites():
        dest = output/(name+'.exe')
        if name == 'entropy-sdk':
            for path, text in sdk_inputs(output).items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding='utf-8', newline='')
                require(path.read_text('utf-8') == text, 'native entropy original header readback')
            built = n.run(sdk_command(output, dest), env=env)
        else:
            built = n.run(base.native_base.c_command(base.rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], env=env)
        require(re.fullmatch(marker+r'\r?\n?', ran['output']), 'C business suite '+name)
        value['c_native'].append(dict(name=name, marker=marker, build=built, run=ran,
            artifact=base.ref(dest), source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    for case, source in c_controls():
        dest = output/('without-'+case['name']+'.exe')
        built = n.run(base.native_base.c_command(base.rx.ZIG, dest), source=source, env=env)
        ran = n.run([dest], expected=1, env=env)
        require(re.fullmatch(control_marker(case), ran['output']), 'compiled designated C failure '+case['name'])
        value['c_controls'].append(dict(case=case, build=built, run=ran, artifact=base.ref(dest),
            source_sha256=hashlib.sha256(source.encode()).hexdigest()))
    value['clippy'] = n.run(['cargo', 'clippy', '--offline', '--locked', '--all-targets',
        '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings'], env=env, timeout=1800)
    value['formatting'] = n.run(format_command(), env=env)
    value['diff_check'] = n.run(['git', '-c', 'core.safecrlf=false', '-c', 'core.whitespace=cr-at-eol',
        'diff', '--check'], env=env)
    require(before == snapshot(), 'native source unchanged')
    audit_native(value, before)
    save(output/'native.json', value)
    print('TCP6_FINWAIT_NATIVE_OK shared='+str(len(names))+' retained=1115 added='+str(len(ADDED_RUST))
          +' no_std=3 c_suites='+str(len(value['c_native']))+' c_controls='+str(len(value['c_controls'])), flush=True)


def audit_native(value, source):
    require(value['schema'] == SCHEMA+'.native' and value['status'] == 'native_development_passed'
            and value['source'] == source and value['baseline'] == prior(), 'native current source and prior')
    shared = value['shared']
    names = base.native_base.executed_names(shared['run']['output'])
    require(names == value['identities'] == base.native_base.listed_names(shared['listing']['output'])
            and set(prior()['identities']).issubset(names)
            and value['added'] == sorted(ADDED_RUST) == sorted(set(names)-set(prior()['identities'])),
            'native exact retained and added identities')
    identity = base.native_base.dependency_identity(value['dependency_build'])
    require(identity == value['dependency'], 'actual pinned native dependency')
    flags = base.native_base.dependency_flags(identity)
    binary = ROOT/shared['artifact']['path']
    require(shared['artifact'] == base.ref(binary)
            and shared['build']['command'] == list(map(str, base.rust_command(ROOT/'src/network_runtime/harness.rs', binary, flags)))
            and shared['run']['command'] == [str(binary), '--test-threads=1']
            and shared['listing']['command'] == [str(binary), '--list']
            and all(shared[k]['exit'] == 0 for k in ['build', 'run', 'listing'])
            and f'{len(names)} passed; 0 failed; 0 ignored;' in shared['run']['output'], 'strict complete shared harness')
    require(len(value['no_std']) == 3, 'three no_std builds')
    for index, record in enumerate(value['no_std']):
        dest = ROOT/record['artifact']['path']
        require(record['artifact'] == base.ref(dest) and record['build']['exit'] == 0
                and record['build']['command'] == list(map(str, base.rust_command(
                    ROOT/base.native_base.NO_STD[index], dest, flags if index < 2 else [], library=True))),
                'strict no_std source command and artifact')
    suites, controls = c_suites(), c_controls()
    require(len(c_adapter().c_sources()) == 11 and len(c_adapter().mechanism_cases()) == 25
            and len(value['c_native']) == len(suites) and len(value['c_controls']) == len(controls),
            'retained C suites controls and precise increment')
    for record, (name, text, marker) in zip(value['c_native'], suites):
        dest = ROOT/record['artifact']['path']
        expected_command = sdk_command(dest.parent, dest) if name == 'entropy-sdk' else base.native_base.c_command(base.rx.ZIG, dest)
        if name == 'entropy-sdk':
            require(all(path.read_text('utf-8') == text for path, text in sdk_inputs(dest.parent).items()),
                    'exact original SDK37 headers and tests')
        require(record['name'] == name and record['marker'] == marker
                and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and re.fullmatch(marker+r'\r?\n?', record['run']['output'])
                and record['build']['exit'] == record['run']['exit'] == 0
                and record['build']['command'] == list(map(str, expected_command))
                and record['run']['command'] == [str(dest)] and record['artifact'] == base.ref(dest),
                'exact compiled C business source command and artifact')
    for record, (case, text) in zip(value['c_controls'], controls):
        dest = ROOT/record['artifact']['path']
        require(record['case'] == case and record['source_sha256'] == hashlib.sha256(text.encode()).hexdigest()
                and record['build']['exit'] == 0 and record['run']['exit'] == 1
                and re.fullmatch(control_marker(case), record['run']['output'])
                and record['build']['command'] == list(map(str, base.native_base.c_command(base.rx.ZIG, dest)))
                and record['run']['command'] == [str(dest)] and record['artifact'] == base.ref(dest),
                'exact compiled designated C mechanism failure')
    require(value['formatting']['exit'] == 0
            and value['formatting']['command'] == list(map(str, format_command())), 'scoped strict Rust formatting')
    require(value['clippy']['exit'] == value['diff_check']['exit'] == 0
            and value['clippy']['command'] == list(map(str, ['cargo', 'clippy', '--offline', '--locked', '--all-targets',
                '--target-dir', build_cache.CACHE_ROOT/'native', '--', '-D', 'warnings']))
            and value['diff_check']['command'] == ['git', '-c', 'core.safecrlf=false', '-c',
                'core.whitespace=cr-at-eol', 'diff', '--check'], 'strict Clippy and diff commands')


def control_case(output, tree, flags, case):
    changed = dict(tree)
    for edit in [case, *case.get('additional_changes', [])]:
        source = changed[edit['file']]
        check(source.count(edit['old']) == 1, 'unique real gate '+case['name'])
        changed[edit['file']] = source.replace(edit['old'], edit['new'], 1)
    expanded = closure.inline(changed)
    dest = output/(case['name']+'.exe')
    built = n.run(rust_command('-', dest, flags), source=expanded, env=environment(), timeout=900)
    ran = n.run([dest, case['test'], '--exact', '--nocapture'], expected=101, env=environment())
    check(case['test'] in ran['output'] and case['assertion'] in ran['output']
          and case.get('secondary_assertion', '') in ran['output']
          and '0 passed; 1 failed' in ran['output'], 'designated compiled business failure '+case['name'])
    return dict(case=case, build=built, run=ran, artifact=ref(dest),
                source_sha256=hashlib.sha256(expanded.encode()).hexdigest())


def controls(output, native_path):
    before = snapshot()
    native_value = read(native_path)
    check(native_value['schema'] == SCHEMA+'.native' and native_value['source'] == before,
          'current same-source native evidence before controls')
    audit_native(native_value, before)
    identity = native_value['dependency']
    flags = native_base.dependency_flags(identity)
    tree = closure.source_tree()
    def execute(case):
        return control_case(output, tree, flags, case)
    results = []
    # Each compiler receives its own immutable stdin candidate and output path.
    # Bound parallelism while preserving reviewed case order in the evidence.
    with ThreadPoolExecutor(max_workers=3) as executor:
        for result in executor.map(execute, cases()):
            results.append(result)
            save(output/'progress.json', results)
    check(before == snapshot(), 'controls mutate only in-memory candidate')
    save(output/'controls.json', dict(source=before, results=results))
    print('TCP6_FINWAIT_CONTROLS_OK compiled='+str(len(results))+' designated_failures='+str(len(results)), flush=True)


def settings(kind):
    require(kind in KINDS, 'explicit known guest kind')
    if kind == 'tcp6-finwait-creator':
        return ['network-tcp6-finwait-creator-probe', 'network-msix-probe'], 'msix', 'core2duo', None
    if kind.startswith('tcp6-finwait'):
        failure = ('TCP6_RX_INJECTED_MUST_WAIT kind=fin_ack' if 'finwait1-' in kind else
                   'TCP6_RX_INJECTED_MUST_WAIT kind=halfclosed_data') if kind.endswith('-control') else None
        return ['network-tcp6-finwait-rx-probe'], 'intx', 'max', failure
    return fin_legacy.settings(kind)


def guest_case(kind):
    if kind.startswith('tcp6-finwait') and kind.endswith('-control'):
        phase = 1 if 'finwait1-' in kind else 2
        name = ('finwait'+str(phase)+'-actual-reader-charge' if '-charge-' in kind else
                'finwait1-ack-reader' if phase == 1 else 'finwait2-data-reader')
        return copy.deepcopy(next(c for c in [*cases(), *GUEST_CASES] if c['name'] == name))
    return fin_legacy.guest_case(kind)


def builder(kind):
    app = fin_legacy.builder(kind)
    if kind.startswith('tcp6-finwait'):
        capture = app.capture
        def compile_half(command, *args, **kwargs):
            if any(Path(str(arg)).name == 'network_tcp6.c' for arg in command):
                command = [*command, '-DELARA_TCP6_FIN_RX_PROBE', '-DELARA_TCP6_FINWAIT_RX_PROBE']
                if kind == 'tcp6-finwait-creator':
                    command += ['-DELARA_TCP6_FINWAIT_CREATOR']
            return capture(command, *args, **kwargs)
        app.capture = compile_half
    return app


def guest(output, kind):
    before = snapshot()
    features, mode, cpu, failure = settings(kind)
    app = build_cache.wrap_guest_capture(builder(kind), build_cache.CACHE_ROOT)
    candidate = None
    if failure:
        candidate = output/'source'
        s.source_copy(candidate)
        case = guest_case(kind)
        path = candidate/case['file']
        text = path.read_text(encoding='utf-8')
        check(text.count(case['old']) == 1, 'real designated guest necessity gate')
        path.write_text(text.replace(case['old'], case['new'], 1), encoding='utf-8')
        save(output/'mutation.json', case)
    built = output/'build-artifacts'
    app.build_kernel(candidate=candidate, output=built, features=features)
    shutil.copytree(built/'users', output/'users')
    relative = Path('app/x86_64-unknown-none/release/elara-user-fixture')
    (output/relative).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(built/relative, output/relative)
    for name in ['kernel.bin', 'kernel-build.json']:
        shutil.copyfile(built/name, output/name)
    shutil.copyfile(built/'kernel/x86_64-unknown-none/release/elara-user-kernel', output/'kernel.elf')
    raw, capture_vm = [], app.capture_vm
    def capture(command, expected):
        try:
            result = capture_vm(command, expected)
        except BaseException as error:
            # The original capture rejects a wrong exit only after constructing
            # its complete record. Preserve that record, then propagate the
            # unchanged exception: diagnostic evidence cannot become success.
            trace = error.__traceback__
            while trace is not None:
                value = trace.tb_frame.f_locals.get('result')
                if (trace.tb_frame.f_code.co_name == 'capture_vm'
                        and isinstance(value, dict)
                        and set(value) == {'command', 'exit_code', 'stdout', 'seconds',
                                          'uart_commands', 'uart_controls'}
                        and isinstance(value['stdout'], str)):
                    raw.append(copy.deepcopy(value))
                    save(output/'raw-guests.json', raw)
                    print('TCP6_FINWAIT_FAILED_VM_RAW_SAVED exit='+str(value['exit_code']), flush=True)
                    break
                trace = trace.tb_next
            raise
        raw.append(copy.deepcopy(result))
        save(output/'raw-guests.json', raw)
        return result
    app.capture_vm = capture
    old_wire, old_marker = s.wire, s.EXTRA
    if kind.startswith('tcp6'):
        s.wire, s.EXTRA = (lambda text: oracle.socket_evidence(text, kind),
                           oracle.marker(kind))
    elif kind == 'tcp4':
        s.wire, s.EXTRA = rx.tcp.wire, rx.tcp.MARKER
    elif kind == 'udp6':
        s.wire, s.EXTRA = lambda text: dict(udp6_rx=rx.udp.wire(text), oracle_controls=rx.udp.oracle_controls(text)), rx.udp.MARKER
    else:
        s.wire, s.EXTRA = rx.tcp.rx.wire, rx.tcp.rx.MARKER
    try:
        result = s.guests(app, output/'kernel.bin', output, mode, cpu=cpu, failure=failure)
    finally:
        s.wire, s.EXTRA = old_wire, old_marker
    check(before == snapshot(), 'guest frozen source unchanged')
    value = dict(schema=SCHEMA+'.guest', status='designated_failure' if failure else 'development_guest_passed',
                 source=before, kind=kind, features=features, result=result, raw=raw,
                 build=read(output/'kernel-build.json'), elf_layout=s.entry_layout(output/'kernel.elf'),
                 artifacts=artifacts(output), windows_network_changes=0, public_connections=0)
    # The retained TCP4 wire oracle returns (sequence, payload) tuples. Freeze
    # their JSON representation before the strict durable round-trip check.
    save(output/'guest.json', oracle.canonical(value))
    print('TCP6_FINWAIT_GUEST_OK kind='+kind+' boots='+str(len(raw))+' status='+value['status'], flush=True)


def check_contract():
    """Validate executable inputs without compilation, guest boots or receipts."""
    previous = prior()
    require(len(ADDED_RUST) == len(set(ADDED_RUST)) == 13
            and not set(ADDED_RUST).intersection(previous['identities']), 'exact thirteen new independent identities')
    require(len(KINDS) == len(set(KINDS)) == 16 and len(cases()) == 25, 'exact formal group and control contract')
    tree = closure.source_tree()
    for case in [*cases(), *GUEST_CASES]:
        changed = dict(tree)
        for edit in [case, *case.get('additional_changes', [])]:
            require(changed[edit['file']].count(edit['old']) == 1, 'unique real input authority '+case['name'])
            changed[edit['file']] = changed[edit['file']].replace(edit['old'], edit['new'], 1)
    for path in RUST_FILES:
        require((ROOT/path).is_file(), 'existing exact scoped Rust input '+path)
    for path in [Path(__file__), Path(oracle.__file__)]:
        compile(path.read_text('utf-8'), str(path), 'exec')
    counts = oracle.milestone_counts()
    require((counts['shared'], counts['guest_boots'], counts['successful_boots'], counts['designated_failures'])
            == (1128,24,16,8), 'exact scheduled count contract')
    result = dict(status='runner_input_contract_passed', baseline=BASE, retained=1115, added=len(ADDED_RUST),
                  rust_controls=len(cases()), guest_groups=len(KINDS), scheduled=counts,
                  policy=oracle.self_test(), guest_boots=0, formal_stages=0)
    print(json.dumps(result, sort_keys=True), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=['check', 'freeze', 'native', 'controls', 'guest', 'aggregate', 'verify'], required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--kind', choices=KINDS)
    parser.add_argument('--receipt', type=Path)
    args = parser.parse_args()
    if args.stage == 'check':
        require(args.output is args.kind is args.receipt is None, 'input check has no formal output')
        check_contract()
        return
    require(args.output is not None, 'formal stage requires explicit output')
    output = owned(args.output)
    build_cache.checked_cache(build_cache.CACHE_ROOT)
    n.environment = environment
    if args.stage == 'freeze':
        freeze(output)
        return
    frozen(output)
    if args.stage in ['aggregate', 'verify']:
        oracle.formal(args.stage, output, args.receipt)
        return
    require((args.stage == 'guest') == bool(args.kind), 'guest kind only for guest stage')
    destination = output/(args.kind if args.stage == 'guest' else args.stage)
    require(not destination.exists(), 'fresh execution stage')
    destination.mkdir()
    n.OUT = destination
    if args.stage == 'native':
        native(destination)
    elif args.stage == 'controls':
        controls(destination, output/'native/native.json')
    else:
        guest(destination, args.kind)
    frozen(output)
    print('TCP6_FINWAIT_STAGE_OK stage='+args.stage+(' kind='+args.kind if args.kind else ''), flush=True)


if __name__ == '__main__':
    main()
