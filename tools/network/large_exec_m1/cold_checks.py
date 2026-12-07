"""Exercise the real cold readers through an explicit memory-only adapter.

No synthetic future P, file, receipt, VM, process, or production write is made.
The mock environment is deliberately not a usable real toolchain.
"""
from __future__ import annotations
import copy
from types import SimpleNamespace
from unittest.mock import patch
from common import *
import aggregate
import contracts
import driver
import evidence
import execution
import guest
import regression
import verify


class MemoryReader:
    def __init__(self):
        self.files = {}

    def owned(self, path):
        p = Path(path)
        if not p.is_absolute():
            p = ROOT / p
        need(p.is_relative_to(ROOT) and '..' not in p.parts, 'bounded-in-memory-model-path')
        return p

    def raw(self, path):
        return self.files[self.owned(path)]

    def read(self, path):
        return json.loads(self.raw(path))

    def ref(self, path):
        p = self.owned(path); raw = self.raw(p)
        return dict(path=p.relative_to(ROOT).as_posix(), bytes=len(raw), sha256=sha(raw))

    def exact(self, row):
        need(isinstance(row, dict) and set(row) == {'path', 'bytes', 'sha256'} and self.ref(row['path']) == row, 'model-exact-reference-bytes')
        return self.owned(row['path'])

    def exists(self, path):
        return self.owned(path) in self.files

    def results(self, path):
        return {p.name for p in self.files if p.parent == path and p.name.endswith('-result.json')}

    def put(self, path, value):
        raw = value if isinstance(value, bytes) else (json.dumps(value) + '\n').encode()
        self.files[self.owned(path)] = raw
        return self.ref(path)


OUTPUT = EXECUTION_ROOT / 'execution-cold-model'
LABEL = 'model-command'
STDIN = 'fn development_model_only() {}\n'


def command(io, output, stage, frozen):
    root = output / stage
    tools = frozen['toolchain']; compiler = tools['files']['rustc']['path']
    env = dict(frozen['base_environment'])
    request = dict(schema='elara.large-exec.command.v1', command=[compiler, '--development-model-only'],
                   cwd=str(ROOT), expected_exit=0, timeout_seconds=1,
                   stdin=io.put(root / (LABEL + '.stdin.rs'), STDIN.encode()), environment=env,
                   environment_sha256=sha(json.dumps(env, sort_keys=True).encode()),
                   selected_environment=execution.selected_environment(env))
    result = dict(schema='elara.large-exec.command-result.v1', exit_code=0, timed_out=False, failure=None, seconds=0.1,
                  request=io.put(root / (LABEL + '-request.json'), request),
                  stdout=io.put(root / (LABEL + '.stdout.bin'), b'development model stdout\n'))
    return io.put(root / (LABEL + '-result.json'), result)


def model_environment(tools):
    return dict(RUSTUP_TOOLCHAIN=tools['active_toolchain'], RUSTC=tools['files']['rustc']['path'], RUSTDOC=tools['files']['rustdoc']['path'],
               PATH=tools['rust_bin'], CARGO_TARGET_DIR=str(CACHE / 'native'), TEMP=str(CACHE / 'native'),
               TMP=str(CACHE / 'native'), TMPDIR=str(CACHE / 'native'),
               ZIG_GLOBAL_CACHE_DIR=str(CACHE / 'native'), ZIG_LOCAL_CACHE_DIR=str(CACHE / 'native'),
               CARGO_INCREMENTAL='0', CARGO_PROFILE_DEV_DEBUG='0', CARGO_PROFILE_TEST_DEBUG='0',
               RUST_MIN_STACK='16777216', RUST_BACKTRACE='0', RUST_LIB_BACKTRACE='0',
               ELARA_LARGE_ELF_PROBE=str(ROOT / 'target/network-tls-feasibility-20261203/probe.elf'))


def fixture():
    io = MemoryReader()
    tool = dict(path=str(ROOT / 'development-model-not-an-executable.exe'), bytes=0, sha256=sha(b''))
    frozen = dict(baseline='DEVELOPMENT_MODEL_HAS_NO_P', source=[dict(path='development-model.rs', bytes=1, sha256=sha(b'x'))],
                  integration_test_overlay=[dict(path=name,development_model_only=True) for name in TEST2],
                  toolchain=dict(active_toolchain='development-model-not-a-real-toolchain', rust_bin=str(ROOT),
                                 files=dict(rustc=tool, rustdoc=tool)))
    frozen['base_environment'] = model_environment(frozen['toolchain'])
    freeze_ref = io.put(OUTPUT / 'freeze.json', frozen)
    common = dict(freeze=freeze_ref, source=frozen['source'], formal_acceptance=False, Windows_network_configuration_changes=0)
    native = dict(common, schema='elara.large-exec.formal-native.v1', status='native_passed_pending_guests_regressions_verify',
                  suites=[dict(name=name) for name in ('default', 'large', 'expanded-baseline')], controls=[{}] * 6,
                  no_std_builds=2, no_std_artifacts=[{}, {}], exhaustive_sector_suite_executions=2, all_1997_sector_failure_positions=True)
    vm = dict(common, schema='elara.large-exec.formal-guest.v1', status='six_guests_passed_pending_regressions_verify',
              scenarios=[dict(mode=mode, cpu=cpu) for mode, cpu in guest.BOOTS], profiles=[dict(profile=name) for name in ('off', 'on')],
              guest_boots=6, canonical_sources=18, guest_sources=21)
    artifacts = OUTPUT / 'artifacts/regression'
    stages = {name: io.put(artifacts / (name + '.json'), dict(development_model_only=True)) for name in
              ('policy', 'windows', 'kernel-build', 'toolchain', 'baremetal', 'baremetal-sse', 'linux-build', 'linux', 'completion-negative')}
    regression = dict(common, schema='elara.large-exec.original-user-regression.v1',
                      status='original_nine_stages_passed_pending_independent_verify', artifacts_root=str(artifacts), stages=stages)
    for name, value in (('native', native), ('guest', vm), ('regression', regression)):
        value['commands'] = [command(io, OUTPUT, name, frozen)]
        io.put(OUTPUT / name / (name + '.json'), value)
    io.put(HERE / 'regression.py', b'not code; memory-only existence sentinel')
    return io, frozen


def change_command(io, value, *, stage='native', request_change=None, result_change=None):
    path = io.exact(value['commands'][0]); result = io.read(path)
    if request_change is not None:
        request_path = io.exact(result['request']); request = io.read(request_path)
        request_change(request)
        result['request'] = io.put(request_path, request)
    if result_change is not None:
        result_change(result)
    value['commands'][0] = io.put(path, result)


def read_command(io, frozen, value=None):
    value = value if value is not None else io.read(OUTPUT / 'native/native.json')
    reader = evidence.Commands(OUTPUT, 'native', value, frozen, reader=io)
    result = reader.read(LABEL, ['rustc', '--development-model-only'], stdin=STDIN, target=CACHE / 'native')
    need(result['stdout'] == 'development model stdout\n', 'model-cold-raw-stdout-roundtrip')
    reader.finish()


def replay_model(output, value, *, reader):
    need(output == OUTPUT and len(value['stages']) == 9 and value['formal_acceptance'] is False, 'memory-only-regression-double')
    for row in value['commands']:
        result = reader.read(reader.exact(row))
        request = reader.read(reader.exact(result['request']))
        regression.audit_command_exit(request, result)


def collect(io, frozen):
    return aggregate.collect(OUTPUT, frozen, reader=io,
        regression_verifier=lambda output,value:replay_model(output,value,reader=io))


def accepted(io, frozen, stages):
    return dict(schema='elara.large-exec.formal-results.v1', status='formal_results_complete_pending_independent_verification',
                freeze=io.ref(OUTPUT / 'freeze.json'), baseline=frozen['baseline'], source=frozen['source'], stages=stages,
                formal_acceptance=False, canonical_sources=18, guest_sources=21, network_module_complete=False,
                integration_test_sources=2,integration_test_overlay=frozen['integration_test_overlay'],
                TLS_handshakes=0, provider_executions=0, Windows_network_configuration_changes=0, public_acceptance_connections=0)


def run():
    rejected = 0
    def rejects(call, label):
        nonlocal rejected
        try:
            call()
        except (AssertionError, KeyError, ValueError):
            rejected += 1
            return
        raise AssertionError('cold-entry-model-incorrectly-accepted:' + label)
    io, frozen = fixture(); read_command(io, frozen)
    stages = collect(io, frozen); good = accepted(io, frozen, stages)
    verify.acceptance_contract(good, OUTPUT, frozen, stages, reader=io)
    driver.source_contract(frozen['source'], frozen['source'])
    # Each request/result/stdout/stdin missing or altered must fail through the
    # very same reader used by independent formal verification.
    for suffix in ('-request.json', '-result.json', '.stdout.bin', '.stdin.rs'):
        for action in ('missing', 'tampered'):
            io, frozen = fixture(); path = OUTPUT / 'native' / (LABEL + suffix)
            if action == 'missing':
                del io.files[path]
            else:
                io.files[path] += b' altered'
            rejects(lambda io=io, frozen=frozen: read_command(io, frozen), action + suffix)
    request_changes = [lambda r: r.update(command=r['command'] + ['wrong']), lambda r: r.update(cwd=str(ROOT.parent)),
                       lambda r: r.update(environment_sha256='0' * 64),
                       lambda r: r['selected_environment'].update(RUSTC='WRONG'),
                       lambda r: r['environment'].update(RUSTUP_TOOLCHAIN='WRONG'),
                       lambda r: r.update(stdin=None)]
    result_changes = [lambda r: r.update(exit_code=1), lambda r: r.update(timed_out=True),
                      lambda r: r.update(failure=dict(type='ModelError', message='modeled failure'))]
    for change in request_changes:
        io, frozen = fixture(); value = io.read(OUTPUT / 'native/native.json')
        change_command(io, value, request_change=change)
        rejects(lambda io=io, frozen=frozen, value=value: read_command(io, frozen, value), 'rebound-request-field')
    for change in result_changes:
        io, frozen = fixture(); value = io.read(OUTPUT / 'native/native.json')
        change_command(io, value, result_change=change)
        rejects(lambda io=io, frozen=frozen, value=value: read_command(io, frozen, value), 'rebound-result-field')
    for field, wrong in (('RUSTUP_TOOLCHAIN', 'WRONG_MODEL_TOOLCHAIN'), ('CARGO_TARGET_DIR', str(ROOT)),
                         ('RUST_MIN_STACK', '1'), ('ELARA_LARGE_ELF_PROBE', str(ROOT)),
                         ('RUSTC_WRAPPER', 'WRONG_MODEL_WRAPPER'),
                         ('CARGO_ENCODED_RUSTFLAGS', '--cfg=WRONG_MODEL'),
                         ('UNEXPECTED_MODEL_ENV', 'WRONG_MODEL_VALUE')):
        io, frozen = fixture(); value = io.read(OUTPUT / 'native/native.json')
        def rewrite_env(request, field=field, wrong=wrong):
            request['environment'][field] = wrong
            request['environment_sha256'] = sha(json.dumps(request['environment'], sort_keys=True).encode())
            request['selected_environment'] = execution.selected_environment(request['environment'])
        change_command(io, value, request_change=rewrite_env)
        rejects(lambda io=io, frozen=frozen, value=value: read_command(io, frozen, value), 'self-consistent-wrong-effective-env')
    io, frozen = fixture(); value = io.read(OUTPUT / 'native/native.json')
    def missing_env(request):
        del request['environment']['TMPDIR']
        request['environment_sha256'] = sha(json.dumps(request['environment'], sort_keys=True).encode())
        request['selected_environment'] = execution.selected_environment(request['environment'])
    change_command(io, value, request_change=missing_env)
    rejects(lambda: read_command(io, frozen, value), 'self-consistent-deleted-effective-env')
    for change in (lambda e: e.update(RUSTC_WRAPPER='WRONG_MODEL_WRAPPER'),
                   lambda e: e.pop('TMPDIR')):
        io, frozen = fixture(); changed = dict(frozen['base_environment']); change(changed)
        rejects(lambda: execution.base_environment_contract(changed, frozen['base_environment']), 'frozen-base-environment-drift')
    io, frozen = fixture(); value = io.read(OUTPUT / 'native/native.json')
    def wrong_stdin(request):
        request['stdin'] = io.put(OUTPUT / 'native' / (LABEL + '.stdin.rs'), b'WRONG SOURCE')
    change_command(io, value, request_change=wrong_stdin)
    rejects(lambda: read_command(io, frozen, value), 'rebound-wrong-compiler-stdin')
    for action in ('duplicate', 'dropped', 'unreviewed', 'unconsumed'):
        io, frozen = fixture(); value = io.read(OUTPUT / 'native/native.json')
        if action == 'duplicate':
            value['commands'].append(value['commands'][0])
        elif action == 'dropped':
            value['commands'] = []
        elif action == 'unreviewed':
            io.put(OUTPUT / 'native/rogue-result.json', {})
        else:
            value['commands'].append(io.put(OUTPUT / 'native/unconsumed-result.json', io.read(io.exact(value['commands'][0]))))
        rejects(lambda io=io, frozen=frozen, value=value: read_command(io, frozen, value), action + '-command')
    for name in ('native', 'guest', 'regression'):
        io, frozen = fixture(); del io.files[OUTPUT / name / (name + '.json')]
        rejects(lambda io=io, frozen=frozen: collect(io, frozen), 'missing-real-stage:' + name)
    changes = [('guest', lambda v: v.update(guest_sources=18)),
               ('guest', lambda v: v['scenarios'].pop()),
               ('guest', lambda v: v['scenarios'][0].update(cpu='wrong-cpu')),
               ('native', lambda v: v['controls'].pop()),
               ('native', lambda v: v.update(source=[])),
               ('native', lambda v: v.update(freeze=dict(path='OLD/freeze.json', bytes=0, sha256=sha(b'')))),
               ('regression', lambda v: v['stages'].pop('linux')),
               ('regression', lambda v: v.update(artifacts_root=str(CACHE / 'native/old-execution')))]
    for name, change in changes:
        io, frozen = fixture(); path = OUTPUT / name / (name + '.json'); value = io.read(path); change(value); io.put(path, value)
        rejects(lambda io=io, frozen=frozen: collect(io, frozen), 'altered-current-stage:' + name)
    io, frozen = fixture(); stages = collect(io, frozen); good = accepted(io, frozen, stages)
    for change in (lambda v: v['stages'].pop('guest'), lambda v: v.update(status='milestone_passed'),
                   lambda v: v.update(formal_acceptance=True), lambda v: v.update(source=[]),
                   lambda v: v.update(guest_sources=18), lambda v: v.update(baseline='WRONG_MODEL_CONTEXT'),
                   lambda v:v.update(integration_test_sources=0),
                   lambda v:v.update(integration_test_overlay=[]),
                   lambda v:v['integration_test_overlay'][0].update(path='tests/unreviewed.rs')):
        bad = copy.deepcopy(good); change(bad)
        rejects(lambda bad=bad: verify.acceptance_contract(bad, OUTPUT, frozen, stages, reader=io), 'altered-final-acceptance')
    for bad in ([], frozen['source'] + frozen['source'], [dict(frozen['source'][0], sha256=sha(b'wrong'))]):
        rejects(lambda bad=bad: driver.source_contract(bad, frozen['source']), 'installed-source-closure')
    duplicate = frozen['source'] + frozen['source']
    rejects(lambda: driver.source_contract(duplicate, duplicate), 'duplicate-frozen-source-even-if-self-consistent')
    provenance = {'development-model.rs': [dict(role='development-model-only', sha256=sha(b'model'))]}
    row = dict(path='development-model.rs', sources=provenance['development-model.rs'])
    contracts.source_provenance_contract([row], provenance)
    for rows in ([], [row, row], [dict(row, sources=[])],
                 [dict(row, path='wrong-development-model.rs')]):
        rejects(lambda rows=rows: contracts.source_provenance_contract(rows, provenance), 'canonical-source-provenance')
    positives = 5
    # These go through the real aggregate reader and its delegated role gate.
    # No invented commit/P or executable file is made.
    for exit_code in (0, 33):
        io, frozen = fixture(); path = OUTPUT / 'regression/regression.json'; value=io.read(path)
        change_command(io, value, stage='regression',
            request_change=lambda r:r.update(command=[str(ROOT/'model/qemu-system-x86_64.exe')], expected_exit='original-VM-business-gates'),
            result_change=lambda r,exit_code=exit_code:r.update(exit_code=exit_code))
        io.put(path,value); collect(io,frozen); positives += 1
    for role, expected, code in (('cargo', 'original-VM-business-gates', 33),
            ('qemu-system-x86_64', 'original-VM-business-gates', 255),
            ('ssh', 0, 255), ('cargo', 0, 255)):
        io,frozen=fixture(); path=OUTPUT/'regression/regression.json'; value=io.read(path)
        change_command(io,value,stage='regression',
            request_change=lambda r,role=role,expected=expected:r.update(
                command=[str(ROOT/('model/'+role+'.exe')), '--business'],expected_exit=expected),
            result_change=lambda r,code=code:r.update(exit_code=code))
        io.put(path,value)
        rejects(lambda io=io,frozen=frozen:collect(io,frozen),'aggregate-wrong-regression-variable-role')
    runtime=[dict(path='model/runtime-'+str(i)+'.rs') for i in range(18)]
    docs=[dict(path=name) for name in DOC4]
    tests=[dict(path=name) for name in TEST2]
    tools=[dict(path=(INSTALL_TOOLS/name).relative_to(ROOT).as_posix()) for name in TOOL_NAMES]
    support=[dict(path='model/unchanged.rs',sha256=sha(b'unchanged'))]
    origin={row['path']:sha(b'predecessor') for row in runtime+docs+tests if row['path'] != 'docs/network-completion-plan.md'}
    origin['model/unchanged.rs']=sha(b'unchanged')
    contracts.source_domains(runtime,docs,tests,tools,support,origin); positives += 1
    def domain_bad(change):
        args=copy.deepcopy([runtime,docs,tests,tools,support,origin]);change(args)
        rejects(lambda:contracts.source_domains(*args),'revision7-five-source-domain')
    for change in (lambda a:a[0].append(a[0][0]),lambda a:a[1].pop(),
            lambda a:a[1][0].update(path='docs/unreviewed.md'),lambda a:a[3].pop(),
            lambda a:a[3].append(dict(path='tools/unreviewed.py')),
            lambda a:a[4].append(dict(path=DOC2[0],sha256=sha(b'predecessor'))),
            lambda a:a[4].append(dict(path='model/unrelated.rs',sha256=sha(b'x'))),
            lambda a:a[4][0].update(sha256=sha(b'changed')),
            lambda a:a[5].update({a[3][0]['path']:sha(b'pretend-old-tool')}),
            lambda a:a[5].pop(DOC2[0]),
            lambda a:a[2].pop(),lambda a:a[2].append(a[2][0]),
            lambda a:a[2][0].update(path='tests/unreviewed.rs'),
            lambda a:a[4].append(dict(path=TEST2[0],sha256=sha(b'predecessor'))),
            lambda a:a[5].pop(TEST2[0]),lambda a:a[0].append(a[2].pop()),
            lambda a:a[5].pop('README.md'),
            lambda a:a[5].update({'docs/network-completion-plan.md':sha(b'pretend-old-plan')})):
        domain_bad(change)
    documented = preparation()
    test_manifest_ref=dict(path='model/not-a-real-test-manifest.json',bytes=1,sha256=sha(b'model'))
    test_entries=[dict(path=name,preimage=dict(path='model/preimage-'+str(i),bytes=1,sha256=sha(b'p')),
        candidate=dict(path='model/candidate-'+str(i),bytes=1,sha256=sha(b'c'))) for i,name in enumerate(TEST2)]
    test_manifest=dict(schema='elara.large-exec.integration-test-overlay.v1',
        status='test_source_candidate_not_installed_not_accepted',baseline='MEMORY_ONLY_CONTEXT',
        formal_acceptance=False,files=test_entries,production_writes=0,compilers=0,VM_boots=0,
        Windows_network_configuration_changes=0)
    test_review=dict(schema='elara.large-exec.integration-test-review.v1',
        status='approved_for_source_preparation',reviewed=True,baseline='MEMORY_ONLY_CONTEXT',
        source_manifest=copy.deepcopy(test_manifest_ref),files=[dict(copy.deepcopy(r),reviewed=True) for r in test_entries])
    documented.integration_shape(test_manifest,test_review,'MEMORY_ONLY_CONTEXT',test_manifest_ref);positives+=1
    for change in (lambda a:a[0]['files'].pop(),lambda a:a[0]['files'].append(a[0]['files'][0]),
            lambda a:a[0]['files'][0].update(path='tests/unreviewed.rs'),
            lambda a:a[0]['files'][0].update(extra=True),lambda a:a[0].update(formal_acceptance=True),
            lambda a:a[0].update(baseline='WRONG_CONTEXT'),lambda a:a[0].update(production_writes=1),
            lambda a:a[0].update(compilers=1),lambda a:a[0].update(VM_boots=1),
            lambda a:a[0].update(Windows_network_configuration_changes=1),
            lambda a:a[1].update(reviewed=False),lambda a:a[1]['files'][0].update(reviewed=False),
            lambda a:a[1]['source_manifest'].update(sha256=sha(b'wrong')),
            lambda a:a[1]['files'][0]['candidate'].update(sha256=sha(b'wrong')),
            lambda a:a[1]['files'][0]['preimage'].update(sha256=sha(b'wrong'))):
        args=copy.deepcopy([test_manifest,test_review,'MEMORY_ONLY_CONTEXT',test_manifest_ref]);change(args)
        rejects(lambda args=args:documented.integration_shape(*args),'exact-independent-TEST2-overlay-shape')
    doc_before = {name:None if name == 'docs/network-completion-plan.md' else b'memory-only historical text' for name in DOC4}
    for change in (lambda a:a[0].update({'docs/network-completion-plan.md':b'pretend-old'}),
                   lambda a:a[0].update({'README.md':None})):
        args=copy.deepcopy([doc_before,dict(path='model/reference.json',bytes=1,sha256=sha(b'x'))]);change(args)
        rejects(lambda args=args:documented.documentation_inputs(*args),'DOC4-original-README-new-plan')
    doc_ref = dict(path='model/not-a-real-delivery.json',bytes=1,sha256=sha(b'x'))
    documented.documentation_inputs(doc_before,doc_ref); positives += 1
    for change in (lambda a:a[0].pop(DOC2[0]),lambda a:a[0].update({'docs/unrelated.md':b'x'}),
            lambda a:a[0].update({DOC2[0]:'wrong type'}),
            lambda a:a[0].update({DOC2[0]:documented.DOCUMENTATION_MARKER.encode()}),
            lambda a:a[1].update(sha256='not-a-hash'),lambda a:a[1].update(extra=True),
            lambda a:a[1].update(path='../escape.json')):
        args=copy.deepcopy([doc_before,doc_ref]);change(args)
        rejects(lambda args=args:documented.documentation_inputs(*args),'DOC2-exact-input-contract')
    rejects(lambda:documented.documentation(doc_before,FIXED_C,doc_ref),'DOC2-no-fake-actual-P')
    for raw in (b'# Original title\n\n## Original body\n',
                b'\xef\xbb\xbf# Original title\r\n\r\n## Original body\r\n'):
        notice=b'## Memory-only frozen-contract notice\n\n'
        actual=documented.insert_after_title(raw,notice)
        need(actual.index(notice) > actual.index(b'# Original title')
             and actual.replace(notice,b'',1) == raw,'original-H1-and-body-byte-exact-insertion')
        positives += 1
    for raw in (b'No H1\n\n',b'# Title without blank line\n## Body\n',b''):
        rejects(lambda raw=raw:documented.insert_after_title(raw,b'notice\n\n'),'missing-original-H1-boundary')
    # Reparse attributes must fail even when neither convenience classifier
    # identifies the existing leaf or its parent as a symlink/junction.
    leaf = SOURCE_TOOLS / 'common.py'
    owned(leaf); owned(SOURCE_TOOLS / 'never-created-model.py', exists=False)
    positives += 2
    original_lstat = Path.lstat
    for path, flagged, exists in ((leaf, leaf, True), (leaf, PREP, True),
            (leaf, ROOT, True),
            (SOURCE_TOOLS / 'never-created-model.py', PREP, False)):
        def model_lstat(component, *, flagged=flagged):
            if component == flagged:
                return SimpleNamespace(st_file_attributes=0x400)
            return original_lstat(component)
        with patch.object(Path, 'is_symlink', return_value=False), \
                patch.object(Path, 'is_junction', return_value=False), \
                patch.object(Path, 'lstat', model_lstat):
            rejects(lambda path=path, exists=exists:owned(path, exists=exists),
                    'arbitrary-Windows-reparse-attribute')
    return dict(cold_entry_negative_models=rejected, cold_entry_positive_models=positives,
                in_memory_reader=True, fake_P_created=False, files_written=0, models_are_formal_evidence=False)
