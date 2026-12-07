"""M1 formal-entry candidate. Default --check is pure/read-only."""
from __future__ import annotations
import argparse
import ast
import copy
import io
import zipfile
from common import *
import contracts
import execution
import observer
import toolchain

SCHEMA = 'elara.large-exec.formal-candidate.v1'


def source_contract(actual, expected):
    need(actual == expected and actual
         and len(actual) == len({r['path'] for r in actual}), 'complete-frozen-installed-source-closure')


def snapshot(manifest):
    names = {r['path'] for domain in ('files', 'documentation_overlay', 'integration_test_overlay', 'tooling_sources', 'supporting_sources')
             for r in manifest[domain]}
    for directory in ('src', 'tools'):
        actual = {p.relative_to(ROOT).as_posix() for p in (ROOT / directory).rglob('*')
                  if p.is_file() and p.suffix in ('.rs', '.c', '.h', '.S', '.ld', '.toml', '.lock', '.py')}
        need(actual <= names, 'P-support-closure-missing-current-source:' + directory)
    return [ref(source_path(name)) for name in sorted(names)]


def review_gate(path, manifest_path, baseline):
    value = read(path)
    need(value['schema'] == 'elara.large-exec.formal-candidate-review.v1'
         and value['status'] == 'approved_for_formal_acceptance'
         and value['baseline'] == baseline and value['source_manifest'] == ref(manifest_path)
         and value['candidate_files'] == [row['source'] for row in read(manifest_path)['tooling_sources']]
         and value['reviewed'] is True, 'actual-independent-canonical-and-driver-review')
    return ref(path)


def freeze(args):
    output = fresh_output(args.output)
    manifest, before, after = contracts.canonical(args.manifest, args.baseline, installed=True)
    reviewed = review_gate(args.review, args.manifest, args.baseline)
    provenance = contracts.historical_delivery(args.baseline, args.delivery, before, manifest)
    source = snapshot(manifest)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as z:
        for row in source:
            z.writestr(row['path'], exact(row).read_bytes())
    raw = archive.getvalue()
    tools = toolchain.current()
    _, base_env = execution.environment()
    base_env = toolchain.environment(tools, base_env)
    need(manifest['formatting_layer']['formatter']['rustfmt'] == tools['files']['rustfmt']
         and manifest['formatting_layer']['formatter']['rustup'] == tools['files']['rustup'], 'same-preparation-and-execution-formatter-tools')
    value = dict(schema=SCHEMA + '.freeze', status='frozen_not_executed_not_accepted', baseline=args.baseline,
                 source_manifest=ref(args.manifest), review=reviewed, delivery=ref(args.delivery), provenance=provenance,
                 source=source, candidate_files=bundle(), source_zip=dict(path=(output / 'source.zip').relative_to(ROOT).as_posix(), bytes=len(raw), sha256=sha(raw)),
                 toolchain=tools, base_environment=base_env,
                 canonical_sources=18, guest_sources=21, documentation_sources=4,
                 integration_test_sources=2,integration_test_overlay=manifest['integration_test_overlay'],
                 tooling_sources=manifest['tooling_sources'], formal_acceptance=False,
                 Windows_network_configuration_changes=0, public_acceptance_connections=0)
    need(snapshot(manifest) == source, 'source-stable-before-freeze-write')
    output.mkdir()
    (output / 'artifacts').mkdir()
    write(output / 'source.zip', raw)
    save(output / 'freeze.json', value)
    gate(output, fresh_remote=False)
    print('M1_FORMAL_CANDIDATE_FROZEN_NOT_ACCEPTED', len(source), flush=True)


def gate(output, *, fresh_remote):
    output = owned(output)
    need(output.parent == EXECUTION_ROOT and re.fullmatch('execution-[a-zA-Z0-9_-]+', output.name), 'owned-formal-execution-root')
    frozen = read(output / 'freeze.json')
    need(frozen['schema'] == SCHEMA + '.freeze' and frozen['status'] == 'frozen_not_executed_not_accepted'
         and frozen['formal_acceptance'] is False and frozen['candidate_files'] == bundle(), 'exact-frozen-driver-package')
    toolchain.validate(frozen['toolchain'])
    execution.frozen_environment(frozen)
    manifest_path = exact(frozen['source_manifest'])
    manifest, before, after = contracts.canonical(manifest_path, frozen['baseline'], installed=True)
    need(frozen['canonical_sources'] == 18 and frozen['guest_sources'] == 21
         and frozen['documentation_sources'] == 4 and frozen['tooling_sources'] == manifest['tooling_sources']
         and frozen['integration_test_sources'] == 2
         and frozen['integration_test_overlay'] == manifest['integration_test_overlay'],
         'frozen-exact-runtime18-guest21-DOC4-TEST2-and-persistent-tooling')
    need(manifest['formatting_layer']['formatter']['rustfmt'] == frozen['toolchain']['files']['rustfmt']
         and manifest['formatting_layer']['formatter']['rustup'] == frozen['toolchain']['files']['rustup'], 'frozen-preparation-and-execution-formatter-match')
    need(review_gate(exact(frozen['review']), manifest_path, frozen['baseline']) == frozen['review'], 'frozen-independent-review')
    exact(frozen['delivery'])
    source_contract(snapshot(manifest), frozen['source'])
    archive = exact(frozen['source_zip'])
    with zipfile.ZipFile(archive) as z:
        need(len(z.namelist()) == len(set(z.namelist())) == len(frozen['source'])
             and set(z.namelist()) == {r['path'] for r in frozen['source']}, 'full-frozen-ZIP-roster')
        need(all(z.read(r['path']) == exact(r).read_bytes() for r in frozen['source']), 'frozen-source-ZIP-roundtrip')
    if fresh_remote:
        contracts.historical_delivery(frozen['baseline'], exact(frozen['delivery']), before, manifest)
    else:
        for name in ('HEAD', 'refs/heads/main'):
            need(git('rev-parse', name).decode().strip() == frozen['baseline'], 'actual-local-P-before-freeze-or-execution')
    return frozen, manifest, after


def development_tree():
    prep = preparation()
    prior = read(exact(prep.previous_manifest()))
    _, original_before, _ = prep.prior_proposal(prior['baseline'], installed=False)
    before = {row['path']: original_before[row['path']] for row in prior['files']}
    canonical, _, native = prep.plan(before)
    tree = contracts.test_tree(ROOT)
    tree.update({k: v.decode('utf-8').replace('\r\n', '\n') for k, v in canonical.items() if k.endswith('.rs')})
    return canonical, tree


def check():
    original_inputs()
    for p in sorted(HERE.glob('*.py')):
        ast.parse(p.read_bytes(), filename=str(p))
    canonical, tree = development_tree()
    cases, expanded = contracts.control_cases(tree)
    meta = observer.elf_metadata(); modes = []
    for mode in observer.MODES:
        sources, preimages = observer.proposed_sources(mode, meta, canonical)
        main = sources['src/user_runtime/baremetal/main.rs'].decode('utf-8')
        original = canonical['src/user_runtime/baremetal/main.rs'].decode('utf-8')
        for begin, end in (('#[repr(C, align(64))]\n#[derive(Clone, Copy)]\nstruct Context', '#[repr(C, align(16))]'), ('fn context_for(', 'fn deliver_signal(')):
            need(main[main.index(begin):main.index(end)] == original[original.index(begin):original.index(end)], 'original-Context-FPU-FS-contract')
        for hook in ('large_exec_ring3::prepare(&mut k)', 'large_exec_ring3::observe(k, pid, call, result, m1_before)', 'if k.large_exec.active() { large_exec_ring3::finish(k); }'):
            need(main.count(hook) == 1, 'one-precise-original-syscall-observer-hook')
        raw = observer.boot_archive(observer.MODES[mode][-1])
        need(len(raw) == 1024000 and 1048576 + len(raw) == 2072576 < 2097152, 'same-real-USTAR-data-boundary')
        need(len(sources) == 21 and len(preimages) == 18, 'actual-canonical18-plus-three-observer-sources')
        modes.append(mode)
    killed = 0
    for case in cases:
        a = case['assertion']
        body = ('assertion `left == right` failed\n  left: ' + ('2' if case['name'] == 'leak-owner' else 'deliberately_wrong') + '\n right: ' + a['expected_right']) if a['expected_right'] is not None else 'M1 real 1472 RELA requires LargeRelative'
        for thread_id in ('', ' (18192)'):
            header = "thread '" + case['identity'] + "'" + thread_id + ' panicked at <anon>:' + str(a['first_line']) + ':1:'
            output = 'running 1 test\n' + header + '\n' + body + '\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 999 filtered out; finished in 0s\n'
            good = dict(stdout=output, exit_code=101, timed_out=False)
            contracts.audit_control(good, case)
            bads = [dict(good, exit_code=1), dict(good, timed_out=True), dict(good, stdout=output.replace('panicked at <anon>:', 'panicked at unrelated.rs:')),
                    dict(good, stdout=output.replace('<anon>:' + str(a['first_line']) + ':', '<anon>:999999:')), dict(good, stdout=output.replace(case['identity'], 'other_test')),
                    dict(good, stdout=output.replace('0 passed; 1 failed', '1 passed; 0 failed')),
                    dict(good, stdout=output + header + '\n'),
                    dict(good, stdout=output + "thread 'other' (1) panicked at unrelated.rs:1:1:\n"),
                    dict(good, stdout=output.replace(header, 'prefix ' + header)),
                    dict(good, stdout=output.replace(header, header + ' suffix'))]
            for bad_id in (' ()', ' (0)', ' (-1)', ' (+1)', ' (abc)', ' (1x)', ' (1) (2)', ' (１)', ' (01)'):
                bads.append(dict(good, stdout=output.replace("'" + thread_id + ' panicked at', "'" + bad_id + ' panicked at')))
            if a['expected_right'] is not None:
                bads.append(dict(good, stdout=output.replace('right: ' + a['expected_right'], 'right: WRONG_VARIANT')))
            else:
                bads.append(dict(good, stdout=output.replace('M1 real 1472 RELA requires LargeRelative', 'unrelated assertion')))
            if case['name'] == 'leak-owner':
                for wrong_left in ('0', '1', '3', '20', '-2'):
                    bads.append(dict(good, stdout=output.replace('left: 2', 'left: ' + wrong_left)))
                bads.append(dict(good, stdout=output.replace('right: 1', 'right: 0')))
            for bad in bads:
                try:
                    contracts.audit_control(bad, case)
                except AssertionError:
                    killed += 1
                else:
                    raise AssertionError('wrong-control-model-accepted:' + case['name'])
    for value in (None, '', FIXED_C, 'not-a-commit'):
        try:
            actual_P(value)
        except AssertionError:
            killed += 1
        else:
            raise AssertionError('invalid-P-model-accepted')
    extra = module('m1_formal_pure_checks', HERE / 'checks.py').run()
    print('M1_FORMAL_CANDIDATE_CHECK_OK ' + json.dumps(dict(status='development_models_only_not_accepted', canonical_sources=18, guest_sources=21, guest_modes=modes, designated_controls=len(cases), negative_models=killed, extra_models=extra, source_expansion_bytes=len(expanded.encode()), source_writes=0, compilers=0, VM_boots=0, Git_writes=0, formal_acceptance=False), sort_keys=True), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', choices=('check', 'freeze', 'native', 'guest', 'regression', 'aggregate', 'verify', 'seal'), default='check')
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--baseline'); parser.add_argument('--delivery', type=Path); parser.add_argument('--manifest', type=Path)
    parser.add_argument('--review', type=Path); parser.add_argument('--output', type=Path)
    parser.add_argument('--allow-build-and-vm', action='store_true')
    args = parser.parse_args()
    if args.action == 'check':
        need(all(getattr(args, k) is None for k in ('baseline', 'delivery', 'manifest', 'review', 'output')) and not args.allow_build_and_vm, 'pure-check-no-future-inputs')
        check(); return
    need(not args.check and args.output is not None, 'explicit-action-output')
    if args.action == 'freeze':
        need(all(getattr(args, k) is not None for k in ('baseline', 'delivery', 'manifest', 'review')), 'freeze-four-real-inputs')
        freeze(args); return
    need(all(getattr(args, k) is None for k in ('baseline', 'delivery', 'manifest', 'review')), 'no-ignored-future-inputs-on-stage-actions')
    if args.action in ('native', 'guest', 'regression'):
        need(args.allow_build_and_vm, 'explicit-parent-serialized-execution-authorization')
        need((HERE / (args.action + '.py')).is_file(), 'complete-stage-adapter-required:' + args.action)
        implementation = module('m1_formal_' + args.action, HERE / (args.action + '.py'))
        implementation.run(owned(args.output)); return
    need(not args.allow_build_and_vm, 'read-only-aggregate-verification-and-seal')
    if args.action == 'aggregate':
        module('m1_formal_aggregate', HERE / 'aggregate.py').run(owned(args.output)); return
    implementation = module('m1_formal_verify', HERE / 'verify.py')
    (implementation.run if args.action == 'verify' else implementation.seal)(owned(args.output))


if __name__ == '__main__':
    main()
