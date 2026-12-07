"""Pure negative models; these are not execution or acceptance evidence."""
from __future__ import annotations
import copy
from types import SimpleNamespace
from unittest.mock import patch
from common import *
import guest
import native
import observer
import contracts


def must_reject(call, message):
    try:
        call()
    except (AssertionError, KeyError, ValueError):
        return 1
    raise AssertionError('bad-development-model-accepted:' + message)


def observation(mode, cpu):
    context = 'xsave-avx' if cpu == 'max' else 'fxsave-sse'
    lines = ['CONTEXT_MODE ' + context]
    allowed = mode == 'allowed'
    if allowed:
        for i in range(3):
            lines.extend([f'M1_RING3_IMAGE index={i} pid={i + 2} LOAD_sha256=4 RELATIVE=1472 snapshot_heap_after=100',
                          f'M1_RING3_EXACT_ENTRY index={i} pid={i + 2} read0=unavailable provider_executions=0'])
        variants = [('17', '1022464', 'Return(2)'), ('17', '1022464', 'Return(3)'),
                    ('18', '0', 'Error(NotFound)'), ('18', '1022464', 'Replaced(Boot { pid: Pid(4), model: true })')]
    else:
        cost = str(observer.MODES[mode][4]); error = 'Permission' if mode in ('no-execute', 'no-actor') else 'Invalid'
        variants = [('17', cost, 'Error(' + error + ')'), ('18', cost, 'Error(' + error + ')')]
    lines.extend('M1_RING3_PATH number=' + number + ' pid=1 issued=' + cost + ' settled=' + cost + ' result=' + result for number, cost, result in variants)
    lines.append('M1_RING3_OK mode=' + mode + ' images=' + str(3 if allowed else 0) +
                 ' RELA_per_image=1472 original_pool_reclaimed=true heap_reclaimed=true provider_executions=0 TLS_handshakes=0')
    return dict(stdout='\n'.join(lines) + '\n', exit_code=33, timed_out=False)


def reviewed_blob_models():
    """Exercise the real binder and wrapper with only memory-backed I/O."""
    prep = preparation(); old = prep.FORMATTED.OLD
    name = 'Cargo.toml'; raw = b'one\r\ntwo\n'
    stored = raw.replace(b'\r\n', b'\n')
    oid = hashlib.sha1(b'blob ' + str(len(stored)).encode()
                       + b'\0' + stored).hexdigest()
    reference = dict(path=name, bytes=len(raw), sha256=sha(raw))
    row = dict(reference, reviewed=True)
    index = ('100644 ' + oid + ' 0\t' + name + '\0').encode()
    memory = dict(raw=raw, index=index)
    tree = ('100644 blob ' + oid + '\t' + name + '\0').encode()
    def reader(*args):
        if args == ('ls-tree', '-z', 'memory-P', '--', name):
            return tree
        if args == ('cat-file', 'blob', oid):
            return stored
        if args == ('ls-files', '--stage', '-z', '--', name):
            return memory['index']
        raise AssertionError('unexpected-memory-only-Git-call:' + repr(args))
    def bind(rows=None):
        return prep.bind_reviewed_commit_blobs(
            'memory-P', [row] if rows is None else rows, [name])
    rejected = 0
    with patch.object(prep, 'ref', return_value=reference), \
            patch.object(prep, 'source_path', return_value=SimpleNamespace(
                read_bytes=lambda: memory['raw'])), \
            patch.object(old, 'git', side_effect=reader):
        need(bind()[0]['representation'] == 'crlf_to_lf',
             'real-reviewed-binder-memory-positive')
        rejected += must_reject(
            lambda: bind([dict(row, sha256='0' * 64)]), 'original-review-SHA')
        for changed in (stored, raw.replace(b'one', b'ONE')):
            memory['raw'] = changed
            rejected += must_reject(bind, 'reviewed-A-B-A-read-window')
        memory['raw'] = raw
        for changed in (index.replace(b' 0\t', b' 1\t'), index + index,
                index.replace(b'100644', b'100755'),
                index.replace(oid.encode(), b'0' * 40)):
            memory['index'] = changed
            rejected += must_reject(bind, 'unique-matching-stage-zero-index')
    original = old.bind_current_commit_blobs
    def successful(*args):
        need(old.bind_current_commit_blobs is prep.bind_reviewed_commit_blobs,
             'wrapper-installs-exact-reviewed-binder')
        return ('memory-frozen', 'memory-provenance')
    with patch.object(old, 'delivered', side_effect=successful):
        need(prep.delivered('memory-P', 'memory-delivery')
             == ('memory-frozen', 'memory-provenance'), 'wrapper-return-exact')
    need(old.bind_current_commit_blobs is original, 'wrapper-success-restores')
    class ExpectedFailure(RuntimeError):
        pass
    def failing(*args):
        successful(*args)
        raise ExpectedFailure('deliberate-original-gate-failure')
    with patch.object(old, 'delivered', side_effect=failing):
        try:
            prep.delivered('memory-P', 'memory-delivery')
        except ExpectedFailure:
            rejected += 1
        else:
            raise AssertionError('wrapper-swallowed-original-failure')
    need(old.bind_current_commit_blobs is original, 'wrapper-failure-restores')
    return rejected



def complete_test_root_models():
    """No compilers: exercise the same complete roots and artifact parser."""
    tree = contracts.test_tree(ROOT); rejected = 0
    for large in (False, True):
        root = contracts.file_test_root(tree, large=large)
        expanded = contracts.expanded_test_root(tree, large=large)
        need(all('pub mod ' + name + ';' in root for name in
                 ('memory', 'runtime_policy', 'device', 'timekeeping', 'network', 'user_runtime', 'network_runtime')),
             'complete-original-and-current-module-test-root')
        need(('static ALLOCATOR:' in root) == large and len(expanded) > len(root),
             'only-large-root-adds-original-measured-allocator')
        for name in ('device', 'timekeeping', 'network', 'network_runtime'):
            broken = dict(tree); del broken['src/' + name + '/mod.rs']
            rejected += must_reject(lambda broken=broken, large=large:
                contracts.test_root(broken, large=large), 'missing-complete-test-module')
    import tomllib
    packages = tomllib.loads((ROOT / 'Cargo.lock').read_text('utf-8'))['package']
    selected = [('smoltcp', '0.14.0'), ('bitflags', '1.3.2'), ('byteorder', '1.5.0'),
                ('cfg-if', '1.0.5'), ('heapless', '0.9.4'), ('hash32', '0.3.1'),
                ('managed', '0.8.0'), ('stable_deref_trait', '1.2.1')]
    items = []
    for name, version in selected:
        need(any(p['name'] == name and p['version'] == version for p in packages), 'model-actual-locked-package')
        items.append(dict(reason='compiler-artifact', package_id='memory#' + name + '@' + version,
            target=dict(name=name.replace('-', '_'), kind=['lib']), profile=dict(test=False), features=[],
            filenames=[str(CACHE / 'native/debug/deps' / ('lib' + name + '.rlib'))]))
    def parse(values):
        return contracts.protocol_dependencies(dict(stdout='\n'.join(json.dumps(item) for item in values)), PREP / 'model-evidence/native')
    def memory_ref(path):
        return dict(path=Path(path).relative_to(ROOT).as_posix(), bytes=1, sha256='a' * 64)
    with patch.object(contracts, 'owned', side_effect=lambda path, **_: Path(path)), \
            patch.object(contracts, 'ref', side_effect=memory_ref), \
            patch.object(contracts, 'exact', side_effect=lambda row: ROOT / row['path']):
        need(len(parse(items)['libraries']) == 8, 'complete-eight-protocol-rlib-model')
        script = copy.deepcopy(next(item for item in items if '#heapless@' in item['package_id']))
        script['target'] = dict(name='build-script-build', kind=['custom-build'])
        script['filenames'] = [str(CACHE / 'native/debug/build/heapless-model/build-script-build.exe')]
        need(parse(items + [script]) == parse(items), 'library-and-custom-build-same-package-model')
        counterfeit = copy.deepcopy(script)
        counterfeit['target']['name'] = 'heapless'
        counterfeit['filenames'] = next(item['filenames'] for item in items if '#heapless@' in item['package_id'])
        bads = [items[1:], items + [items[0]],
                [item for item in items if '#heapless@' not in item['package_id']] + [counterfeit]]
        wrong = copy.deepcopy(items); wrong[0]['package_id'] = 'memory#smoltcp@0.13.0'; bads.append(wrong)
        wrong = copy.deepcopy(items); wrong[0]['features'] = ['std']; bads.append(wrong)
        wrong = copy.deepcopy(items); wrong[1]['filenames'] = [str(ROOT / 'target/other/libbitflags.rlib')]; bads.append(wrong)
        wrong = copy.deepcopy(items); wrong[2]['profile']['test'] = True; bads.append(wrong)
        for bad in bads:
            rejected += must_reject(lambda bad=bad: parse(bad), 'protocol-identity-closure-or-cache-root')
    return rejected

def run():
    rejected = reviewed_blob_models() + complete_test_root_models()
    raw = b'one\r\ntwo\n'
    stored = raw.replace(b'\r\n', b'\n')
    need(historical_blob_representation(raw, raw) == 'exact_raw'
         and historical_blob_representation(raw, stored) == 'crlf_to_lf',
         'two-explicit-historical-Git-text-representations')
    for bad in (b'one\ntampered\n', b'one\rtwo\n', raw + b'\n',
                b'one\r\ntwo\r\n'):
        rejected += must_reject(
            lambda bad=bad: historical_blob_representation(raw, bad),
            'historical-byte-or-line-ending-tamper')
    name = 'Cargo.toml'
    oid = hashlib.sha1(b'blob ' + str(len(stored)).encode()
                       + b'\0' + stored).hexdigest()
    tree = ('100644 blob ' + oid + '\t' + name + '\0').encode()
    def reader(*args):
        return tree if args[0] == 'ls-tree' else stored
    need(bind_historical_blob('development-read-model', name, raw,
         reader=reader)['representation'] == 'crlf_to_lf',
         'actual-historical-tree-reader-model')
    for bad_tree, bad_blob in ((tree + tree, stored),
            (tree.replace(b'100644', b'120000'), stored),
            (tree.replace(b'Cargo.toml', b'other.toml'), stored),
            (tree, stored + b'tampered'),
            (tree.replace(oid.encode(), b'0' * 40), stored)):
        def bad_reader(*args, tree=bad_tree, blob=bad_blob):
            return tree if args[0] == 'ls-tree' else blob
        rejected += must_reject(
            lambda: bind_historical_blob('development-read-model', name,
                raw, reader=bad_reader), 'historical-tree-or-blob-tamper')
    listing = dict(stdout='alpha: test\nbeta: test\n')
    output = dict(stdout='test alpha ... ok\ntest beta ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0s\n')
    need(native.audit_suite(listing, output) == ['alpha', 'beta'], 'positive-all-tests-model')
    bads = [output['stdout'].replace('test beta ... ok\n', ''), output['stdout'].replace('beta', 'gamma'),
            output['stdout'].replace('0 failed', '1 failed'), output['stdout'].replace('0 ignored', '1 ignored'),
            output['stdout'].replace('2 passed', '1 passed'), output['stdout'] + 'test beta ... ok\n',
            output['stdout'] + 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured;\n']
    for text in bads:
        rejected += must_reject(lambda text=text: native.audit_suite(listing, dict(stdout=text)), 'native-suite')
    for mode, cpu in guest.BOOTS:
        good = observation(mode, cpu); guest.audit_observation(good, mode, cpu)
        bads = [dict(good, exit_code=0), dict(good, timed_out=True),
                dict(good, stdout=good['stdout'].replace('CONTEXT_MODE ', 'CONTEXT_MISSING ')),
                dict(good, stdout=good['stdout'].replace('heap_reclaimed=true', 'heap_reclaimed=false')),
                dict(good, stdout=good['stdout'].replace('TLS_handshakes=0', 'TLS_handshakes=1')),
                dict(good, stdout=good['stdout'] + 'ATA_ERROR\n'),
                dict(good, stdout=good['stdout'].replace('number=18', 'number=19', 1)),
                dict(good, stdout=good['stdout'].replace('settled=', 'not_settled=', 1)),
                dict(good, stdout=good['stdout'].replace('result=', 'result=WRONG', 1))]
        if mode == 'allowed':
            bads.extend([dict(good, stdout=good['stdout'].replace('M1_RING3_EXACT_ENTRY index=2', 'OTHER index=2')),
                         dict(good, stdout=good['stdout'].replace('Error(NotFound)', 'Error(Permission)'))])
        else:
            bads.append(dict(good, stdout=good['stdout'].replace(' images=0', ' images=3')))
        for bad in bads:
            rejected += must_reject(lambda bad=bad, mode=mode, cpu=cpu: guest.audit_observation(bad, mode, cpu), 'guest-observation:' + mode + ':' + cpu)
    source=ROOT/'not-written-controller-source'
    correct='-Wl,--build-id=none,-s,-T,'+(source/'src/user_runtime/apps/link.ld').as_posix()
    guest.controller_linker_argument(correct,source)
    for wrong in (correct.replace('-T,','-T'),correct.replace('-T,','-T='),
                  correct.replace('link.ld','other.ld'),correct.replace('/',chr(92)),correct+',extra'):
        rejected+=must_reject(lambda wrong=wrong:guest.controller_linker_argument(wrong,source),'controller-linker-exact-separate-token')
    staged_source=PREP/'linker-arguments-r9-r1/kernel-preflight/source'
    actual=guest.controller_source(staged_source)
    expected=(PREP/'linker-arguments-r9-r1/controller-window-preflight/controller.c').read_bytes()
    need(actual==expected and b'heap,257)!=-EL_INVALID' in actual and b'heap,220)!=-EL_INVALID' in actual
         and b'heap,256)!=-EL_INVALID' in actual and b'heap,219)!=heap' in actual, 'actual-proven-controller-window-overlay')
    cold = module('m1_actual_cold_entry_models', HERE / 'cold_checks.py').run()
    return dict(extra_negative_models=rejected, cold_entry_models=cold, positive_guest_models=6, complete_suite_models=1,
                models_are_formal_evidence=False, compilers=0, VM_boots=0, production_source_writes=0)
