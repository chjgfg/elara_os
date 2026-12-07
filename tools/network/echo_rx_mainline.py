"""Frozen IPv4 Echo Reply reader ownership, original charging and fresh guest replay."""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import re
import stat
import zipfile

sys.dont_write_bytecode = True
import build_cache
import cli_socket_diagnostic_mainline as ss
import echo_rx_core_contract as core
import echo_rx_service_contract as service

ROOT, base, n, previous = ss.ROOT, ss.base, ss.n, ss.previous
require, read, save, sha, ref = ss.require, ss.read, ss.save, ss.sha, ss.ref
c_adapter, sdk_inputs, sdk_command = ss.c_adapter, ss.sdk_inputs, ss.sdk_command
c_suites, c_controls, control_marker = ss.c_suites, ss.c_controls, ss.control_marker
SCHEMA = 'elara.echo4-reader-rx-mainline.v1'
BASE = '8b483e85b74ccb980dd4725dd3882542d43464fa'
PRIOR = 'docs/network-cli-socket-diagnostic-mainline-acceptance-2026-12-05.json'
PRIOR_SHA = '98904d094d2fb6137a69d6f5dd90d65e05709f3429ddb997182c477b30555bee'
RECEIPT = ROOT/'docs/network-echo-rx-mainline-acceptance-2026-12-05-r2.json'
LIMITS = [
    'IPv4 unfragmented Echo Reply only; not all ICMP, IPv6 Echo or reassembly ownership',
    'RX attribution is not peer authentication or proof of backend request acceptance',
    'Fresh, Received, revoked, unreadable, unreferenced and unmatched descriptions remain worker-owned',
    'one original Runtime and IoShaper; user copyout is not charged a second RX frame',
    'four new Echo positive boots, two designated source-mutation failures and four original ping regressions',
    'block-device MSI-X coexistence only; no NIC multiqueue, network SMP or public ICMP acceptance',
    'no public connections, Windows network changes, TLS/HTTPS or complete network claim',
]
ADDED_RUST = [*core.ADDED_RUST, *service.ADDED_RUST]
RUST_FILES = list(dict.fromkeys([*core.RUST_FILES, *service.RUST_FILES,
    'src/user_runtime/baremetal/main.rs', 'src/user_runtime/baremetal/external/mod.rs',
    'src/user_runtime/baremetal/external/echo_rx.rs']))


def prior():
    subprocess.run(['git','merge-base','--is-ancestor',BASE,'HEAD'],cwd=ROOT,check=True)
    raw=subprocess.check_output(['git','show',BASE+':'+PRIOR],cwd=ROOT)
    value=json.loads(raw)
    require(hashlib.sha256(raw).hexdigest()==PRIOR_SHA and value['status']=='milestone_passed',
            'echo-rx-committed-prior')
    names=value['native']['identities']
    require(len(names)==len(set(names))==1154,'echo-rx-prior1154-exact-identities')
    return dict(commit=BASE,receipt=PRIOR,sha256=PRIOR_SHA,identities=names)


def snapshot():
    entries=dict(ss.snapshot()['entries'])
    entries['src/network_runtime/sockets/echo/README.md']=sha(ROOT/'src/network_runtime/sockets/echo/README.md')
    entries=dict(sorted(entries.items()))
    return dict(entries=entries,files=len(entries),sha256=hashlib.sha256(
        json.dumps(entries,sort_keys=True,separators=(',',':')).encode()).hexdigest())


def reviewed_cases():
    cases=copy.deepcopy([*ss.RUST_CASES,*core.RUST_CASES,*service.RUST_CASES])
    tree=previous.closure.source_tree()
    for case in cases:
        if 'failure_source' not in case:
            continue
        origin=case['failure_source']; source=tree[origin['file']]
        require(source.splitlines()[origin['line']-1]==origin['anchor'],
                'echo-rx-retained-business-assertion-anchor')
        expanded=ss.expanded_case(tree,case)
        require(expanded.count(origin['anchor'])==1,'echo-rx-unique-retained-business-assertion')
        line=expanded[:expanded.index(origin['anchor'])].count('\n')+1
        case['failure_location']=f'panicked at <anon>:{line}:{origin["column"]}:'
        case['expanded_source_sha256']=hashlib.sha256(expanded.encode()).hexdigest()
    return cases


RUST_CASES=reviewed_cases()


def format_command():
    return ['rustfmt','--check','--edition=2021','--config',
            'reorder_modules=false,skip_children=true',*[ROOT/p for p in RUST_FILES]]


def counts():
    return dict(retained_rust=1154,added_rust=len(ADDED_RUST),shared=1154+len(ADDED_RUST),
                no_std=3,c_suites=15,c_controls=46,retained_rust_controls=9,
                added_rust_controls=len(core.RUST_CASES)+len(service.RUST_CASES),
                rust_controls=len(RUST_CASES),echo_positive_boots=4,echo_failure_boots=2,
                ping_regression_boots=4,guest_boots=10,successful_boots=8,designated_failure_boots=2)


def formal_receipt_ref(path):
    path=Path(path)
    require('..' not in path.parts and path.absolute()==RECEIPT.absolute(),
            'echo-rx-only-authoritative-formal-receipt')
    path=path.absolute()
    require(path.resolve(strict=True)==RECEIPT.absolute(),
            'echo-rx-normal-authoritative-formal-receipt')
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and not
            getattr(info,'st_file_attributes',0)&stat.FILE_ATTRIBUTE_REPARSE_POINT,
            'echo-rx-normal-authoritative-formal-receipt')
    raw=path.read_bytes()
    return dict(path=path.relative_to(ROOT).as_posix(),bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest())


def formal_receipt_controls(output):
    raw=RECEIPT.read_bytes()
    expected=dict(path=RECEIPT.relative_to(ROOT).as_posix(),bytes=len(raw),
                  sha256=hashlib.sha256(raw).hexdigest())
    require(formal_receipt_ref(RECEIPT)==expected,'echo-rx-exact-docs-receipt-reference')
    target=output/'acceptance.json'
    require(target.read_bytes()==raw and ref(target)==dict(
        path=target.relative_to(ROOT).as_posix(),bytes=len(raw),sha256=expected['sha256']),
        'echo-rx-original-target-reference-still-exact')
    rejected=[]
    for name,path in [('neighbor-docs',ROOT/'docs/network.md'),
                      ('same-bytes-target',target),('docs-directory',ROOT/'docs'),
                      ('target-directory',output),
                      ('parent-component',RECEIPT.parent/'..'/'docs'/RECEIPT.name)]:
        try:
            formal_receipt_ref(path)
        except AssertionError as error:
            require(str(error)=='echo-rx-only-authoritative-formal-receipt',
                    'echo-rx-designated-formal-reference-rejection:'+name)
            rejected.append(dict(name=name,gate=str(error)))
        else:
            raise AssertionError('accepted non-authoritative formal receipt:'+name)
    try:
        ref(RECEIPT)
    except AssertionError as error:
        require(str(error)=='evidence below current target',
                'echo-rx-original-target-only-reference-not-widened')
    else:
        raise AssertionError('artifact reference accepted docs receipt')
    return dict(exact_docs_reference=expected,rejected=rejected,
                original_target_reference=ref(target),original_ref_rejects_docs=True)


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
            'exact retained 1154 and reviewed new shared identities')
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
    print('ECHO_RX_NATIVE_OK shared='+str(len(names))+' retained=1154 added='+str(len(ADDED_RUST))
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
            and len(value['c_native']) == len(suites) == 15 and len(value['c_controls']) == len(controls) == 46,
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


def expanded_case(tree,case):
    changed=dict(tree)
    for edit in [case,*case.get('additional_changes',[])]:
        require(changed[edit['file']].count(edit['old'])==1,'echo-rx-unique-real-mechanism:'+case['name'])
        changed[edit['file']]=changed[edit['file']].replace(edit['old'],edit['new'],1)
    return previous.closure.inline(changed)


def rust_controls(output,native_path):
    before=snapshot(); native_value=read(native_path); audit_native(native_value,before)
    tree=previous.closure.source_tree(); flags=base.native_base.dependency_flags(native_value['dependency'])
    def execute(case):
        source=expanded_case(tree,case); dest=output/(case['name']+'.exe')
        built=n.run(base.rust_command('-',dest,flags),source=source,env=base.environment(),timeout=900)
        ran=n.run([dest,case['test'],'--exact','--nocapture'],expected=101,env=base.environment())
        record=dict(case=case,build=built,run=ran,artifact=ref(dest),source_sha256=hashlib.sha256(source.encode()).hexdigest())
        audit_rust_control(record,case,tree,flags); return record
    results=[]
    with ThreadPoolExecutor(max_workers=3) as executor:
        for result in executor.map(execute,RUST_CASES):
            results.append(result); save(output/'progress.json',results)
    require(before==snapshot(),'echo-rx-controls-only-in-memory-mutations')
    value=dict(schema=SCHEMA+'.controls',source=before,results=results)
    save(output/'controls.json',value); print('ECHO_RX_RUST_CONTROLS_OK compiled='+str(len(RUST_CASES))+' designated101='+str(len(RUST_CASES)),flush=True)


def audit_rust_control(record,case,tree,flags):
    dest=ROOT/record['artifact']['path']; run=record['run']; test=case['test']
    assertions=case.get('assertions',[case['assertion'],case.get('secondary_assertion','')])
    require(record['case']==case and record['build']['exit']==0 and run['exit']==101
            and record['build']['command']==list(map(str,base.rust_command('-',dest,flags)))
            and run['command']==[str(dest),test,'--exact','--nocapture']
            and 'test '+test+' ... FAILED' in run['output'] and '0 passed; 1 failed' in run['output']
            and all(marker in run['output'] for marker in assertions),'echo-rx-designated-compiled-rust-failure:'+case['name'])
    expanded=expanded_case(tree,case)
    require(record['source_sha256']==hashlib.sha256(expanded.encode()).hexdigest()
            and record['artifact']==ref(dest),'echo-rx-rust-control-exact-source-artifact')
    if 'failure_location' in case:
        origin=case['failure_source']; lines=tree[origin['file']].splitlines()
        require(lines[origin['line']-1]==origin['anchor'] and expanded.count(origin['anchor'])==1
                and origin['column']==origin['anchor'].index('unwrap')+1,'echo-rx-designated-rust-failure-source-anchor')
        line=expanded[:expanded.index(origin['anchor'])].count('\n')+1
        require(case['failure_location']==f'panicked at <anon>:{line}:{origin["column"]}:'
                and case['failure_location'] in run['output']
                and record['source_sha256']==case['expanded_source_sha256'],'echo-rx-designated-rust-failure-exact-location')


def artifacts(output):
    return {p.relative_to(ROOT).as_posix():dict(bytes=p.stat().st_size,sha256=sha(p))
            for p in sorted(output.rglob('*')) if p.is_file() and p not in
            (output/'acceptance.json',output/'verification.json',output/'delivery.json')}


def guest_modules():
    import echo_rx_guest as guest
    import echo_rx_ping as ping
    return guest, ping


def check_contract():
    baseline=prior()
    require(core.ADDED_RUST and service.ADDED_RUST and
            len(ADDED_RUST)==len(set(ADDED_RUST)) and
            not set(ADDED_RUST)&set(baseline['identities']),
            'echo-rx-exact-independent-new-test-identities')
    require(core.RUST_CASES and service.RUST_CASES and
            len({c['name'] for c in RUST_CASES})==len(RUST_CASES),
            'echo-rx-reviewed-unique-mechanism-controls')
    require([c['name'] for c in RUST_CASES[:9]]==[c['name'] for c in ss.RUST_CASES],
            'echo-rx-retained-nine-ss-business-controls')
    tree=previous.closure.source_tree()
    for case in RUST_CASES:
        expanded_case(tree,case)
        require(case['test'] in [*baseline['identities'],*ADDED_RUST],
                'echo-rx-control-selects-real-reviewed-test')
        require(case['assertion'] and case['old']!=case['new'],
                'echo-rx-control-has-effective-mechanism-and-business-failure')
    for name in RUST_FILES:
        require((ROOT/name).is_file(),'echo-rx-existing-format-input:'+name)
    c_suites(); c_controls()
    guest,ping=guest_modules()
    for module,names in [(guest,('run','validate','preflight','run_controls','validate_controls','controls_preflight')),
                         (ping,('run','validate','preflight'))]:
        require(all(callable(getattr(module,name,None)) for name in names),
                'echo-rx-complete-guest-api:'+module.__name__)
    result=dict(status='runner_input_contract_passed',baseline=BASE,counts=counts(),
                source=snapshot(),guest_boots=0)
    print('ECHO_RX_CONTRACT_OK '+json.dumps(result['counts'],sort_keys=True),flush=True)
    return result


def freeze(output):
    require(not output.exists(),'echo-rx-fresh-formal-output')
    check_contract()
    source=snapshot()
    protected=read(ROOT/PRIOR)['protected_shell']
    previous.previous.protection(protected)
    output.mkdir(parents=True)
    index=output/'index-before.md'
    index.write_bytes((ROOT/'docs/network-resume.md').read_bytes())
    archive=output/'frozen-sources.zip'
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED) as bundle:
        for name,digest in source['entries'].items():
            payload=(ROOT/name).read_bytes()
            require(hashlib.sha256(payload).hexdigest()==digest,'echo-rx-stable-source-during-freeze')
            bundle.writestr(name,payload)
    save(output/'frozen.json',dict(schema=SCHEMA+'.freeze',source=source,prior=prior(),
        added_rust=ADDED_RUST,rust_cases=RUST_CASES,counts=counts(),protected_shell=protected,
        archive=ref(archive),index_before=ref(index)))
    frozen(output)
    print('ECHO_RX_FREEZE_OK source='+source['sha256']+' files='+str(source['files']),flush=True)


def frozen(output):
    value=read(output/'frozen.json')
    require(value['schema']==SCHEMA+'.freeze' and value['source']==snapshot()
            and value['prior']==prior() and value['added_rust']==ADDED_RUST
            and value['rust_cases']==RUST_CASES and value['counts']==counts(),
            'echo-rx-exact-frozen-inputs')
    previous.previous.protection(value['protected_shell'])
    require(value['index_before']==ref(output/'index-before.md'),'echo-rx-original-delivery-index')
    path=ROOT/value['archive']['path']
    require(value['archive']==ref(path),'echo-rx-frozen-zip-artifact')
    with zipfile.ZipFile(path) as bundle:
        require(bundle.namelist()==list(value['source']['entries']),'echo-rx-frozen-zip-roster')
        for name,digest in value['source']['entries'].items():
            require(hashlib.sha256(bundle.read(name)).hexdigest()==digest,
                    'echo-rx-frozen-source-byte-roundtrip')
    return value


def guest_run(output):
    require(not output.exists(),'echo-rx-fresh-guest-stage')
    output.mkdir()
    guest,ping=guest_modules()
    guest.run(output/'echo')
    guest.run_controls(output/'echo-controls')
    ping.run(output/'ping')
    value=dict(schema=SCHEMA+'.guests',source=snapshot(),
               echo=read(output/'echo/guest.json'),
               echo_controls=read(output/'echo-controls/controls.json'),
               ping=read(output/'ping/ping.json'))
    guest_preflight(value)
    guest_validate(value)
    save(output/'guest.json',value)
    print('ECHO_RX_GUEST_STAGE_OK echo_positive=4 echo_designated_failure=2 ping=4',flush=True)


def guest_preflight(value):
    guest,ping=guest_modules()
    require(value['schema']==SCHEMA+'.guests','echo-rx-guest-composite-schema')
    guest.preflight(value['echo'])
    guest.controls_preflight(value['echo_controls'])
    ping.preflight(value['ping'])


def guest_validate(value):
    guest_preflight(value)
    guest,ping=guest_modules()
    current=snapshot()
    require(all(value[key]['source']==current for key in ('echo','echo_controls','ping'))
            and value['source']==current,'echo-rx-all-ten-guests-same-source')
    guest.validate(value['echo'])
    guest.validate_controls(value['echo_controls'])
    ping.validate(value['ping'])


def preflight(value):
    require(value['schema']==SCHEMA and value['status']=='milestone_passed',
            'echo-rx-formal-schema-status')
    require(value['host_network_configuration_changes'] is False
            and value['public_network_connections']==0,'echo-rx-formal-host-boundary')
    require(value['counts']==counts() and value['limits']==LIMITS,'echo-rx-formal-counts-limits')
    nv=value['native']
    require(len(nv['identities'])==len(set(nv['identities']))==counts()['shared']
            and nv['added']==sorted(ADDED_RUST) and len(nv['no_std'])==3
            and len(nv['c_native'])==15 and len(nv['c_controls'])==46,
            'echo-rx-formal-native-roster')
    controls=value['controls']['results']
    require([r['case'] for r in controls]==RUST_CASES
            and all(r['build']['exit']==0 and r['run']['exit']==101 for r in controls),
            'echo-rx-formal-compiled-necessity-roster')
    guest_preflight(value['guest'])


def validate(value,output):
    preflight(value)
    current=frozen(output)
    require(value['source']==current['source'] and value['baseline']==prior()
            and value['protected_shell']==current['protected_shell']
            and value['index_before']==current['index_before'],
            'echo-rx-formal-frozen-source-baseline')
    audit_native(value['native'],value['source'])
    controls=value['controls']
    require(controls['schema']==SCHEMA+'.controls' and controls['source']==value['source'],
            'echo-rx-formal-controls-source')
    tree=previous.closure.source_tree()
    flags=base.native_base.dependency_flags(value['native']['dependency'])
    for record,case in zip(controls['results'],RUST_CASES):
        audit_rust_control(record,case,tree,flags)
    require(value['guest']['source']==value['source'],'echo-rx-formal-guest-source')
    guest_validate(value['guest'])
    require(value['artifacts']==artifacts(output),'echo-rx-formal-all-artifact-shas')


def receipt_controls(value,output):
    def changed(path,replacement):
        result=copy.deepcopy(value); cursor=result
        for component in path[:-1]:
            cursor=cursor[component]
        cursor[path[-1]]=replacement
        return result
    mutations=[
        ('schema',('schema',),'invalid','echo-rx-formal-schema-status'),
        ('status',('status',),'native_development_passed','echo-rx-formal-schema-status'),
        ('host-config',('host_network_configuration_changes',),True,'echo-rx-formal-host-boundary'),
        ('public',('public_network_connections',),1,'echo-rx-formal-host-boundary'),
        ('count',('counts','guest_boots'),9,'echo-rx-formal-counts-limits'),
        ('scope',('limits',),[],'echo-rx-formal-counts-limits'),
        ('native-identity',('native','identities'),value['native']['identities'][:-1],'echo-rx-formal-native-roster'),
        ('no-std',('native','no_std'),value['native']['no_std'][:-1],'echo-rx-formal-native-roster'),
        ('c-suite',('native','c_native'),value['native']['c_native'][:-1],'echo-rx-formal-native-roster'),
        ('c-control',('native','c_controls'),value['native']['c_controls'][:-1],'echo-rx-formal-native-roster'),
        ('rust-control',('controls','results'),value['controls']['results'][:-1],'echo-rx-formal-compiled-necessity-roster'),
        ('compile-error-not-control',('controls','results',0,'build','exit'),1,'echo-rx-formal-compiled-necessity-roster'),
        ('panic-not-designated',('controls','results',0,'run','exit'),1,'echo-rx-formal-compiled-necessity-roster'),
        ('source',('source','sha256'),'0'*64,'echo-rx-formal-frozen-source-baseline'),
        ('baseline',('baseline','commit'),'0'*40,'echo-rx-formal-frozen-source-baseline'),
        ('protected',('protected_shell',),{},'echo-rx-formal-frozen-source-baseline'),
        ('index',('index_before','sha256'),'0'*64,'echo-rx-formal-frozen-source-baseline'),
        ('controls-source',('controls','source','sha256'),'0'*64,'echo-rx-formal-controls-source'),
        ('guest-source',('guest','source','sha256'),'0'*64,'echo-rx-formal-guest-source'),
        ('artifact-manifest',('artifacts',),{},'echo-rx-formal-all-artifact-shas'),
        ('echo-zig',('guest','echo','zig'),'invalid','echo-exact-tool:zig'),
        ('echo-qemu',('guest','echo','qemu'),'invalid','echo-exact-tool:qemu'),
        ('negative-zig',('guest','echo_controls','zig'),'invalid','echo-exact-tool:zig'),
        ('negative-qemu',('guest','echo_controls','qemu'),'invalid','echo-exact-tool:qemu'),
        ('negative-case-zig',('guest','echo_controls','cases',0,'zig'),'invalid','echo-negative-matching-tools'),
        ('negative-case-qemu',('guest','echo_controls','cases',0,'qemu'),'invalid','echo-negative-matching-tools'),
    ]
    rejected=[]
    for name,path,replacement,gate in mutations:
        candidate=changed(path,replacement)
        require(candidate!=value,'echo-rx-effective-receipt-control:'+name)
        try:
            validate(candidate,output)
        except AssertionError as error:
            require(str(error)==gate,'echo-rx-designated-receipt-rejection:'+name+':'+str(error))
            rejected.append(dict(name=name,gate=gate))
        else:
            raise AssertionError('accepted Echo RX receipt mutation:'+name)
    return rejected


def formal(stage,output,receipt):
    require(receipt is not None,'echo-rx-explicit-formal-receipt')
    receipt=receipt.resolve()
    require(receipt==RECEIPT.resolve(),'echo-rx-only-authoritative-formal-receipt')
    if stage=='aggregate':
        require(not receipt.exists(),'echo-rx-new-formal-receipt-only')
        current=frozen(output)
        value=dict(schema=SCHEMA,status='milestone_passed',source=current['source'],baseline=prior(),
            protected_shell=current['protected_shell'],index_before=current['index_before'],
            native=read(output/'native/native.json'),controls=read(output/'controls/controls.json'),
            guest=read(output/'guest/guest.json'),counts=counts(),limits=LIMITS,
            host_network_configuration_changes=False,public_network_connections=0,artifacts=artifacts(output))
        validate(value,output)
        negative=receipt_controls(value,output)
        save(output/'acceptance.json',value)
        save(receipt,value)
        formal_receipt_controls(output)
    else:
        value=read(receipt)
        validate(value,output)
        negative=receipt_controls(value,output)
        require(read(output/'acceptance.json')==value,'echo-rx-independent-receipt-roundtrip')
        save(output/'verification.json',dict(schema=SCHEMA+'.verification',
            status='independent_replay_passed',receipt=formal_receipt_ref(receipt),source=value['source'],
            counts=counts(),receipt_controls=negative,
            formal_receipt_reference_controls=formal_receipt_controls(output),
            host_network_configuration_changes=False,
            public_network_connections=0))
    print('ECHO_RX_'+stage.upper()+'_OK shared='+str(counts()['shared'])+
          ' boots=10 controls='+str(len(negative)),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage',choices=('check','freeze','native','controls','guest','aggregate','verify'),required=True)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--receipt',type=Path)
    args=parser.parse_args()
    if args.stage=='check':
        check_contract()
        return
    require(args.output is not None,'echo-rx-explicit-formal-output')
    output=previous.owned(args.output)
    build_cache.checked_cache(build_cache.CACHE_ROOT)
    n.environment=base.environment
    if args.stage=='freeze':
        freeze(output)
        return
    frozen(output)
    if args.stage in ('aggregate','verify'):
        formal(args.stage,output,args.receipt)
        return
    destination=output/args.stage
    require(not destination.exists(),'echo-rx-fresh-stage-destination')
    if args.stage=='guest':
        guest_run(destination)
    else:
        destination.mkdir()
        n.OUT=destination
        if args.stage=='native':
            native(destination)
        else:
            rust_controls(destination,output/'native/native.json')
    frozen(output)
    print('ECHO_RX_STAGE_OK stage='+args.stage,flush=True)


if __name__=='__main__':
    main()
