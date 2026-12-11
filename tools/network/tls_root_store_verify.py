"""Independent root-store evidence audit, tamper rejection and exact reimport."""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode=True
import tls_provider_verify as base
import tls_time_verify as prior

ROOT=base.ROOT
require,sha,load=base.require,base.sha,base.load
PIN='76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d'
PROFILES=[['roots-avx','max',2],['roots-sse','max,-avx,-avx2,-xsave',2]]


def root_log(run,case,cpu,original,warm=False):
    text,cmd=run['stdout'],run['command']
    require(run['exit_code']==33,'root guest exit33')
    base.fixed_vm_command(cmd)
    for key,value in [('-m','20M'),('-smp','2'),('-net','none'),('-cpu',cpu)]:
        require(cmd[cmd.index(key)+1]==value,'fixed root VM '+key)
    require(not re.search(r'^FAIL(?:\s|$)|TLS_STACK_CLOBBER|ATA_ERROR',text,re.M),'no root guest failure')
    require(re.findall(r'^PASS (\S+)',text,re.M)==original[:-1]+
            ['ring3_mbedtls_provider_drbg_clienthello_reclaim']+original[-1:],'full root scenario sequence')
    require('USER_ACCEPTANCE_OK' in text and 'SDK_ALLOC_CAPACITY_OK slots=128' in text,'original SDK and final acceptance')
    require(('DATA_RETAINED' if warm else 'DATA_CREATED') in text,'real root cold/warm disk')
    if warm:require('DATA_CREATED' not in text,'warm data not recreated')
    require('CONTEXT_MODE '+('fxsave-sse' if '-xsave' in cpu else 'xsave-avx') in text,'root CPU context')
    require(len(re.findall(r'^TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion rtc_writes=0 unix=\d+$',text,re.M))==1,'explicit fixture time')
    require(re.search(r'^TLS_TIME_GATE error=0 expected=0 generation=1 uncertainty_ns=\d+ source=2$',text,re.M),'time admission')
    rows=re.findall(r'^TLS_PROVIDER (.*)$',text,re.M)
    require(len(rows)==1,'one provider report')
    fields={key:int(value) for key,value in re.findall(r'([a-z_]+)=(\d+)',rows[0])}
    require(fields['version']==0x04010200 and all(fields[k]==0 for k in
        ['error','denied','live_bytes','slot_exhaustions','byte_limit_exhaustions','allocator_failures','source_error']),
        'exact root success and bounded clean allocator')
    require(0<fields['peak_bytes']<=131072 and 0<fields['peak_allocations']<=192,'bounded allocator peaks')
    reclaim=re.findall(r'^TLS_PROVIDER_RING3_RECLAIM_OK reads=(\d+) attempts=(\d+) words=(\d+) physical_free=(\d+)$',text,re.M)
    require(len(reclaim)==1,'one root reclaim observation')
    reads,attempts,words,free=map(int,reclaim[0]);require(reads>0 and attempts>=words>=6 and free>0,'entropy and physical return')
    final=re.findall(r'USER_ACCEPTANCE_OK .* free=(\d+) ',text)
    require(len(final)==1 and int(final[0])==free,'physical return held through Shell')
    time_reads=re.findall(r'^TLS_TIME_KERNEL_GATE_OK reads=(\d+) object=\d+ rtc_writes=0$',text,re.M)
    require(len(time_reads)==1,'one authorized time read census')
    if case=='positive':
        base.provider_log(run,'approved',cpu,original,warm)
        for marker in ['TLS_ROOT_STORE_RING3_OK roots=113 authenticated_bundle=1 parsed=113',
                       'TLS_ROOT_PREPARED_OK roots=113 authenticated_bundle=1 parsed=113',
                       'TLS_ROOT_CA_CALLBACK_RING3_OK positive=1 negative=1',
                       'TLS_ROOT_TIME_CA_CALLBACK_RING3_OK',
                       'TLS_ROOT_CALENDAR_OK december=1 leap=1 invalid=1',
                       'TLS_ROOT_PRODUCTION_CANDIDATE_REJECT_OK direct=1 wrong_signature=1',
                       'TLS_ROOT_PUBLIC_BAIDU result=0 flags=0 candidates=1 internal=0 parse=0',
                       'TLS_ROOT_PUBLIC_YOUTUBE result=0 flags=0 candidates=1 internal=0 parse=0',
                       'TLS_ROOT_YOUTUBE_FALLBACK scans=1 roots=113',
                       'TLS_ROOT_CHAIN_FIXTURES_OK valid=1 host=1 expired=1 future=1 eku=1 signature=1 untrusted=1 distrust=1']:
            require(text.count(marker)==1,'unique root matrix '+marker)
        for label,flag in [('HOST',4),('EXPIRED',1),('FUTURE',512),('SIGNATURE',8),('UNTRUSTED',8),('DISTRUST',8)]:
            require(f'TLS_ROOT_CHAIN_{label} result=9984 flags={flag}' in text,'exact certificate rejection '+label)
        require('TLS_ROOT_CHAIN_EKU verify=9984 usage=10240' in text,'ServerAuth rejected within verification')
        require(11<=int(time_reads[0])<=43,'bounded positive certificate time reads including three calendar checks')
    else:
        marker=('TLS_ROOT_STORE_MISSING_REJECT_OK published=0' if case=='missing' else
                'TLS_ROOT_STORE_TAMPER_REJECT_OK roots=113')
        require(text.count(marker)==1 and text.count('TLS_ROOT_STORE_FAIL_CLOSED_OK published=0 candidates=0')==1,'exact fail-closed markers')
        require('TLS_ROOT_STORE_OPEN error='+('2' if case=='missing' else '0') in text,'exact root open status')
        if case=='corrupt':require(re.search(r'^TLS_ROOT_STORE_NEXT index=112 error=22 ticks=\d+$',text,re.M),'final digest rejection')
        require(fields['clienthello_bytes']==0 and 'TLS_ROOT_STORE_RING3_OK' not in text,'no TLS publication')
        require(int(time_reads[0])==1,'root rejection before certificate time reads')
    return fields


def archive(folder,record,pin,case,root):
    with (folder/'unified-irq.raw').open('rb') as disk:
        disk.seek(1048576);volume=disk.read(record['archive_bytes'])
    require(hashlib.sha256(volume).hexdigest()==record['archive_sha256'],'exact root boot volume')
    with tarfile.open(fileobj=io.BytesIO(volume)) as arc:
        names=arc.getnames();require(len(names)==len(set(names)),'no archive path shadowing')
        require(hashlib.sha256(arc.extractfile('bin/tls_provider_probe').read()).hexdigest()==record['elf_sha256'],'actual probe member')
        path='etc/tls/server-auth-roots.bin'
        require((path in names)==(case!='missing'),'root archive presence')
        if case!='missing':
            payload=arc.extractfile(path).read();expected=(root/'src/user_runtime/sdk/tls/roots/server-auth-roots.bin').read_bytes()
            if case=='corrupt':
                modified=bytearray(expected);modified[45]^=1;expected=bytes(modified)
            require(payload==expected and (hashlib.sha256(payload).hexdigest()==pin)==(case!='corrupt'),'exact root payload mutation')
            require(arc.getmember(path).mode==0o444,'read-only archive root entry')
        if case=='positive':
            manifest=load(folder/'test-chain/manifest.json')
            for name,entry in manifest['certificates'].items():
                payload=arc.extractfile('etc/tls/test-chain/'+name).read()
                require(len(payload)==entry['bytes'] and hashlib.sha256(payload).hexdigest()==entry['sha256'],'executed synthetic fixture '+name)
            for name in ['baidu-leaf.der','baidu-issuer.der','youtube-leaf.der','youtube-issuer.der']:
                payload=arc.extractfile('etc/tls/test-chain/public-'+name).read()
                require(payload==(root/'src/user_runtime/sdk/tls/roots/fixtures/public-2026-12-09'/name).read_bytes(),'executed fixed public certificate '+name)


def issuer_fallback_log(text):
    # The historical label is emitted after Baidu, before the YouTube call.
    # The probe requires a full scan here and exits with error16 if it is absent.
    require(text.count('TLS_ROOT_PUBLIC_BAIDU result=0 flags=0 candidates=1 internal=0 parse=0')==1 and
            text.count('TLS_ROOT_YOUTUBE_FALLBACK scans=0 roots=0')==1 and
            'TLS_ROOT_PUBLIC_YOUTUBE result=' not in text,
            'removed fallback reaches the pre-YouTube counter assertion')


def observer_revision(out,source_root):
    import tls_provider_acceptance as acceptance
    frozen=load(out/'full.json')['source'];current=acceptance.source()
    require(set(frozen['entries'])==set(current['entries']),'same input census after observer correction')
    changes={name:dict(frozen_sha256=digest,auditor_sha256=current['entries'][name])
             for name,digest in frozen['entries'].items() if current['entries'][name]!=digest}
    allowed={'tools/network/tls_root_store_verify.py','tools/network/tls_provider_verify.py',
             'src/user_runtime/sdk/tls/README.md'}
    require(set(changes)<=allowed,'only independent observers and the TLS allocation contract may differ')
    if changes:require(source_root!=ROOT,'observer revision requires the exact original source snapshot')
    return dict(schema='elara.observer-documentation-revision.v1',guest_source_sha256=frozen['sha256'],
                auditor_source_sha256=current['sha256'],changes=changes,
                production_inputs_unchanged=True,original_receipts_rewritten=False)


def audit(out,root=ROOT):
    result=prior.audit(out,root,expected_native_checks=21,expected_tests=1385)
    full=load(out/'full.json');extension=full['root_extension'];entries=full['source']['entries']
    require(extension==dict(schema='elara.tls-root-store-acceptance.v1',profiles=PROFILES,
        positive_boots=4,failure_boots=2,necessity_boots=3,roots=113,native_checks=21,
        bundle_sha256=PIN,default_image_integrated=False,certificate_callback=True,
        time_assertion='fixture_operator_assertion'),'exact bounded root contract')
    import tls_roots as generator
    source=(out/'certdata.txt').read_bytes()
    require(hashlib.sha256(source).hexdigest()==generator.SOURCE_SHA256,'official NSS source hash')
    bundle=generator.verify_bundle(source,root/'src/user_runtime/sdk/tls/roots')
    generated=load(out/'root-generator.json')
    require(generated==dict(bundle=bundle,cases=generator.parser_self_test(source)),'deterministic full root regeneration')
    build=load(out/'root-build.json');base.elf(out/'root-probe.elf');base.succeeded(build['link'])
    require(sha(out/'root-probe.elf')==build['elf_sha256'] and build['root_store_sha256']==PIN and build['mutation'] is None,'fixed root ELF')
    for path,digest in build['source'].items():require(entries[path]==digest,'root link source freeze')
    original=base.scenarios(root)
    cases=[(name,cpu,repeats,'positive') for name,cpu,repeats in PROFILES]
    cases += [('root-controls/control-'+name,'max',1,name) for name in ['missing','corrupt']]
    for name,cpu,repeats,case in cases:
        folder=out/name;d=load(folder/'development.json');b=load(folder/'kernel-build.json')
        require(d['cpu']==cpu and d['repeats']==repeats and d['source_sha256']==b['source'],'root VM/source identity')
        for path,digest in d['source_sha256'].items():require(entries[path]==digest,'root guest freeze '+path)
        require(sha(folder/'kernel.bin')==d['kernel_sha256']==b['artifact']['sha256'],'root kernel exact bytes')
        require(sha(folder/'probe.elf')==d['elf_sha256']==sha(out/'root-probe.elf'),'root probe exact bytes')
        base.succeeded(b['build']);base.succeeded(b['clippy'])
        first=load(folder/'boot.json')
        root_log(first,case,cpu,original)
        if repeats==2:
            warm=load(folder/'boot-2.json');root_log(warm,case,cpu,original,True)
            require(base.fixed_vm_command(first['command'])==base.fixed_vm_command(warm['command']),'same root disk/image across reboot')
        archive(folder,d,PIN,case,root)
    for mutation,error,archive_case,control in [
            ('bundle-digest',10,'corrupt','network-tls-root-store-corrupt-control'),
        ('candidate-reset',14,'trusted',None),
        ('issuer-fallback',16,'trusted',None)]:
        folder=out/'root-necessity'/mutation;d=load(folder/'necessity.json');b=load(folder/'mutation-build.json');run=load(folder/'boot.json')
        base.succeeded(b['link']);base.elf(folder/'probe.elf')
        production,old,new = (
            ('store.c','el_memcmp(digest, el_tls_root_store_sha256, sizeof(digest))','(el_tls_root_store_sha256[0] == 0)')
            if mutation=='bundle-digest' else
            ('verify.c','if (context->candidate_count == 0) {','if (0) {')
            if mutation=='issuer-fallback' else
            ('verify.c','    *candidate_cas = NULL;\n    context->candidate_count = 0;',
             '    *candidate_cas = NULL;'))
        raw=(root/'src/user_runtime/sdk/tls/roots'/production).read_text(encoding='utf-8')
        require(raw.count(old)==1 and (folder/'mutation.c').read_bytes()==raw.replace(old,new,1).encode(),'exact single gate removed')
        require(d['expected_probe_error']==error and d['elf_sha256']==b['elf_sha256']==sha(folder/'probe.elf'),'compiled mutation ELF')
        require('network-tls-root-store-probe' in d['features'] and
                (control is None or control in d['features']) and
                ('network-tls-root-store-corrupt-control' not in d['features']) == (control is None) and
                'network-tls-root-store-missing-control' not in d['features'],
                'necessity control selects the intended root-store state')
        require(sha(folder/'mutation.c')==b['mutation_sha256'],'mutation source hash')
        kernel=load(folder/'kernel-build.json')
        require(sha(folder/'kernel.bin')==d['kernel_sha256']==kernel['artifact']['sha256'],'exact necessity kernel')
        base.succeeded(kernel['build']);base.succeeded(kernel['clippy'])
        require(d['source_sha256']==kernel['source'],'necessity source equality')
        for path,digest in d['source_sha256'].items():require(entries[path]==digest,'necessity source freeze')
        text=run['stdout'];require(run['exit_code']==35,'designated red VM exit')
        base.fixed_vm_command(run['command'])
        for key,value in [('-m','20M'),('-smp','2'),('-net','none'),('-cpu','max')]:
            require(run['command'][run['command'].index(key)+1]==value,'fixed necessity VM '+key)
        require(re.findall(r'^PASS (\S+)',text,re.M)==original[:-1],'all original pre-provider red scenarios')
        require(re.search(r'^TLS_PROVIDER .* error='+str(error)+r' .* live_bytes=0 .* clienthello_bytes=0 ',text,re.M),'designated business red and clean allocator')
        require('left: Code(133)' in text and 'right: Code(83)' in text,'red assertion has exact process exit')
        require('USER_FAULT mode=' not in text.split('TLS_TIME_GATE')[-1],'red is not a user fault')
        if mutation=='issuer-fallback':
            issuer_fallback_log(text)
        archive(folder,d,PIN,archive_case,root)
    return dict(result,certificate_callback=True,
                root_positive_boots=4,root_failure_boots=2,root_necessity_boots=3,root_count=113,
                default_image_integrated=False,production_time_source=False,authenticated_tls=False,https=False)


def controls(out):
    original=base.scenarios(ROOT);rejected=prior.controls(out)
    for case,name,old,new in [
        ('positive','root-census','roots=113 authenticated_bundle=1 parsed=113','roots=112 authenticated_bundle=1 parsed=113'),
        ('positive','baidu-chain','TLS_ROOT_PUBLIC_BAIDU result=0','TLS_ROOT_PUBLIC_BAIDU result=9984'),
        ('positive','youtube-chain','TLS_ROOT_PUBLIC_YOUTUBE result=0','TLS_ROOT_PUBLIC_YOUTUBE result=9984'),
        ('positive','host-reject','TLS_ROOT_CHAIN_HOST result=9984 flags=4','TLS_ROOT_CHAIN_HOST result=0 flags=0'),
        ('positive','eku-reject','TLS_ROOT_CHAIN_EKU verify=9984','TLS_ROOT_CHAIN_EKU verify=0'),
        ('positive','time-quality','policy=fixture_operator_assertion','policy=verified'),
        ('missing','missing-errno','TLS_ROOT_STORE_OPEN error=2','TLS_ROOT_STORE_OPEN error=0'),
        ('corrupt','digest-reject','index=112 error=22','index=112 error=0'),
        ('corrupt','candidate-publication','published=0 candidates=0','published=1 candidates=1'),
        ('corrupt','control-no-hello','clienthello_bytes=0','clienthello_bytes=223'),
        ('corrupt','control-cleanup','live_bytes=0','live_bytes=1')]:
        folder='roots-avx' if case=='positive' else 'root-controls/control-'+case
        record=copy.deepcopy(load(out/folder/'boot.json'));require(old in record['stdout'],'root tamper anchor '+name)
        record['stdout']=record['stdout'].replace(old,new,1)
        try:root_log(record,case,'max',original)
        except AssertionError:rejected.append(name)
        else:raise AssertionError('accepted root tamper '+name)
    for field,limit in [('peak_allocations',192),('peak_bytes',131072)]:
        record=copy.deepcopy(load(out/'roots-avx/boot.json'))
        record['stdout'],count=re.subn(r'(?m)^(TLS_PROVIDER .*? '+field+r'=)\d+',
            lambda match:match.group(1)+str(limit+1),record['stdout'],count=1)
        require(count==1,'dynamic allocator tamper anchor '+field)
        try:root_log(record,'positive','max',original)
        except AssertionError:rejected.append('root-'+field)
        else:raise AssertionError('accepted root allocator overflow '+field)
    fallback=load(out/'root-necessity/issuer-fallback/boot.json')['stdout']
    issuer_fallback_log(fallback)
    for name,changed in [
        ('fallback-baidu',fallback.replace('TLS_ROOT_PUBLIC_BAIDU result=0','TLS_ROOT_PUBLIC_BAIDU result=9984',1)),
        ('fallback-scans',fallback.replace('scans=0 roots=0','scans=1 roots=113',1)),
        ('fallback-late-chain',fallback+chr(10)+'TLS_ROOT_PUBLIC_YOUTUBE result=9984 flags=8 candidates=0'+chr(10))]:
        try:issuer_fallback_log(changed)
        except AssertionError:rejected.append(name)
        else:raise AssertionError('accepted fallback observer tamper '+name)
    return rejected


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True);parser.add_argument('--roundtrip',type=Path)
    parser.add_argument('--source-root',type=Path,help='exact original source snapshot for an observer-only correction')
    args=parser.parse_args();out=(ROOT/args.out_dir).resolve()
    require(out.is_relative_to(ROOT/'target'),'target evidence only')
    source_root=(ROOT/args.source_root).resolve() if args.source_root else ROOT
    require(source_root==ROOT or source_root.is_relative_to(ROOT/'target'),'bounded original source snapshot')
    revision=observer_revision(out,source_root)
    result=audit(out,source_root);result['rejected_tampering']=controls(out)
    result['observer_revision']=revision
    if args.roundtrip:
        destination=(ROOT/args.roundtrip).resolve()
        require(destination.is_relative_to(ROOT/'target') and not destination.is_relative_to(out),'separate target roundtrip')
        result['roundtrip']=base.roundtrip(out,destination,auditor=audit,source_root=source_root)
        (destination/'verification.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('TLS_ROOT_STORE_EVIDENCE_AUDIT_OK '+json.dumps(result,ensure_ascii=False),flush=True)
