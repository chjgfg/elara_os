"""Independent time-gate audit, evidence tamper controls and export/reimport."""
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
ROOT=base.ROOT
require,sha,load=base.require,base.sha,base.load
ERRORS={'approved':0,'denied':9,'unapproved':13,'expired':116,'revoked':13,'uninitialized':11,'uncertain':11}
PROFILES=[['time-approved-avx','approved','max',2],['time-approved-sse','approved','max,-avx,-avx2,-xsave',2],
          *[['time-'+p,p,'max',1] for p in ['denied','unapproved','expired','revoked','uninitialized','uncertain']]]

def time_log(run,profile,cpu,original,warm=False):
    text,cmd=run['stdout'],run['command']
    require(run['exit_code']==33,'time guest exit33')
    for key,value in [('-m','20M'),('-smp','2'),('-net','none'),('-cpu',cpu)]:
        require(cmd[cmd.index(key)+1]==value,'actual VM '+key)
    base.fixed_vm_command(cmd)
    require(not re.search(r'^FAIL(?:\s|$)|ATA_ERROR|TLS_STACK_CLOBBER',text,re.M),'no guest failure')
    require(re.findall(r'^PASS (\S+)',text,re.M)==original[:-1]+['ring3_mbedtls_provider_drbg_clienthello_reclaim']+original[-1:],'complete scenarios')
    require('USER_ACCEPTANCE_OK' in text,'terminal acceptance')
    require(('DATA_RETAINED' if warm else 'DATA_CREATED') in text,'actual cold/warm disk')
    if warm:require('DATA_CREATED' not in text,'no replacement warm volume')
    mode='fxsave-sse' if '-xsave' in cpu else 'xsave-avx'
    require('CONTEXT_MODE '+mode in text,'actual time context')
    sources=re.findall(r'^TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion rtc_writes=0 unix=([0-9]+)$',text,re.M)
    require(len(sources)==1,'explicit unverified RTC fixture assertion')
    gates=re.findall(r'^TLS_TIME_GATE error=([0-9]+) expected=([0-9]+) generation=([0-9]+) uncertainty_ns=([0-9]+) source=([0-9]+)$',text,re.M)
    require(len(gates)==1,'one time result')
    error,expected,generation,uncertainty,source=map(int,gates[0])
    require(error==expected==ERRORS[profile],'exact time errno')
    kernel=re.findall(r'^TLS_TIME_KERNEL_GATE_OK reads=([0-9]+) object=([0-9]+) rtc_writes=0$',text,re.M)
    require(len(kernel)==1,'one kernel gate')
    reads,obj=map(int,kernel[0]);require(reads==(0 if profile=='denied' else 1),'authorized backend call count')
    require(0x5000000000000000<obj<0x6000000000000000,'time object namespace')
    reclaimed=re.findall(r'^TLS_PROVIDER_RING3_RECLAIM_OK reads=([0-9]+) attempts=([0-9]+) words=([0-9]+) physical_free=([0-9]+)$',text,re.M)
    require(len(reclaimed)==1,'one resource return marker')
    entropy_reads,attempts,words,free=map(int,reclaimed[0]);require(free>0,'physical pool returned')
    if error:
        require(generation==uncertainty==source==entropy_reads==attempts==words==0,'time failure reaches no crypto/entropy')
        require('TLS_PROVIDER version=' not in text,'no crypto initialized after time failure')
    else:
        require(generation==1 and 0<uncertainty<=5000000000 and source==2,'finite explicit time assertion')
        base.provider_log(run,'approved',cpu,original,warm)
    return dict(error=error,generation=generation,source=source)

def audit(out,root=ROOT,expected_native_checks=21,expected_tests=1385):
    result=base.audit(out,root,expected_tests=expected_tests,expected_native_checks=expected_native_checks)
    full=load(out/'full.json');extension=full['time_extension'];entries=full['source']['entries']
    require(extension==dict(schema='elara.tls-time.v1',profiles=PROFILES,boots=10,
        assertion='fixture_operator_assertion',c_checks=76,rust_clock_checks=10,controls=16,
        snapshot_only=True,production_time_source=False,certificate_callback=False),'bounded extension contract')
    build=load(out/'time-build.json');native=load(out/'time-native.json')
    require(sha(out/'time-probe.elf')==build['elf_sha256'] and (out/'time-probe.elf').stat().st_size==build['elf_bytes'],'actual time ELF')
    base.elf(out/'time-probe.elf');base.succeeded(build['link'])
    require(build['authenticated_time_source'] is False and build['authenticated_tls'] is False,'no authenticated time claim')
    for field in [build['source'],native['source_sha256']]:
        for name,digest in field.items():require(entries[name]==digest,'time native/build source '+name)
    for key in ['build','run','rust_build','rust_run']:base.succeeded(native[key])
    require('TLS_TIME_NATIVE_OK cases=76 transport=modeled_only' in native['run']['output'],'76 C checks executed')
    require('10 passed; 0 failed;' in native['rust_run']['output'],'clock tests executed')
    require([c['name'] for c in native['controls']]==['packet_interval','packet_expiry','packet_uncertainty','complete_read','certificate_interval','validity_snapshot_interval','validity_day_lease','validity_drift_range','validity_tick_rollback','validity_elapsed_rounding','validity_calendar_interval'],'C gate census')
    require([c['name'] for c in native['rust_controls']]==['authority','lease_expiry','correction_revoke','drift_rounding','certificate_bounds'],'Rust gate census')
    for c in native['controls']:
        base.succeeded(c['build']);require(c['run']['exit_code']==97 and 'TLS_TIME_BOUNDARY_RED' in c['run']['output'],'compiled C business red')
    for c in native['rust_controls']:
        base.succeeded(c['build']);require(c['run']['exit_code']==101 and 'test result: FAILED.' in c['run']['output'],'compiled Rust business red')
    roster=load(out/'native/native.json')['identities']
    require(sum('timekeeping::trust::tests::' in name for name in roster)==6 and sum('::time_tests::' in name for name in roster)==3,'six clock and three ABI tests')
    original=base.scenarios(root);boots=0
    for name,profile,cpu,repeats in PROFILES:
        folder=out/name;d=load(folder/'development.json');b=load(folder/'kernel-build.json')
        require(d['cpu']==cpu and d['repeats']==repeats,'time VM identity')
        require(sha(folder/'kernel.bin')==d['kernel_sha256']==b['artifact']['sha256'],'actual raw time kernel')
        require(sha(folder/'probe.elf')==d['elf_sha256']==sha(out/'time-probe.elf'),'executed exact time ELF')
        require(d['source_sha256']==b['source'],'time build/boot source equality')
        for path,digest in d['source_sha256'].items():require(entries[path]==digest,'time guest freeze')
        base.succeeded(b['build']);base.succeeded(b['clippy'])
        first=load(folder/'boot.json')
        for ordinal in range(1,repeats+1):
            run=first if ordinal==1 else load(folder/'boot-2.json')
            time_log(run,profile,cpu,original,ordinal==2);boots+=1
            if ordinal==2:require(base.fixed_vm_command(run['command'])==base.fixed_vm_command(first['command']),'same time image and warm disk')
        with (folder/'unified-irq.raw').open('rb') as disk:
            disk.seek(1048576);volume=disk.read(d['archive_bytes'])
        require(hashlib.sha256(volume).hexdigest()==d['archive_sha256'],'unchanged time boot archive')
        with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
            require(hashlib.sha256(archive.extractfile('bin/tls_provider_probe').read()).hexdigest()==d['elf_sha256'],'actual time boot member')
    require(boots==10,'ten real time boots')
    return dict(result,time_boots=10,time_c_checks=76,clock_tests=10,time_controls=16,
                production_time_source=False,certificate_callback=False)

def controls(out):
    original=base.scenarios(ROOT);rejected=base.controls(out)
    for profile,old,new,name in [
        ('approved','error=0 expected=0','error=11 expected=0','time-error'),
        ('approved','generation=1','generation=0','time-generation'),
        ('approved','rtc_writes=0','rtc_writes=1','rtc-write'),
        ('approved','policy=fixture_operator_assertion','policy=verified','source-label'),
        ('approved','source=2','source=3','source-kind'),
        ('expired','reads=0 attempts=0 words=0','reads=1 attempts=0 words=0','failed-entropy'),
        ('denied','TLS_TIME_KERNEL_GATE_OK reads=0','TLS_TIME_KERNEL_GATE_OK reads=1','denied-backend'),
        ('expired','TLS_TIME_GATE error=116','TLS_TIME_GATE error=0','expiry-error')]:
        folder='time-approved-avx' if profile=='approved' else 'time-'+profile
        record=copy.deepcopy(load(out/folder/'boot.json'))
        require(old in record['stdout'],'tamper target '+name)
        if name=='time-generation':
            record['stdout'],count=re.subn(
                r'(?m)^(TLS_TIME_GATE error=\d+ expected=\d+ generation=)1( uncertainty_ns=\d+ source=\d+)$',
                lambda match:match.group(1)+'0'+match.group(2),
                record['stdout'],
                count=1,
            )
            require(count==1,'exact TLS_TIME_GATE generation target')
        else:
            record['stdout']=record['stdout'].replace(old,new,1)
        try:time_log(record,profile,'max',original)
        except AssertionError:rejected.append(name)
        else:raise AssertionError('accepted tampered time '+name)
    return rejected

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out-dir',type=Path,required=True);p.add_argument('--roundtrip',type=Path)
    args=p.parse_args();out=(ROOT/args.out_dir).resolve();require(out.is_relative_to(ROOT/'target'),'target evidence')
    result=audit(out);result['rejected_tampering']=controls(out)
    if args.roundtrip:
        destination=(ROOT/args.roundtrip).resolve()
        require(destination.is_relative_to(ROOT/'target') and not destination.is_relative_to(out),'separate target roundtrip')
        result['roundtrip']=base.roundtrip(out,destination,auditor=audit)
        (destination/'verification.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+chr(10),encoding='utf-8')
    print('TLS_TIME_EVIDENCE_AUDIT_OK '+json.dumps(result,ensure_ascii=False),flush=True)
