"""Independent passive-accept, refusal-boot and legacy-compatibility evidence audit."""
from pathlib import Path
import argparse
import copy
import io
import json
import re
import sys
import tarfile
sys.dont_write_bytecode=True
import manual_config_live_accept_formal as contract
import manual_config_live_accept_controls as negative
import manual_config_live_accept_necessity as mutations
import manual_config_live_verify as old
import manual_config_live_wire as wire
import manual_config_apply_verify as common
import default_boot_verify as default
ROOT,require,sha,Evidence=contract.ROOT,common.require,common.sha,old.Evidence
STEPS=old.STEPS


def controls(e,live,directory,accepted):
    module=negative if accepted else old.negative
    value=e.load(directory+'/controls.json')
    raw=e.read(live+'/same/boot-serial.log').decode('utf-8');peer=e.load(live+'/same/backend.json')
    require(value['status']=='controls_passed' and value['peer_positive'] is True and
        value['identical_retransmission_positive'] is True and value['wire_positive'] is True and
        value['ring3'] is False and value['original_boot_reclassified'] is False,'precise non-Ring3 controls scope')
    require(value['source']=={n:sha(e.read(live+'/same/'+n)) for n in ['boot-serial.log','backend.json']},'controls use actual formal boot')
    require(value['peer_refusals']==module.peer_controls(peer['events']) and
        len(value['peer_refusals'])==(12 if accepted else 10) and
        value['wire_refusals']==module.wire_controls(raw,peer) and
        len(value['wire_refusals'])==(21 if accepted else 13),'reexecuted exact peer/wire controls')
    repeated,repeat_peer=old.negative.retransmitted_syn(raw,peer)
    require(value['identical_syn_positive'] is True and value['repeated_syn_controls']==value['wire_refusals']==
        module.wire_controls(repeated,repeat_peer),'SYN-retry positive and invariant semantic controls')


def necessity(e):
    value=e.load('necessity/necessity.json');rows=value['cases']
    require(value['capture_controls']==mutations.capture_controls(),'nonvacuous refusal-capture controls')
    require(value['status']=='designated_failures_observed' and value['boots']==6 and
        value['production_gates_removed'] is False and value['observer_mutations'] is True and
        value['original_boot_reclassified'] is False and [r['name'] for r in rows]==[c[0] for c in mutations.CASES],
        'exact six observer-mutation boots, not kernel-gate removal')
    source=e.read('frozen/'+mutations.APP).decode('utf-8').replace('\r\n','\n')
    command=e.load('probe/build-command.json')['command']
    execution=e.load('guest-execution.json')['command'];original=Path(execution[execution.index('--out-dir')+1]).resolve()
    manifest=e.load('selected-origin/image/image.json')
    origin_disk=e.read('selected-origin/image/'+manifest['disk']);origin_volume=old.volume(origin_disk[1048576:2097152])
    for case,row,stages in zip(mutations.CASES,rows,[0,1,1,1,2,2]):
        name,_,_,code=case;base='necessity/'+name;folder=original/base
        actual=e.read(base+'/mod.c')
        require(actual.decode('utf-8').replace('\r\n','\n')==mutations.mutation(source,case) and
            sha(actual)==row['source_sha256'],'exact single observer mutation '+name)
        built=e.load(base+'/build-command.json')
        expected=command[:-3]+['-I',str((ROOT/mutations.APP).parent),str(folder/'mod.c'),'-o',str(folder/'net-manual-accept')]
        require(common.code(built)==0 and built['command']==expected,'strict actual mutated-probe build '+name)
        raw_elf=e.read(base+'/net-manual-accept');elf=old.loader.elf_audit(raw_elf)
        require(len(raw_elf)<=16384 and not elf['wx'] and not elf['needed'] and not elf['undefined'] and
            elf==row['elf'] and sha(raw_elf)==row['elf_sha256'],'executed bounded mutated ELF '+name)
        kernel=e.read(base+'/image/kernel');disk=e.read(base+'/image/disk.raw');reuse=e.load(base+'/image/reuse.json')
        require(kernel==e.read('accepted/image/kernel') and sha(kernel)==row['kernel_sha256']==reuse['kernel_sha256'] and
            reuse['probe_sha256']==sha(raw_elf) and reuse['probe_source_sha256']==sha(actual) and
            reuse['original_disk_sha256']==sha(origin_disk),'same unmodified production kernel/origin '+name)
        volume=old.volume(disk[1048576:2097152])
        require(set(volume)==set(origin_volume)|{'bin/net-manual-accept'} and
            volume['bin/net-manual-accept']==(0o111,raw_elf) and all(volume[n]==v for n,v in origin_volume.items()),
            'mutation changes only copied probe '+name)
        boot=e.load(base+'/boot.json');raw=boot['stdout'];default.guest(boot,[7,0])
        require(e.read(base+'/boot-serial.log').decode('utf-8')==raw,'exact refusal serial '+name)
        args=boot['command']
        require(Path(args[args.index('-kernel')+1]).resolve()==folder/'image/kernel' and
            args[args.index('-drive')+1].split(',',1)[0]=='file='+str(folder/'image/disk.raw') and
            contract.digest(Path(args[0]))==manifest['qemu_sha256'],'actual refusal kernel/disk/QEMU '+name)
        for flag,v in [('-m','20M'),('-smp','2'),('-cpu','max'),('-nic','none')]:
            require(args[args.index(flag)+1]==v,'original refusal guest bounds '+name)
        backend=e.load(base+'/backend.json');events=common.frames(raw)
        for direction in ('TX','RX'):
            require([r['hex'] for r in events if r['direction']==direction]==
                [r['hex'] for r in backend['events'] if r['direction']==direction],'exact refusal UART/peer '+name)
        for i,event in enumerate(backend['events']):
            require(event['ordinal']==i,'complete refusal peer roster '+name);wire.packet(bytes.fromhex(event['hex']))
        require(not backend['errors'] and not row['peer_errors'],'error-free refusal witness '+name)
        refusals=backend['payload_refusals'];expected_refusal=mutations.payload_refusal(name)
        require(refusals==row['payload_refusals'] and len(refusals)<=1 and (not refusals or expected_refusal),
            'only designated payload refusal '+name)
        for refusal in refusals:
            event=backend['events'][refusal['event']];p=wire.packet(bytes.fromhex(event['hex']))
            require(refusal['reason']==expected_refusal[0] and event['direction']=='TX' and
                p['protocol']==6 and p['source']==wire.INITIAL and p['target']==wire.HTTP and
                p['first']==expected_refusal[1] and p['second']==80 and p['payload']==b'stale-must-not-send',
                'real cause for deliberate payload refusal '+name)
        stale=[i for i,r in enumerate(backend['events']) if bytes.fromhex(r['hex']).endswith(b'stale-must-not-send')]
        require(stale==[r['event'] for r in refusals],'every deliberate stale frame explicitly rejected '+name)
        require(len(backend['accepted_rows'])==row['accepted_stages']==stages,
            'actual refusal progress and peer errors '+name)
        require(raw.count('MANUAL_LIVE_ERROR code='+str(code))==1 and 'MANUAL_ACCEPTED_ACCEPTANCE_OK' not in raw and
            list(map(int,re.findall(r'status=(\d+)\n',common.window(raw,'LIVE'))))==[code] and row['expected_code']==code,
            'designated actual Ring3 app failure '+name)


def audit(e,current=False,physical=True):
    if physical:common.census(e,current)
    require(e.load('formal.json')==contract.expected(),'exact accepted increment scope')
    require({n[:-15] for n in e.files if n.endswith('-execution.json') and '/' not in n}==STEPS,'complete matrix')
    for n in STEPS:
        v=e.load(n+'-execution.json')
        require(v['name']==n and v['exit_code']==0 and v['log']==n+'.log' and v['log_sha256']==sha(e.read(n+'.log')),
            'actual completed matrix step '+n)
    old.native(e)
    for live,probe,program,app,accepted in [
            ('accepted','probe','net-manual-accept',mutations.APP,True),
            ('legacy','legacy-probe','net-manual-live',old.APP,False)]:
        manifest,disk=old.images(e,live=live,probe=probe,program=program,app=app)
        old.guests(e,manifest,disk,live=live,accepted=accepted)
        controls(e,live,'accepted-controls' if accepted else 'legacy-controls',accepted)
    require(sha(e.read('legacy-probe/net-manual-live'))==contract.LEGACY_ELF,'legacy helper extraction is byte-identical')
    necessity(e)
    default.regressions(e,{n:v['sha256'] for n,v in e.load('inputs.json').items()})
    result=contract.expected()
    for name in ['schema','status','baseline','windows_configuration_changes']:result.pop(name)
    return dict(**result,positive_boots=12,total_boots=18,private_tcp_streams=15,private_dns=15)


def tamper(e):
    cases=[];reasons={r['name']:r['reason'] for r in negative.wire_controls(
        e.read('accepted/same/boot-serial.log').decode('utf-8'),e.load('accepted/same/backend.json'))}
    def changed(name,path,mutate,reason):
        value=e.load(path);mutate(value);cases.append((name,{path:value}));reasons[name]=reason
    changed('scope','formal.json',lambda v:v.update(complete_network_plan=True),'exact accepted increment scope')
    changed('shared-identities','native/native.json',lambda v:v['identities'].pop(),'all unique current shared identities')
    changed('kernel-source','accepted/image/reuse.json',lambda v:v['kernel_source'].__setitem__(next(iter(v['kernel_source'])),'0'*64),
        'recorded source and copy-only boundaries')
    changed('probe-header','probe/build.json',lambda v:v['actual_sources'].pop('src/user_runtime/apps/net_manual_live/support.h'),
        'all actual probe C/S and header inputs')
    changed('controls','accepted-controls/controls.json',lambda v:v['peer_refusals'].pop(),'reexecuted exact peer/wire controls')
    changed('syn-retry-controls','accepted-controls/controls.json',lambda v:v.update(identical_syn_positive=False),
        'SYN-retry positive and invariant semantic controls')
    changed('necessity-code','necessity/necessity.json',lambda v:v['cases'][0].update(expected_code=0),
        'designated actual Ring3 app failure peer-identity')
    changed('capture-controls','necessity/necessity.json',lambda v:v['capture_controls'].update(capture_continues=False),
        'nonvacuous refusal-capture controls')
    changed('original-completeness','selection.json',lambda v:v.update(complete_original_package=True),'explicit original selection, not full old package')
    # Preserve all outer bindings so this control reaches the owning feature gate.
    path='image/kernel-build.json';value=e.load('selected-origin/'+path);value['features'].pop()
    raw=json.dumps(value).encode('utf-8');entry=dict(bytes=len(raw),sha256=sha(raw))
    inventory=e.load('selected-origin/inventory.json');inventory[path]=entry
    inventory_raw=json.dumps(inventory).encode('utf-8');selection=e.load('selection.json');selection['files'][path]=entry
    selection['files']['inventory.json']=dict(bytes=len(inventory_raw),sha256=sha(inventory_raw))
    cases.append(('kernel-features',{'selected-origin/'+path:raw,'selected-origin/inventory.json':inventory_raw,'selection.json':selection}))
    reasons['kernel-features']='original strict default kernel'
    disk=bytearray(e.read('accepted/image/disk.raw'))
    with tarfile.open(fileobj=io.BytesIO(disk[1048576:2097152])) as archive:offset=1048576+archive.getmember('etc/tls').offset
    disk[offset+100:offset+108]=b'0000755\0';disk[offset+148:offset+156]=b'        '
    disk[offset+148:offset+156]=('%06o\0 '%sum(disk[offset:offset+512])).encode('ascii')
    cases.append(('trust-directory-mode',{'accepted/image/disk.raw':bytes(disk)}));reasons['trust-directory-mode']='exact original read-only trust directories'
    base='accepted/same';raw=e.read(base+'/boot-serial.log').decode('utf-8');backend=e.load(base+'/backend.json')
    for name,modified,peer in negative.wire_cases(raw,backend):
        row=e.load(base+'/boot.json');row['stdout']=modified
        cases.append((name,{base+'/boot.json':row,base+'/boot-serial.log':modified.encode('utf-8'),base+'/backend.json':peer}))
    cases.append(('journal-continuity',{'accepted/address/journal-before.bin':b''}));reasons['journal-continuity']='same real journal connects every boot'
    path='necessity/peer-identity/mod.c'
    cases.append(('necessity-source',{path:e.read(path).replace(b'peer.port!=81',b'peer.port!=80')}))
    reasons['necessity-source']='exact single observer mutation peer-identity'
    refused=[]
    for name,overrides in cases:
        fork=Evidence(e.folder,overrides);fork.frozen=e.frozen;fork.original=e.original
        try:audit(fork,physical=False)
        except AssertionError as error:
            require(str(error)==reasons[name],'semantic control reached wrong gate '+name+': '+str(error));refused.append(name)
        else:raise AssertionError('semantic corruption accepted '+name)
    return refused


def run(folder,roundtrip,receipt):
    old.run(folder,roundtrip,receipt,audit_fn=audit,tamper_fn=tamper,schema='elara.manual-accepted-acceptance.v1',
        success='MANUAL_ACCEPT_EVIDENCE_OK rust_tests=1434 positive_boots=12 refusal_boots=6 accepted_tcp_streams=9 accepted_dns=9 roundtrip=true complete_category_3_4=false')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ['out-dir','roundtrip','receipt']:parser.add_argument('--'+n,type=Path,required=True)
    args=parser.parse_args();run(args.out_dir,args.roundtrip,args.receipt)
