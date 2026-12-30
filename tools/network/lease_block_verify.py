"""Independent automatic lease I/O, live-versus-durable and recovery evidence audit."""
from pathlib import Path
import argparse
import copy
import json
import re
import sys
sys.dont_write_bytecode=True
import lease_block_formal as contract
import lease_block_ring3 as l
import dhcp_policy_block_verify as previous
old=previous.old;common,shared,default=old.common,old.shared,old.default
ROOT,require,sha,Evidence=contract.ROOT,old.require,old.sha,old.Evidence


def guest(e,base,original,m,*,kind='none',header=None):
    boot=e.load(base+'/boot.json');raw=boot['stdout'];default.guest(boot,[7,0])
    require(e.read(base+'/boot-serial.log').decode('utf-8')==raw,'exact original lease serial')
    args=boot['command'];seed=base=='block/seed'
    disk='block/image/'+m['disk'] if seed else '/'.join(base.split('/')[:2])+'/disk.raw'
    require(Path(args[args.index('-kernel')+1]).resolve()==original/'block/image'/m['kernel'],'actual executed lease kernel path')
    for flag,value in [('-m','20M'),('-smp','2'),('-cpu','max'),('-nic','none')]:
        require(args[args.index(flag)+1]==value,'original lease guest bound '+flag)
    emulator=e.load('emulator.json')['qemu-system-x86_64.exe']
    require(emulator['sha256']==m['qemu_sha256'] and emulator['command'][0]==args[0] and
        Path(args[0]).name=='qemu-system-x86_64.exe','actual lease emulator identity')
    require('-drive' not in args and args.count('-blockdev')==1 and args.count('-qmp')==1 and '-S' in args,'explicit lease opt-in backend')
    qmp=e.load(base+'/block-qmp.json');graph=json.loads(args[args.index('-blockdev')+1])
    require(graph==dict(**qmp['options'],**{'node-name':'asyncblock'}),'actual lease block graph')
    child={'driver':'blkdebug','image':{'driver':'file','filename':str(original/disk)}}
    if kind!='none':
        states=[dict(event='write_aio',state=i,new_state=i+1) for i in range(1,148)]
        rule=dict(errno=5,once=True,immediately=False)
        if kind in ('payload','payload72','header'):
            rule.update(event='write_aio',sector=header+dict(payload=1,payload72=72,header=0)[kind],state=147 if kind=='payload' else 148)
        else:
            require(kind in ('flush1','flush2'),'known lease flush scenario')
            rule.update(event='flush_to_disk',state=148 if kind=='flush1' else 149)
            if kind=='flush2':states.append(dict(event='flush_to_disk',state=148,new_state=149))
        child.update({'inject-error':[rule],'set-state':states})
    require(qmp['options']=={'driver':'raw','file':child},'exact automatic lease fault graph')
    commands=qmp['commands']
    require([r['execute'] for r in commands]==['qmp_capabilities','cont','query-blockstats','query-blockstats'] and
        all(r['id']==i and r['reply']['id']==i and 'error' not in r['reply'] and 'return' in r['reply'] for i,r in enumerate(commands)),
        'complete actual lease QMP replies')
    require([r['reply']['return'] for r in commands[2:]]==[s['blocks'] for s in qmp['snapshots']],'actual lease snapshots bind replies')
    require(re.fullmatch(r'tcp:127[.]0[.]0[.]1:[0-9]+,server=on,wait=off',args[args.index('-qmp')+1]) and
        re.fullmatch(r'socket,id=external,connect=127[.]0[.]0[.]1:[0-9]+',args[args.index('-netdev')+1]),'private lease fixture and QMP')
    require(any('virtio-blk-pci,' in a and 'drive=asyncblock' in a for a in args),'actual original lease VirtIO backend')
    peer=e.load(base+'/backend.json');require(not peer['errors'],'error-free lease fixture')
    require([r['ordinal'] for r in peer['events']]==list(range(len(peer['events']))),'complete ordered lease frames')
    l.h.nss.check_traffic(raw,peer['events']);common.peer_http(peer['events'],peer)
    return boot,peer


def reconfirm(peer,*,after_clear):
    common.fresh_dhcp(peer['events']);rows=common.dora(peer['events'])
    require([peer['events'][r['ordinal']]['direction'] for r in rows]==['TX','RX','TX','RX'],'actual lease DORA directions')
    require(rows[0]['ciaddr']==bytes(4) and rows[0]['options'].get(50)==bytes((10,0,2,15)),
        'historical lease is DISCOVER preference only')
    for i,row in enumerate(peer['events']):
        frame=bytes.fromhex(row['hex'])
        if row['direction']=='TX' and i<rows[-1]['ordinal'] and (not after_clear or i>=rows[0]['ordinal']) and frame[12:14]==bytes.fromhex('0800'):
            require(frame[26:30]==bytes(4),'no recovered IPv4 before actual new ACK')


def guests(e,original,m,disk,*,kinds=tuple(l.h.audit.COSTS)):
    immutable=sha(disk[:old.START]+disk[old.START+old.SIZE:]);kernel=m['kernel_sha256']
    boot,peer=guest(e,'block/seed',original,m);l.h.nss.check_phase(boot['stdout'],'SEED','10.0.2.42','10.0.2.3',321)
    seed=e.read('block/seed/journal-after.bin');selected=l.mounted(seed);prior=selected['records'][l.LEASE][1]
    l.lease.saved_matches(prior,boot,peer);common.manual(selected['records']['/data/netd.manual'][1],1,'10.0.2.42','10.0.2.3',321)
    _,seed_id=old.identities(e,'block/seed',immutable,kernel)
    require(not any(e.read('block/seed/journal-before.bin')) and disk[old.START:old.START+old.SIZE]==seed and sha(disk)==seed_id['disk_sha256'],
        'actual fresh lease seed disk')
    active=max(range(2),key=lambda b:l.lease.word(seed[b*37376:b*37376+512],8));header=4096+(1-active)*73
    require({n.split('/')[1] for n in e.files if n.startswith('block/') and n.endswith('/failure/boot.json')}==set(kinds),'exact lease fault roster')
    folders=['block/seed'];results=[]
    for kind in kinds:
        base='block/'+kind;failure=base+'/failure';recovery=base+'/recovery'
        boot,peer=guest(e,failure,original,m,kind=kind,header=header);raw=boot['stdout']
        l.network(raw,'BLOCK_TRY',failed=kind!='none');l.cost(e.load(failure+'/block-qmp.json'),kind);reconfirm(peer,after_clear=True)
        # CLI confirms only the manual tombstone. It is not a lease save ACK.
        require('desired saved (not Applied; netd reconciliation pending)' in common.window(raw,'BLOCK_TRY'),'actual successful Clear before automatic lease')
        if kind!='none':previous.supervision(raw)
        before,after=old.identities(e,failure,immutable,kernel)
        require(before==seed_id and e.read(failure+'/journal-before.bin')==seed,'all lease faults start at exact same seed')
        chosen=l.mounted(e.read(failure+'/journal-after.bin'));record=chosen['records'][l.LEASE][1]
        common.manual(chosen['records']['/data/netd.manual'][1],2)
        committed=kind in ('none','flush2')
        require(chosen['sequence']==selected['sequence']+(3 if committed else 2),'exact automatic lease commit count')
        require(chosen['disposition']==('Previous' if kind in ('payload72','header','flush1') else 'Committed'),'actual lease discarded-bank disposition')
        require(chosen['lease']['sequence']==selected['lease']['sequence']+int(committed),'exact stored lease sequence')
        if committed:
            require(record!=prior,'new selected lease bytes');l.lease.saved_matches(record,boot,peer)
        else:require(record==prior,'failed lease retains complete old historical record')
        require(len(peer['rows'])==1 and peer['rows'][0]['source']=='0a00020f','live lease can work without durable confirmation')
        boot,peer=guest(e,recovery,original,m);raw=boot['stdout'];reconfirm(peer,after_clear=False)
        rbefore,rafter=old.identities(e,recovery,immutable,kernel)
        require(after==rbefore and e.read(failure+'/journal-after.bin')==e.read(recovery+'/journal-before.bin'),'same failed lease disk into recovery')
        label='DATA_RECOVERY Some('+chosen['disposition']+' { sequence: '+str(chosen['sequence'])
        require(raw.count('DATA_RECOVERY ')==1 and label in raw,'actual lease recovery selection')
        if chosen['disposition']=='Previous':
            require(label+', discarded_bank: '+str(chosen['bank_kinds'].index('invalid'))+' })' in raw,'actual lease discarded bank')
        l.network(raw,'LEASE_RECOVERED');final=l.mounted(e.read(recovery+'/journal-after.bin'))
        common.manual(final['records']['/data/netd.manual'][1],2);l.lease.saved_matches(final['records'][l.LEASE][1],boot,peer)
        rewritten=final['records'][l.LEASE]!=chosen['records'][l.LEASE]
        disposition='Rewritten' if rewritten else 'Unchanged'
        require(final['lease']['sequence']==chosen['lease']['sequence']+int(rewritten) and
            final['sequence']==chosen['sequence']+1+int(rewritten),'exact recovery lease and epoch sequence')
        qmp=e.load(recovery+'/block-qmp.json');a,_=l.h.audit.stats(qmp['snapshots'][0]);b,_=l.h.audit.stats(qmp['snapshots'][1])
        expected=(146,6,0,0) if rewritten else (73,3,0,0)
        require(tuple(a[k] for k in l.h.audit.KEYS)==tuple(b[k] for k in l.h.audit.KEYS)==expected and
            not [r for r in qmp['events'] if r['event']=='BLOCK_IO_ERROR'],'separate unchanged or rewritten recovery cost')
        actual=e.read(base+'/disk.raw')
        require(sha(actual)==rafter['disk_sha256'] and actual[old.START:old.START+old.SIZE]==e.read(recovery+'/journal-after.bin') and
            sha(actual[:old.START]+actual[old.START+old.SIZE:])==immutable,'actual final complete lease disk')
        results.append(dict(kind=kind,disposition=chosen['disposition'],recovery=disposition));folders += [failure,recovery]
    http=sum(len(e.load(n+'/backend.json')['rows']) for n in folders)
    dns=sum(sum(q['name']=='fixture.elara' for q in e.load(n+'/backend.json')['queries']) for n in folders)
    require(http==1+2*len(kinds) and dns==2*http,'exact automatic lease HTTP and DNS totals')
    return results


def audit(e,current=False,physical=True):
    if physical:common.census(e,current)
    require(e.load('formal.json')==contract.expected(),'exact lease block increment scope')
    require({n[:-15] for n in e.files if n.endswith('-execution.json') and '/' not in n}==contract.STEPS,'complete lease matrix')
    for name in contract.STEPS:
        value=e.load(name+'-execution.json')
        require(value['name']==name and value['exit_code']==0 and value['log']==name+'.log' and value['log_sha256']==sha(e.read(name+'.log')),
            'actual completed lease matrix '+name)
    previous.native(e);old.preflight(e);m=common.volume(old.ImageView(e));source=e.load('block/sources.json');frozen=e.load('inputs.json')
    require(source==e.load('block/image/manual-inputs.json') and all(n in frozen and frozen[n]['sha256']==h for n,h in source.items()),
        'actual complete lease source closure')
    args=e.load('guest-execution.json')['command'];original=Path(args[args.index('--out-dir')+1]).resolve()
    require(original.is_relative_to(ROOT/'target/network-manual-apply'),'bounded actual lease execution')
    guests(e,original,m,e.read('block/image/'+m['disk']));old.compatibility(e,original,m)
    default.regressions(e,{n:r['sha256'] for n,r in frozen.items()})
    result=contract.expected()
    for n in ('schema','status','baseline','windows_configuration_changes'):result.pop(n)
    return result


def tamper(e):
    cases=[]
    def change(name,path,mutate,gate):
        value=e.load(path);mutate(value);cases.append((name,{path:value},gate))
    change('scope','formal.json',lambda v:v.update(power_loss=True),'exact lease block increment scope')
    change('shared','native/native.json',lambda v:v['identities'].pop(),'all unique current shared identities')
    change('kernel-features','block/image/kernel-build.json',lambda v:v['features'].pop(),'actual strict frozen default kernel')
    change('kernel-source','block/image/kernel-build.json',lambda v:v['source'].__setitem__(next(iter(v['source'])),'0'*64),'actual strict frozen default kernel')
    base='block/payload72/failure'
    for name,at,field,value,gate in [('counter',1,'failed_wr_operations',0,'Clear plus automatic lease exact I/O'),
            ('early-error',0,'failed_wr_operations',1,'only epoch before Clear; no early lease fault')]:
        def mutate(v,at=at,field=field,value=value):
            stats,_=l.h.audit.stats(v['snapshots'][at]);stats[field]=value
            v['commands'][at+2]['reply']['return']=copy.deepcopy(v['snapshots'][at]['blocks'])
        change(name,base+'/block-qmp.json',mutate,gate)
    change('error-event',base+'/block-qmp.json',lambda v:v.update(events=[r for r in v['events'] if r['event']!='BLOCK_IO_ERROR']),'actual automatic lease device error')
    change('fault-graph',base+'/block-qmp.json',lambda v:v['options']['file']['inject-error'][0].update(errno=0),'actual lease block graph')
    change('immutable-disk',base+'/identity-after.json',lambda v:v.update(immutable_sha256='0'*64),'executed kernel and immutable disk identity')
    for name,base,phase,before,after,gate in [
            ('clear-outcome','block/payload72/failure','BLOCK_TRY','status=0','status=78','lease live exact CLI outcomes'),
            ('read-outcome','block/payload72/failure','BLOCK_TRY','status=78','status=0','lease live exact CLI outcomes'),
            ('live-route','block/payload72/failure','BLOCK_TRY','metric 100','metric 321','lease actual live DHCP address and route'),
            ('recovery-selection','block/payload72/recovery',None,'DATA_RECOVERY Some(Previous','DATA_RECOVERY Some(Committed','actual lease recovery selection')]:
        row=e.load(base+'/boot.json');raw=row['stdout']
        if phase:
            start,end,_=common.window_bounds(raw,phase);part=raw[start:end];require(before in part,'nonvacuous '+name)
            modified=raw[:start]+part.replace(before,after,1)+raw[end:]
        else:require(before in raw,'nonvacuous '+name);modified=raw.replace(before,after,1)
        row['stdout']=modified;cases.append((name,{base+'/boot.json':row,base+'/boot-serial.log':modified.encode('utf-8')},gate))
    path='block/payload72/recovery/journal-before.bin';data=bytearray(e.read(path));data[-1]^=1
    identity=e.load('block/payload72/recovery/identity-before.json');identity['journal_sha256']=sha(data)
    cases.append(('continuity',{path:bytes(data),'block/payload72/recovery/identity-before.json':identity},'same failed lease disk into recovery'))
    change('default-path','compat/apply/boot.json',lambda v:v['command'].append('-S'),'unchanged default no-backend path')
    refused=[]
    for name,overrides,gate in cases:
        fork=Evidence(e.folder,overrides);fork.frozen=e.frozen
        try:audit(fork,physical=False)
        except AssertionError as error:require(gate in str(error),'lease control wrong gate '+name+': '+str(error));refused.append(name)
        else:raise AssertionError('lease semantic corruption accepted '+name)
    return refused


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('out-dir','roundtrip','receipt'):parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args();shared.run(a.out_dir,a.roundtrip,a.receipt,audit_fn=audit,tamper_fn=tamper,
        schema='elara.lease-block-acceptance.v1',success='LEASE_BLOCK_EVIDENCE_OK rust_tests=1434 boots=22 private_http=13 private_dns=26 roundtrip=true power_loss=false')
