"""Independent policy CLI, raw block errors, same-disk recovery and applied DHCP."""
from pathlib import Path
import argparse
import copy
import json
import re
import sys
sys.dont_write_bytecode=True
import dhcp_policy_block_formal as contract
import dhcp_policy_block_ring3 as policy
import manual_config_block_verify as old
ROOT,require,sha,Evidence=contract.ROOT,old.require,old.sha,old.Evidence
common,shared,default=old.common,old.shared,old.default


def supervision(raw):
    states=re.findall(r'NETD_SUPERVISION phase=(\w+) generation=(\d+) tick=(\d+) deadline=(\d+) restarts=(\d+) failure=(\d+)\n',raw)
    starts=[s for s in states if s[0]=='Starting'];ready=[s for s in states if s[0]=='Ready']
    backoff=[s for s in states if s[0]=='Backoff'];failed=[s for s in states if s[0]=='Failed']
    require(len(starts)==2 and len(ready)==len(backoff)==len(failed)==1,'bounded policy failure supervision')
    require(ready[0][1]==starts[0][1] and failed[0][1]==starts[1][1]!=starts[0][1] and
        int(backoff[0][3])-int(backoff[0][2])==20 and int(starts[1][2])>=int(backoff[0][3]) and
        backoff[0][4]=='1' and failed[0][4:]==('1','105'),'original policy failure backoff and pre-ready rejection')


def activation(raw):
    # NETD_POLICY is a once-per-supervision-generation diagnostic, not a
    # notification for Clear. Observe the actual post-Clear installed route;
    # full next-boot policy bytes and CLI fields are audited separately.
    ready=re.findall(r'NETD_SUPERVISION phase=Ready generation=(\d+) ',raw)
    routes=re.findall(r'NETD_ROUTE generation=(\d+) interface=1 gateway=10[.]0[.]2[.]2 metric=(\d+)\n',raw)
    begin,end,_=common.window_bounds(raw,'POLICY_ACTIVATED')
    require(len(ready)==1 and routes==[(ready[0],'322')] and
        begin<raw.index('NETD_ROUTE ')<end,'actual applied policy route after manual Clear')


def guests(e,original,manifest,disk,*,kinds=tuple(policy.manual.COSTS)):
    immutable=sha(disk[:old.START]+disk[old.START+old.SIZE:]);kernel=manifest['kernel_sha256']
    raw=old.guest(e,'block/seed',original,'block/image/'+manifest['kernel'],'block/image/'+manifest['disk'],manifest)
    policy.harness.nss.check_phase(raw,'SEED','10.0.2.42','10.0.2.3',321)
    part=policy.show(raw,'POLICY_SEED',policy.OLD)
    require(re.findall(r'status=(\d+)\n',part)==['0','0'],'seed policy actually saved and shown')
    seed=e.read('block/seed/journal-after.bin');selected=policy.mounted(seed)
    require(selected['values']==policy.OLD and not any(e.read('block/seed/journal-before.bin')),'fresh seed original policy')
    _,seed_id=old.identities(e,'block/seed',immutable,kernel)
    require(disk[old.START:old.START+old.SIZE]==seed and sha(disk)==seed_id['disk_sha256'],'actual policy seed disk')
    active=max(range(2),key=lambda b:policy.policy.lease.word(seed[b*37376:b*37376+512],8))
    next_header=4096+active*73;folders=['block/seed'];rows=[]
    require({n.split('/')[1] for n in e.files if n.startswith('block/') and n.endswith('/failure/boot.json')}==set(kinds),
        'exact policy fault scenario roster')
    for kind in kinds:
        base='block/'+kind;failure=base+'/failure';recovery=base+'/recovery'
        raw=old.guest(e,failure,original,'block/image/'+manifest['kernel'],base+'/disk.raw',manifest,kind=kind,next_header=next_header)
        text=common.window(raw,'BLOCK_TRY')
        require(re.findall(r'status=(\d+)\n',text)==(['0']*4 if kind=='none' else ['78','78','0','0']),'actual policy CLI outcomes')
        require('    inet 10.0.2.42/24\n' in text and 'default via 10.0.2.2 dev net1 metric 321\n' in text,
            'policy file write cannot alter live manual route')
        if kind=='none':policy.show(raw,'BLOCK_TRY',policy.NEW)
        else:
            require('netd next-boot=' not in text,'failed policy read cannot silently default')
            require(re.findall(r'status=(\d+)\n',common.window(raw,'POLICY_RETRY'))==['78'],'poisoned policy retry fails')
            supervision(raw)
        policy.manual.qmp_cost(e.load(failure+'/block-qmp.json'),kind)
        before,after=old.identities(e,failure,immutable,kernel)
        require(before==seed_id and e.read(failure+'/journal-before.bin')==seed,'identical initial policy seed for every fault')
        selected=policy.mounted(e.read(failure+'/journal-after.bin'))
        expected=policy.NEW if kind in ('none','flush2') else policy.OLD
        require(selected['values']==expected,'actual selected policy after device failure')
        require(selected['sequence']==policy.mounted(seed)['sequence']+(2 if kind in ('none','flush2') else 1),'exact failed policy commit count')
        require(selected['disposition']==('Previous' if kind in ('payload72','header','flush1') else 'Committed'),'actual policy discarded-bank disposition')
        peer=e.load(failure+'/backend.json');window=common.window(raw,'BLOCK_NETWORK')
        require(re.findall(r'status=(\d+)\n',window)==['0','0'] and
            '10.0.2.80 fixture.elara\n' in window and policy.harness.nss.fixture.BODY.decode() in window and
            len(peer['rows'])==1 and peer['rows'][0]['source']=='0a00022a','old live config still resolves and performs HTTP')
        network=common.window(raw,'BLOCK_NETWORK');frames=common.frames(network)
        dns=[bytes.fromhex(r['hex']) for r in frames if r['direction']=='TX' and bytes.fromhex(r['hex'])[34:38]==bytes.fromhex('cf080035')]
        require(len(dns)==2 and all(f[26:34]==bytes((10,0,2,42,10,0,2,3)) for f in dns),'policy fault actual DNS source and resolver')
        raw=old.guest(e,recovery,original,'block/image/'+manifest['kernel'],base+'/disk.raw',manifest)
        rbefore,rafter=old.identities(e,recovery,immutable,kernel)
        require(e.read(failure+'/journal-after.bin')==e.read(recovery+'/journal-before.bin') and after==rbefore,'same failed policy disk into recovery')
        label='DATA_RECOVERY Some('+selected['disposition']+' { sequence: '+str(selected['sequence'])
        require(raw.count('DATA_RECOVERY ')==1 and label in raw,'actual mounted policy recovery selection')
        if selected['disposition']=='Previous':
            require(label+', discarded_bank: '+str(selected['bank_kinds'].index('invalid'))+' })' in raw,'actual discarded policy bank')
        part=policy.show(raw,'POLICY_RESTORED',expected)
        require(re.findall(r'status=(\d+)\n',part)==['0'],'restored policy CLI succeeds')
        part=policy.show(raw,'POLICY_REWRITE',policy.NEW)
        require(re.findall(r'status=(\d+)\n',part)==['0','0'],'remount permits actual policy write and read')
        policy.manual.qmp_cost(e.load(recovery+'/block-qmp.json'),'none')
        policy.harness.nss.check_phase(raw,'POLICY_ACTIVATED','10.0.2.15','10.0.2.3',322)
        peer=e.load(recovery+'/backend.json');common.fresh_dhcp(peer['events'])
        activation(raw)
        final=policy.mounted(e.read(recovery+'/journal-after.bin'))
        require(final['values']==policy.NEW,'final persisted complete new policy')
        common.manual(final['records']['/data/netd.manual'][1],2)
        policy.policy.lease.saved_matches(final['records']['/data/netd.lease'][1],e.load(recovery+'/boot.json'),peer)
        actual=e.read(base+'/disk.raw')
        require(sha(actual)==rafter['disk_sha256'] and actual[old.START:old.START+old.SIZE]==e.read(recovery+'/journal-after.bin') and
            sha(actual[:old.START]+actual[old.START+old.SIZE:])==immutable,'actual complete recovered policy disk')
        rows.append(dict(kind=kind,values=list(expected),disposition=selected['disposition']))
        folders += [failure,recovery]
    http=sum(len(e.load(n+'/backend.json')['rows']) for n in folders)
    dns=sum(len([q for q in e.load(n+'/backend.json')['queries'] if q['name']=='fixture.elara']) for n in folders)
    require(http==1+2*len(kinds) and dns==2*http,'exact actual policy HTTP and DNS totals')
    return rows


def native(e):
    old.native(e)
    value=e.load('netd-compat/net-service-acceptance.json')
    require(value['checks']==4793 and 'checks=4793' in common.text(value['native']) and
        common.code(value['native_build'])==common.code(value['native'])==0,'all original DHCP-only checks')
    common.old.controls(value['controls'],37,1);common.old.controls(value['supervision_controls'],5,1)
    require(common.code(value['freestanding_build'])==0 and sha(e.read('netd-compat/netd.elf'))==value['elf']['sha256'] and
        value['elf']['bytes']<=16384,'actual bounded original daemon compatibility ELF')
    value=e.load('dhcp-sdk/dhcp-control-acceptance.json')
    require(common.code(value['native_build'])==common.code(value['native'])==common.code(value['freestanding_build'])==0 and
        'NET_DHCP_NATIVE_OK' in common.text(value['native']),'strict current DHCP SDK native')
    common.old.controls(value['native_controls'],3,1)
    require(sha(e.read('dhcp-sdk/netcfg.elf'))==value['elf']['sha256'] and value['elf']['bytes']<=16384,'actual bounded DHCP SDK ELF')


def audit(e,current=False,physical=True):
    if physical:common.census(e,current)
    require(e.load('formal.json')==contract.expected(),'exact policy block increment scope')
    require({n[:-15] for n in e.files if n.endswith('-execution.json') and '/' not in n}==contract.STEPS,'complete policy matrix')
    for name in contract.STEPS:
        value=e.load(name+'-execution.json')
        require(value['name']==name and value['exit_code']==0 and value['log']==name+'.log' and
            value['log_sha256']==sha(e.read(name+'.log')),'actual completed policy matrix '+name)
    native(e);old.preflight(e);manifest=common.volume(old.ImageView(e))
    source=e.load('block/sources.json');frozen=e.load('inputs.json')
    require(source==e.load('block/image/manual-inputs.json') and all(n in frozen and frozen[n]['sha256']==h for n,h in source.items()),
        'actual complete policy image input closure')
    args=e.load('guest-execution.json')['command'];original=Path(args[args.index('--out-dir')+1]).resolve()
    require(original.is_relative_to(ROOT/'target/network-manual-apply'),'bounded actual policy execution')
    guests(e,original,manifest,e.read('block/image/'+manifest['disk']))
    old.compatibility(e,original,manifest)
    default.regressions(e,{n:v['sha256'] for n,v in frozen.items()})
    result=contract.expected()
    for n in ['schema','status','baseline','windows_configuration_changes']:result.pop(n)
    return result


def tamper(e):
    cases=[]
    def change(name,path,mutate,gate):
        value=e.load(path);mutate(value);cases.append((name,{path:value},gate))
    change('scope','formal.json',lambda v:v.update(power_loss=True),'exact policy block increment scope')
    change('shared','native/native.json',lambda v:v['identities'].pop(),'all unique current shared identities')
    change('kernel-features','block/image/kernel-build.json',lambda v:v['features'].pop(),'actual strict frozen default kernel')
    change('kernel-source','block/image/kernel-build.json',lambda v:v['source'].__setitem__(next(iter(v['source'])),'0'*64),'actual strict frozen default kernel')
    base='block/payload72/failure'
    for name,at,field,value,gate in [('counter',1,'failed_wr_operations',0,'exact successful/failed I/O cost'),
            ('early-error',0,'failed_wr_operations',1,'exact pre-CLI epoch cost; no early fault')]:
        def mutate(v,at=at,field=field,value=value):
            stats,_=policy.manual.stats(v['snapshots'][at]);stats[field]=value
            v['commands'][at+2]['reply']['return']=copy.deepcopy(v['snapshots'][at]['blocks'])
        change(name,base+'/block-qmp.json',mutate,gate)
    change('error-event',base+'/block-qmp.json',lambda v:v.update(events=[r for r in v['events'] if r['event']!='BLOCK_IO_ERROR']),'one genuine device error event')
    change('fault-graph',base+'/block-qmp.json',lambda v:v['options']['file']['inject-error'][0].update(errno=0),'actual configured block graph')
    change('immutable-disk',base+'/identity-after.json',lambda v:v.update(immutable_sha256='0'*64),'executed kernel and immutable disk identity')
    for name,base,phase,old_text,new_text,gate in [
            ('cli-outcome','block/payload72/failure','BLOCK_TRY','status=78','status=0','actual policy CLI outcomes'),
            ('live-route','block/payload72/failure','BLOCK_TRY','metric 321','metric 322','policy file write cannot alter live manual route'),
            ('restored-policy','block/payload72/recovery','POLICY_RESTORED','metric=321','metric=322','actual next-boot policy show'),
            ('applied-policy-route','block/payload72/recovery',None,'gateway=10.0.2.2 metric=322','gateway=10.0.2.2 metric=100',
                'actual applied policy route after manual Clear')]:
        row=e.load(base+'/boot.json');raw=row['stdout']
        if phase:
            begin,end,_=common.window_bounds(raw,phase);part=raw[begin:end];require(old_text in part,'nonvacuous '+name)
            modified=raw[:begin]+part.replace(old_text,new_text,1)+raw[end:]
        else:
            require(old_text in raw,'nonvacuous '+name);modified=raw.replace(old_text,new_text,1)
        row['stdout']=modified;cases.append((name,{base+'/boot.json':row,base+'/boot-serial.log':modified.encode('utf-8')},gate))
    path='block/payload72/recovery/journal-before.bin';data=bytearray(e.read(path));data[-1]^=1
    identity=e.load('block/payload72/recovery/identity-before.json');identity['journal_sha256']=sha(data)
    cases.append(('continuity',{path:bytes(data),'block/payload72/recovery/identity-before.json':identity},'same failed policy disk into recovery'))
    change('default-path','compat/apply/boot.json',lambda v:v['command'].append('-S'),'unchanged default no-backend path')
    refused=[]
    for name,overrides,gate in cases:
        fork=Evidence(e.folder,overrides);fork.frozen=e.frozen
        try:audit(fork,physical=False)
        except AssertionError as error:
            require(gate in str(error),'policy control reached wrong gate '+name+': '+str(error));refused.append(name)
        else:raise AssertionError('policy semantic corruption accepted '+name)
    return refused


def run(folder,roundtrip,receipt):
    shared.run(folder,roundtrip,receipt,audit_fn=audit,tamper_fn=tamper,schema='elara.policy-block-acceptance.v1',
        success='POLICY_BLOCK_EVIDENCE_OK rust_tests=1434 boots=22 private_http=13 private_dns=26 roundtrip=true power_loss=false')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ['out-dir','roundtrip','receipt']:parser.add_argument('--'+n,type=Path,required=True)
    args=parser.parse_args();run(args.out_dir,args.roundtrip,args.receipt)
