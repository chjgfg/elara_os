"""Independent raw block-error audit, designated semantic refusals and safe reimport."""
from pathlib import Path
import argparse
import copy
import hashlib
import json
import re
import sys
sys.dont_write_bytecode=True
import manual_config_block_formal as contract
import manual_config_block_audit as block
import manual_config_apply_verify as common
import manual_config_live_verify as shared
import default_boot_verify as default
ROOT,require,sha,Evidence=contract.ROOT,common.require,common.sha,shared.Evidence
START,SIZE=4096*512,146*512


class VirtualPath:
    """Route all reusable raw readers through the same override-aware evidence."""
    def __init__(self,e,name):self.e,self.name=e,name
    def __truediv__(self,name):return VirtualPath(self.e,self.name+'/'+name)
    def read_bytes(self):return self.e.read(self.name)
    def read_text(self,encoding='utf-8'):return self.read_bytes().decode(encoding)


class ImageView:
    def __init__(self,e):
        self.e=e;self.files={n[6:]:v for n,v in e.files.items() if n.startswith('block/')}
    def read(self,name):return self.e.read(name if name=='inputs.json' or name.startswith('frozen/') else 'block/'+name)
    def load(self,name):return json.loads(self.read(name))


def identities(e,base,immutable,kernel):
    before=e.load(base+'/identity-before.json');after=e.load(base+'/identity-after.json')
    for name,value in [('before',before),('after',after)]:
        require(value['kernel_sha256']==kernel and value['disk_bytes']==16*1048576 and
            value['immutable_sha256']==immutable,'executed kernel and immutable disk identity')
        require(value['journal_sha256']==sha(e.read(base+'/journal-'+name+'.bin')),'actual per-boot journal identity')
    return before,after


def guest(e,base,original,kernel,disk,manifest,*,backend=True,kind='none',next_header=None):
    row=e.load(base+'/boot.json');raw=row['stdout'];default.guest(row,[7,0])
    require(e.read(base+'/boot-serial.log').decode('utf-8')==raw,'exact original complete serial')
    args=row['command']
    require(Path(args[args.index('-kernel')+1]).resolve()==original/kernel,'actual executed kernel path')
    for flag,value in [('-m','20M'),('-smp','2'),('-cpu','max'),('-nic','none')]:
        require(args[args.index(flag)+1]==value,'original guest bound '+flag)
    require(e.load('emulator.json')['qemu-system-x86_64.exe']['sha256']==manifest['qemu_sha256'],
        'actual release emulator identity')
    require(Path(args[0]).name=='qemu-system-x86_64.exe' and
        e.load('emulator.json')['qemu-system-x86_64.exe']['command'][0]==args[0],'actual executed emulator path')
    if backend:
        require('-drive' not in args and args.count('-blockdev')==1 and '-S' in args and args.count('-qmp')==1,
            'explicit opt-in paused QMP backend')
        qmp=e.load(base+'/block-qmp.json');graph=json.loads(args[args.index('-blockdev')+1])
        require(graph==dict(**qmp['options'],**{'node-name':'asyncblock'}),'actual configured block graph')
        file={'driver':'file','filename':str(original/disk)}
        child={'driver':'blkdebug','image':file}
        states=[{'event':'write_aio','state':i,'new_state':i+1} for i in range(1,75)]
        if kind!='none':
            rule=dict(errno=5,once=True,immediately=False)
            if kind in ('payload','payload72','header'):
                rule.update(event='write_aio',sector=next_header+{'payload':1,'payload72':72,'header':0}[kind],
                    state=74 if kind=='payload' else 75)
            else:
                rule.update(event='flush_to_disk',state=75 if kind=='flush1' else 76)
                if kind=='flush2':states.append({'event':'flush_to_disk','state':75,'new_state':76})
            child.update({'inject-error':[rule],'set-state':states})
        require(qmp['options']=={'driver':'raw','file':child},'exact disk and fault graph')
        commands=qmp['commands']
        require([c['execute'] for c in commands]==['qmp_capabilities','cont','query-blockstats','query-blockstats'] and
            all(c['id']==i and c['reply']['id']==i and 'error' not in c['reply'] and 'return' in c['reply']
                for i,c in enumerate(commands)),'complete actual QMP command replies')
        require([c['reply']['return'] for c in commands[2:]]==[s['blocks'] for s in qmp['snapshots']],
            'snapshots bind to raw QMP replies')
        require(re.fullmatch(r'tcp:127[.]0[.]0[.]1:[0-9]+,server=on,wait=off',args[args.index('-qmp')+1]),'private QMP')
        require(re.fullmatch(r'socket,id=external,connect=127[.]0[.]0[.]1:[0-9]+',args[args.index('-netdev')+1]),'private Ethernet')
        peer=e.load(base+'/backend.json');require(not peer['errors'],'error-free fixture')
        block.nss.check_traffic(raw,peer['events']);common.peer_http(peer['events'],peer)
        require([v['ordinal'] for v in peer['events']]==list(range(len(peer['events']))),'complete ordered peer frames')
    else:
        require('-blockdev' not in args and '-qmp' not in args and '-S' not in args and
            args[args.index('-drive')+1]=='file='+str(original/disk)+',format=raw,if=none,id=asyncblock,cache=writeback',
            'unchanged default no-backend path')
        require(args[args.index('-netdev')+1].startswith('user,id=external,') and
            args[args.index('-netdev')+1].endswith(',restrict=on'),'restricted original default network')
    require(any('virtio-blk-pci,' in a and 'drive=asyncblock' in a for a in args),'original actual VirtIO disk')
    return raw


def virtual_io(e,original,manifest,disk):
    immutable=sha(disk[:START]+disk[START+SIZE:]);kernel=manifest['kernel_sha256']
    seed_base='block/seed'
    raw=guest(e,seed_base,original,'block/image/'+manifest['kernel'],'block/image/'+manifest['disk'],manifest)
    before,seed_identity=identities(e,seed_base,immutable,kernel)
    require(not any(e.read(seed_base+'/journal-before.bin')),'actual empty seed journal')
    block.nss.check_phase(raw,'SEED','10.0.2.42','10.0.2.3',321)
    seed=e.read(seed_base+'/journal-after.bin');selected=block.mounted(seed)
    require(selected['address']=='10.0.2.42' and disk[START:START+SIZE]==seed,'actual saved seed disk')
    require(seed_identity['disk_sha256']==sha(disk),'seed full disk identity')
    active=max(range(2),key=lambda bank:common.lease.word(seed[bank*37376:bank*37376+512],8))
    next_header=4096+active*73
    require(set(n.split('/')[1] for n in e.files if n.startswith('block/') and n.endswith('/failure/boot.json'))==set(block.COSTS),
        'exact six real block scenarios')
    http=0;dns=0
    folders=[seed_base];rows=[]
    for kind in block.COSTS:
        base='block/'+kind;failure=base+'/failure';recovery=base+'/recovery'
        raw=guest(e,failure,original,'block/image/'+manifest['kernel'],base+'/disk.raw',manifest,kind=kind,next_header=next_header)
        checked=block.failure(VirtualPath(e,failure),kind,retry=kind!='none',network=True)
        fbefore,fafter=identities(e,failure,immutable,kernel)
        require(e.read(failure+'/journal-before.bin')==seed and fbefore['disk_sha256']==seed_identity['disk_sha256'],
            'every fault starts from identical seed disk')
        guest(e,recovery,original,'block/image/'+manifest['kernel'],base+'/disk.raw',manifest)
        restored=block.recovery(VirtualPath(e,recovery),checked['disk_selection'])
        rbefore,rafter=identities(e,recovery,immutable,kernel)
        require(e.read(failure+'/journal-after.bin')==e.read(recovery+'/journal-before.bin') and fafter==rbefore,
            'same failed disk survives into recovery unchanged')
        final=e.read(base+'/disk.raw')
        require(sha(final)==rafter['disk_sha256'] and sha(final[:START]+final[START+SIZE:])==immutable and
            final[START:START+SIZE]==e.read(recovery+'/journal-after.bin'),'actual final full disk bytes')
        window=block.section(raw,'BLOCK_NETWORK',wire=True)
        queries=[bytes.fromhex(h) for h in block.nss.traffic(window,'TX') if bytes.fromhex(h)[34:38]==bytes.fromhex('cf080035')]
        address=43 if kind=='none' else 42
        require(len(queries)==2 and all(f[26:34]==bytes((10,0,2,address,10,0,2,3)) for f in queries),'actual fault-window DNS source and resolver')
        rows.append(dict(kind=kind,cost=checked['cost'],**restored))
        folders += [failure,recovery]
    for base in folders:
        peer=e.load(base+'/backend.json');http+=len(peer['rows'])
        dns+=len([q for q in peer['queries'] if q['name']=='fixture.elara'])
    require(http==19 and dns==38,'exact actual HTTP and DNS totals')
    return rows


def compatibility(e,original,manifest):
    copied=e.load('compat-image/copy.json')
    require(copied['origin']=='block/image' and copied['data_reset'] is False and
        set(copied['files'])=={'image.json','manual-inputs.json',manifest['kernel'],manifest['disk']},'explicit compatibility seed copy')
    for n,value in copied['files'].items():
        raw=e.read('block/image/'+n)
        require(value==dict(bytes=len(raw),sha256=sha(raw)),'exact copied compatibility input')
        if n!=manifest['disk']:require(e.read('compat-image/'+n)==raw,'unmodified compatibility image input')
    seed=e.read('block/image/'+manifest['disk']);immutable=sha(seed[:START]+seed[START+SIZE:])
    previous=e.read('block/seed/journal-after.bin');previous_id=e.load('block/seed/identity-after.json')
    for label in ['apply','restore-clear','tombstone']:
        base='compat/'+label
        raw=guest(e,base,original,'compat-image/'+manifest['kernel'],'compat-image/'+manifest['disk'],manifest,backend=False)
        before,after=identities(e,base,immutable,manifest['kernel_sha256'])
        require(e.read(base+'/journal-before.bin')==previous and before==previous_id,'default compatibility same-disk continuity')
        phases=['APPLY'] if label=='apply' else ['RESTORED','CLEAR'] if label=='restore-clear' else ['TOMBSTONE']
        for name in phases:
            part=common.window(raw,name);address='10.0.2.42' if name in ('APPLY','RESTORED') else '10.0.2.15'
            require('    inet '+address+'/24\n' in part and 'error=' not in part,'default compatibility actual address')
            expected=[0]*(4 if name in ('APPLY','CLEAR') else 3)
            require(list(map(int,re.findall(r'status=(\d+)\n',part)))==expected,'default compatibility exact CLI outcomes')
            require(('desired saved' in part)==(name in ('APPLY','CLEAR')),'default compatibility actual save')
        if label=='restore-clear':require(not block.nss.traffic(raw[:common.window_bounds(raw,'CLEAR')[2]],'TX'),'manual cold boot sends no DHCP')
        previous=e.read(base+'/journal-after.bin');previous_id=after
        banks=common.lease.journal(previous)
        if label!='apply':common.manual(banks[-1][1]['/data/netd.manual'][1],2)
        if label=='apply':
            record=banks[-1][1]['/data/netd.manual'][1]
            require(record[40:45]==bytes((10,0,2,42,24)) and record[45]==0,'default no-DNS persisted Apply')
    final=e.read('compat-image/'+manifest['disk'])
    require(final[START:START+SIZE]==previous and sha(final)==previous_id['disk_sha256'],'actual final compatibility disk')


def native(e):
    shared.native(e)
    for folder,filename,checks,count,binary in [('io','io.json',5286,5,'io-probe.elf'),
            ('reconcile','reconcile.json',77,7,'reconcile-probe.elf'),('request-cli','cli.json',2590,5,'netcfg.elf')]:
        path=folder+'/'+filename;value=e.load(path)
        require(value['checks']==checks and common.code(value['freestanding'])==0,'strict current native '+folder)
        common.controls(e,path,count,1)
        elf=common.loader.elf_audit(e.read(folder+'/'+binary))
        require(elf==value['elf'] and elf['bytes']<=16384 and not elf['wx'] and not elf['needed'] and not elf['undefined'],
            'bounded actual ELF '+folder)
    common.controls(e,'netd-apply/netd.json',5,1)
    value=e.load('netd-apply/netd.json')
    require(value['checks']==1813 and common.code(value['elf']['main_build'])==common.code(value['elf']['library_build'])==0,
        'strict current netd eager pair')
    for kind,name in [('main','netd'),('library','net-manual.so')]:
        raw=e.read('netd-apply/'+name);record=value['elf'][kind]
        require(len(raw)==record['bytes']<=16384 and sha(raw)==record['sha256'],'bounded actual netd pair')


def preflight(e):
    lifecycle=e.load('backend/lifecycle.json')
    require(lifecycle==dict(cases=[dict(name=n,failure_collected=True,incomplete_success_refused=True)
        for n in ['unconfigured','startup-error']],ring3=False,original_error_preserved=True),'failure collection cannot certify incomplete success')
    value=e.load('backend/preflight.json')
    require(value['status']=='backend_preflight_passed' and value['ring3'] is False and value['power_loss'] is False and
        value['qemu_io_sha256']==e.load('emulator.json')['qemu-io.exe']['sha256'],'actual backend tool and scope')
    require([r['kind'] for r in value['cases']]==['none','write','flush'],'complete three backend controls')
    for row in value['cases']:
        kind=row['kind'];raw=e.read('backend/'+kind+'.raw')
        require(row==e.load('backend/'+kind+'.json') and row['exit_code']==(0 if kind=='none' else 1) and
            row['disk_sha256']==sha(raw),'actual backend results')
        require(raw[512:1024]==bytes([51 if kind=='write' else 34 if kind=='none' else 17])*512,'actual one-shot backend write bytes')
        if kind!='none':require(raw[1024:1536]==bytes([34])*512,'backend remains writable after one-shot error')


def audit(e,current=False,physical=True):
    if physical:common.census(e,current)
    require(e.load('formal.json')==contract.expected(),'exact block increment scope')
    require({n[:-15] for n in e.files if n.endswith('-execution.json') and '/' not in n}==contract.STEPS,'complete block matrix')
    for name in contract.STEPS:
        row=e.load(name+'-execution.json')
        require(row['name']==name and row['exit_code']==0 and row['log']==name+'.log' and
            row['log_sha256']==sha(e.read(name+'.log')),'actual completed matrix step '+name)
    native(e);preflight(e)
    view=ImageView(e);manifest=common.volume(view)
    source=e.load('block/sources.json');frozen=e.load('inputs.json')
    require(source==e.load('block/image/manual-inputs.json') and
        all(n in frozen and frozen[n]['sha256']==h for n,h in source.items()),'actual complete current image input closure')
    execution=e.load('guest-execution.json')['command'];original=Path(execution[execution.index('--out-dir')+1]).resolve()
    require(original.is_relative_to(ROOT/'target/network-manual-apply'),'bounded original execution')
    disk=e.read('block/image/'+manifest['disk'])
    virtual_io(e,original,manifest,disk);compatibility(e,original,manifest)
    default.regressions(e,{n:v['sha256'] for n,v in frozen.items()})
    result=contract.expected()
    for name in ['schema','status','baseline','windows_configuration_changes']:result.pop(name)
    return result


def tamper(e):
    cases=[]
    def change(name,path,mutate,gate):
        value=e.load(path);mutate(value);cases.append((name,{path:value},gate))
    change('scope','formal.json',lambda v:v.update(power_loss=True),'exact block increment scope')
    change('shared-identities','native/native.json',lambda v:v['identities'].pop(),'all unique current shared identities')
    change('kernel-features','block/image/kernel-build.json',lambda v:v['features'].pop(),'actual strict frozen default kernel')
    change('kernel-source','block/image/kernel-build.json',lambda v:v['source'].__setitem__(next(iter(v['source'])),'0'*64),'actual strict frozen default kernel')
    base='block/payload/failure'
    # Keep snapshots AND their raw replies in sync to reach the cost gate.
    for name,at,field,value,gate in [('error-counter',1,'failed_wr_operations',0,'exact successful/failed I/O cost'),
            ('early-error',0,'failed_wr_operations',1,'exact pre-CLI epoch cost; no early fault')]:
        def mutate(v,at=at,field=field,value=value):
            stats,_=block.stats(v['snapshots'][at]);stats[field]=value
            v['commands'][at+2]['reply']['return']=copy.deepcopy(v['snapshots'][at]['blocks'])
        change(name,base+'/block-qmp.json',mutate,gate)
    change('error-event',base+'/block-qmp.json',lambda v:v.update(events=[r for r in v['events'] if r['event']!='BLOCK_IO_ERROR']),
        'one genuine device error event')
    change('fault-graph',base+'/block-qmp.json',lambda v:v['options']['file']['inject-error'][0].update(errno=0),'actual configured block graph')
    change('immutable-disk',base+'/identity-after.json',lambda v:v.update(immutable_sha256='0'*64),'executed kernel and immutable disk identity')
    path='block/payload/recovery/journal-before.bin'
    data=bytearray(e.read(path));data[-1]^=1
    before=e.load('block/payload/recovery/identity-before.json');before['journal_sha256']=sha(data)
    cases.append(('recovery-continuity',{path:bytes(data),'block/payload/recovery/identity-before.json':before},
        'same failed disk survives into recovery unchanged'))
    for name,base,old,new,gate in [('live-address','block/payload/failure','    inet 10.0.2.42/24','    inet 10.0.2.99/24','actual fault live address'),
            ('recovery-choice','block/payload/recovery','DATA_RECOVERY Some(Committed','DATA_RECOVERY Some(Previous','actual mounted recovery selection')]:
        row=e.load(base+'/boot.json');require(old in row['stdout'],'nonvacuous '+name)
        row['stdout']=row['stdout'].replace(old,new,1)
        cases.append((name,{base+'/boot.json':row,base+'/boot-serial.log':row['stdout'].encode('utf-8')},gate))
    change('default-path','compat/apply/boot.json',lambda v:v['command'].append('-S'),'unchanged default no-backend path')
    refused=[]
    for name,overrides,gate in cases:
        fork=Evidence(e.folder,overrides);fork.frozen=e.frozen
        try:audit(fork,physical=False)
        except AssertionError as error:
            require((gate in str(error)) if gate else str(error)=='','semantic control reached wrong gate '+name+': '+str(error))
            refused.append(name)
        else:raise AssertionError('semantic corruption accepted '+name)
    return refused


def run(folder,roundtrip,receipt):
    shared.run(folder,roundtrip,receipt,audit_fn=audit,tamper_fn=tamper,schema='elara.manual-block-acceptance.v1',
        success='MANUAL_BLOCK_EVIDENCE_OK rust_tests=1434 boots=22 private_http=19 private_dns=38 roundtrip=true power_loss=false')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ['out-dir','roundtrip','receipt']:parser.add_argument('--'+n,type=Path,required=True)
    args=parser.parse_args();run(args.out_dir,args.roundtrip,args.receipt)
