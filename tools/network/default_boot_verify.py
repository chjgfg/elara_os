"""Independent default-boot wire, image, lifecycle and archive audit."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import io
import json
from pathlib import Path,PurePosixPath
import re
import sys
import tarfile
sys.dont_write_bytecode=True
import authenticated_time_verify as timewire
import lease_persistence_verify as lease
import config_ring3_acceptance as config

ROOT=Path(__file__).resolve().parents[2]
require=timewire.require
FRAME=re.compile(r'EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n')
def sha(data):return hashlib.sha256(data).hexdigest()
def text(raw):return FRAME.sub('',raw)
def wire(raw):return ''.join('EXTERNAL_NIC_'+d+' hex='+h+'\n' for d,h in FRAME.findall(raw))

class Evidence:
    def __init__(self,folder=None,archive=None):
        self.folder=folder;self.files={};self.cache={}
        if folder is not None:
            for p in sorted(folder.rglob('*')):
                if p.is_file():self.files[p.relative_to(folder).as_posix()]=dict(bytes=p.stat().st_size,sha256=timewire.file_hash(p))
        else:
            with tarfile.open(archive,'r|gz') as package:
                for member in package:
                    path=PurePosixPath(member.name)
                    require(path.parts and path.parts[0]=='evidence' and '..' not in path.parts and
                        member.isfile() and not member.issym() and not member.islnk(),'safe regular reimport member')
                    name=PurePosixPath(*path.parts[1:]).as_posix()
                    require(name not in self.files,'unique reimport name')
                    keep=name.endswith(('.json','.log','.raw','.bin','.full')) or name.startswith('frozen/') or '/users/' in name
                    digest=hashlib.sha256();count=0;data=bytearray() if keep else None
                    stream=package.extractfile(member)
                    for block in iter(lambda:stream.read(1048576),b''):
                        count+=len(block);digest.update(block)
                        if keep:data.extend(block)
                    require(count==member.size,'complete reimport bytes')
                    self.files[name]=dict(bytes=count,sha256=digest.hexdigest())
                    if keep:self.cache[name]=bytes(data)
    def read(self,name):return (self.folder/name).read_bytes() if self.folder else self.cache[name]
    def load(self,name):return json.loads(self.read(name).decode('utf-8'))

def exchanges(raw,minimum=1):
    rows=timewire.udp_rows(wire(raw));row_index=0;requests=[];by_nonce={};accepted=[];last_reply=None;active=None
    pattern=r'AUTHENTICATED_TIME_REQUEST tick=[^\n]+|AUTHENTICATED_TIME_INSTALLED tick=[^\n]+|NETWORK_BOOT_TIME_RETRY [^\n]+|EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+'
    for event in re.finditer(pattern,raw):
        value=event[0]
        if value.startswith('AUTHENTICATED_TIME_REQUEST'):
            m=re.fullmatch(r'AUTHENTICATED_TIME_REQUEST tick=([0-9]+) disposition=(New|Replaced) nonce=([0-9a-f]{64})',value)
            require(m is not None and m[3] not in by_nonce,'fresh actual time request nonce')
            active=dict(tick=int(m[1]),nonce=m[3],sent=False,reply=False);by_nonce[m[3]]=active;requests.append(active);last_reply=None
        elif value.startswith('NETWORK_BOOT_TIME_RETRY'):active=None;last_reply=None
        elif value.startswith('EXTERNAL_NIC_'):
            candidates=timewire.udp_rows(value+'\n')
            if not candidates:continue
            require(len(candidates)==1,'one time datagram');row=candidates[0];row_index+=1
            if row['direction']=='TX':
                packet=row['payload'];require(len(packet)==1024 and packet[:8]==b'ROUGHTIM' and
                    int.from_bytes(packet[8:12],'little')==1012,'padded actual request')
                fields=timewire.tlv(packet[12:]);nonce=timewire.field(fields,b'NONC',32).hex()
                require(active is not None and active['nonce']==nonce and not active['sent'] and
                    row['source']==55000 and row['target']==2002,'current nonce and exact request tuple')
                require(timewire.field(fields,b'SRV\0',32)==hashlib.sha512(b'\xff'+timewire.PIN).digest()[:32] and
                    not any(timewire.field(fields,b'ZZZZ')),'pinned server and zero padding')
                active.update(sent=True,source=row['source_ip'].hex(),target=row['target_ip'].hex(),request_sha256=sha(packet))
            else:
                reply_fields=timewire.tlv(row['payload'][12:]);nonce=timewire.field(reply_fields,b'NONC',32).hex()
                require(nonce in by_nonce,'response has actual request');request=by_nonce[nonce]
                require(request['sent'] and not request['reply'] and row['source']==2002 and row['target']==55000 and
                    row['source_ip'].hex()==request['target'] and row['target_ip'].hex()==request['source'],'exact reversed reply tuple')
                proof=timewire.verify_response(row['payload'],bytes.fromhex(nonce));request['reply']=True
                if request is active:last_reply=(request,proof)
        else:
            match=re.fullmatch(r'AUTHENTICATED_TIME_INSTALLED tick=([0-9]+) unix=([0-9]+) uncertainty_ns=([0-9]+) source=roughtime rtc_approved=false',value)
            require(match is not None and last_reply is not None,'atomic install follows current verified response')
            request,proof=last_reply;tick,center,error=map(int,match.groups());elapsed=tick-request['tick']
            require(elapsed>=0,'monotonic signed time exchange')
            quantized=(elapsed*11932*1000000000+1193182-1)//1193182+2*((11932*1000000000+1193182-1)//1193182)
            widened=(quantized*1000000+999000-1)//999000
            require(widened<=10000000000 and center==proof['midpoint'] and
                error==proof['radius']*1000000000+widened,'exact bounded RTT, quantization and drift uncertainty')
            accepted.append(dict(nonce=request['nonce'],tick=tick,**proof));last_reply=None
    require(row_index==len(rows) and len(accepted)>=minimum,'complete actual datagrams and installed signed time')
    if minimum>=2:require(accepted[1]['tick']-accepted[0]['tick']>=30000,'automatic refresh interval')
    return accepted

def public_window(raw,host):
    if '@@DEFAULT_HTTPS_' not in raw:
        begin='DEFAULT_HTTPS_BEGIN '+host+'\n';end='DEFAULT_HTTPS_END '+host+'\n'
    else:
        begin='@@DEFAULT_HTTPS_BEGIN '+host+'@@';end='@@DEFAULT_HTTPS_END '+host+'@@'
    require(raw.count(begin)==raw.count(end)==1,'complete exact public boundaries')
    left,right=raw.find(begin)+len(begin),raw.find(end)
    require(left<=right,'ordered public boundaries')
    require('DEFAULT_HTTPS_' not in raw[left:right],'no nested or mixed public boundaries')
    return raw[left:right]


def public(raw,refresh=False):
    clean=text(raw);hosts=['www.baidu.com','ping.chinaz.com']
    require(set(timewire.tls_sni_names(wire(raw)))==set(hosts),'exact public ClientHello names')
    sections=[]
    for host in hosts:
        sections.append(public_window(clean,host))
    if refresh:sections.append(clean.split('DEFAULT_REFRESH_BEGIN\n')[1].split('DEFAULT_REFRESH_END\n')[0])
    for part in sections:
        require(re.search(r'^HTTP/1[.]1 200(?: |$)',part,re.M) and re.search(r'^0$',part,re.M),'HTTP200 and curl zero')
        details=re.findall(r'^net: https detail (.*)$',part,re.M);require(len(details)==1,'one TLS completion')
        values={k:int(v) for k,v in re.findall(r'([a-z_]+)=(-?[0-9]+)',details[0])}
        require(all(values.get(k)==0 for k in ['result','transfer','tls','system','cleanup','entropy',
            'verify_flags','live_bytes','slot_exhaustions','byte_limit_exhaustions','allocator_failures']) and
            0<values['peak_bytes']<=131072,'original verified TLS and memory bounds')
    return len(sections)

def guest(row,expected_exits):
    raw=row['stdout'];clean=text(raw)
    require(row['exit_code']==33 and 'SERVICE_INIT_FAIL' not in clean,'real guest exit')
    require(re.findall(r'^PASS (\S+)',clean,re.M)==['unified_boot_pool','static_elf_stack',
        'service_init_ring3_supervision_reboot_reclaim'],'default skips acceptance applications')
    for marker in ['NETWORK_DEFAULT_BOOT entry=init acceptance_probes=false',
        'NETWORK_BOOT_CONSOLE policy=dhcp time=authenticated offline_console=true exit_zero=shutdown',
        'SERVICE_RESOURCES_BALANCED','HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0',
        'EXTERNAL_DMA_RECLAIM pages=3','USER_ACCEPTANCE_OK']:
        require(clean.count(marker)==1,'unique real lifecycle '+marker)
    require(re.search(r'SERVICE_ACCEPTANCE_OK tasks=0 pages=[1-9][0-9]* fd=0 ipc=0 device=0 timers=0',clean),
        'original service resource terminal gate')
    require([int(v) for v in re.findall(r'^NETWORK_BOOT_SHELL_EXIT status=([0-9]+)$',clean,re.M)]==expected_exits,
        'actual console exit sequence')
    require('TLS_TIME_SOURCE source=none quality=uninitialized policy=roughtime-pinned rtc_reads=0 rtc_writes=0' in clean and
        'fixture_operator_assertion' not in clean,'no RTC approval')
    return clean

def volume(e):
    manifest=e.load('image/image.json');kernel=e.load('image/kernel-build.json')
    require(manifest['schema']=='elara.default-network-image.v1' and
        kernel['features']==['network-authenticated-time','network-default-boot'] and
        kernel['source']==e.load('source.json') and kernel['build']['exit_code']==kernel['clippy']['exit_code']==0 and
        manifest['kernel_sha256']==kernel['artifact']['sha256']==e.files['image/kernel.bin']['sha256'],'strict actual default kernel identity')
    disk=e.read('image/unified-irq.raw');startup=disk[1048576:2097152]
    require(sha(startup)==manifest['boot_volume_sha256'],'immutable boot volume')
    with tarfile.open(fileobj=io.BytesIO(startup)) as package:
        members=package.getmembers();names=package.getnames();require(len(names)==len(set(names)),'unique archive entries')
        files=[m.name for m in members if m.isfile()]
        require(sorted(files)==manifest['files'] and len(files)==22 and
            'bin/boot-probe' not in files and 'etc/resolv.conf' not in files,'bounded exact release inventory')
        for name,path in [('bin/init','image/users/init'),('bin/netd','image/users/netd'),
                ('bin/shell','image/users/shell'),('bin/diag','image/users/diag'),
                ('lib/net-https','image/net_https.elf'),('etc/tls/server-auth-roots.bin','frozen/src/user_runtime/sdk/tls/roots/server-auth-roots.bin')]:
            require(sha(package.extractfile(name).read())==e.files[path]['sha256'],'executed release ELF/root '+name)
        for name,binary in [('bin/getent','net_cli_https'),('bin/curl','net_cli_https'),
                ('lib/net-cli-fixed','net_cli_fixed'),('lib/net-cli-dhcp','net_cli_dhcp'),
                ('lib/net-cli-result','net_cli_result'),('lib/net-http','net_http'),('lib/net-http-dhcp','net_http_dhcp'),
                ('lib/net-cli-fixed-https','net_cli_fixed_https'),('lib/net-cli-dhcp-https','net_cli_dhcp_https'),
                ('lib/net-cli-result-https','net_cli_result_https')]:
            require(sha(package.extractfile(name).read())==e.files['image/users/'+binary]['sha256'],'executed helper dependency '+name)
        for name,value in [('etc/init.commands',b'network-console\nresources\nquit\n'),
                ('etc/nss-dns.conf',b'dhcp 1 0\n'),('etc/nsswitch.conf',b'hosts: dns\n'),('etc/hosts',b'')]:
            require(package.extractfile(name).read()==value,'exact startup policy '+name)
        service=b'netd|/bin/netd|daemon|notify|failure|200|15|20|80|3|10000|64|10|81920|/home|-|-|netd,--supervised|-\n'
        require(package.extractfile('etc/services').read()==service and
            package.getmember('etc/tls/server-auth-roots.bin').mode==0o444,'original bounded netd policy and root mode')
    return kernel

def regressions(e,source):
    tree=ast.parse(e.read('frozen/tools/user_runtime/acceptance.py').decode('utf-8'))
    scenarios=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and
        any(isinstance(t,ast.Name) and t.id=='SCENARIOS' for t in n.targets))
    require(len(scenarios)==19,'original complete scenarios')
    def subset(snapshot):require(all(source.get(k)==v for k,v in snapshot['entries'].items()),'regression source freeze')
    default=e.load('regressions/default/build.json');subset(default['source'])
    require(default['build']['exit_code']==default['clippy']['exit_code']==0,'strict default build')
    for name,cpu in [('baremetal.json','max'),('baremetal-sse.json','qemu64')]:
        value=e.load('regressions/default/'+name);subset(value['source'])
        require(value['cpu']==cpu and value['scenarios']==scenarios and value['boot_volume_unchanged'] and
            value['image_sha256']==e.files['regressions/default/kernel32.elf']['sha256'],'actual default regression image')
        for stage,marker in [('result','DATA_CREATED'),('reboot','DATA_RETAINED')]:
            row=value[stage];require(row['exit_code']==33 and row['uart_controls']==[0,1] and marker in row['stdout'] and
                re.findall(r'^PASS (\S+)',row['stdout'],re.M)==scenarios and 'USER_ACCEPTANCE_OK' in row['stdout'],
                'complete original default regression')
    value=e.load('regressions/config/regression.json');subset(value['source']);subset(value['build']['source'])
    require(len(value['runs'])==2 and value['build']['build']['exit_code']==value['build']['clippy']['exit_code']==0,'configuration matrix')
    for epoch,row in enumerate(value['runs'],1):
        command=row['command'];kernel=Path(command[command.index('-kernel')+1])
        config.check_run(row,False,epoch,kernel,Path(command[0]),value['uart_commands'])
        observation=e.load('regressions/config/observation-'+str(epoch)+'.json')
        config.observation_guard(observation,row,observation['identity'])
        require(observation['identity']['kernel_sha256']==e.files['regressions/config/kernel32.elf']['sha256'],'configuration executed image')

def audit(e,current=False):
    formal=e.load('formal.json');source=e.load('source.json')
    require(formal['schema']=='elara.default-network-boot.v1' and formal['status']=='formal_results_complete_pending_independent_verification' and formal['source']==source and
        {k:v for k,v in e.files.items() if k!='formal.json'}==formal['files'],'complete frozen evidence census')
    require(formal['guest_boots']==formal['regression_boots']==6 and formal['public_https']==7 and formal['native_tests']==1400 and
        formal['default_network_startup'] is True and formal['automatic_authenticated_time_refresh'] is True and
        formal['complete_p3'] is False and formal['complete_network_plan'] is False and
        formal['configurable_policy_persistence'] is False and formal['windows_configuration_changes']==0,'precise frozen scope')
    for path,digest in source.items():
        require(e.files['frozen/'+path]['sha256']==digest,'frozen source bytes '+path)
        if current:require(timewire.file_hash(ROOT/path)==digest,'current source '+path)
    kernel=volume(e);original=(ROOT/kernel['artifact']['path']).resolve();previous=None;public_count=0;signed=[]
    manifest=e.load('image/image.json')
    def command_identity(row,disk):
        command=row['command']
        require(Path(command[command.index('-kernel')+1]).resolve()==original and
            Path(command[command.index('-drive')+1].split(',',1)[0][5:]).resolve()==disk and
            command[command.index('-m')+1]=='20M' and command[command.index('-smp')+1]=='2' and
            command[command.index('-cpu')+1]=='max' and command[command.index('-nic')+1]=='none','actual bounded default guest command')
        require(timewire.file_hash(Path(command[0]))==manifest['qemu_sha256'],'original emulator identity')
    for epoch in [1,2]:
        base='boot-'+str(epoch)+'/';row=e.load(base+'boot.json');raw=row['stdout'];guest(row,[7,0])
        require(e.read(base+'boot-serial.log').decode('utf-8')==raw,'exact raw serial capture')
        command_identity(row,original.parent/'unified-irq.raw')
        before=e.read(base+'journal-before.bin');after=e.read(base+'journal-after.bin')
        if epoch==1:require(not lease.journal(before),'fresh actual data journal')
        else:require(before==previous,'exact same persisted bytes survive reboot')
        hint=lease.saved(lease.journal(before)[-1][1]['/data/netd.lease'][1])['address'] if epoch==2 else None
        events=[dict(direction=d,hex=h) for d,h in FRAME.findall(raw)]
        messages=lease.wire_audit.dhcp_rows(events)
        require([r['kind'] for r in messages]==[1,2,3,5] and len({r['xid'] for r in messages})==1,'new full DORA each boot')
        discover,offer,request,ack=messages
        require(discover['ciaddr']==bytes(4) and discover['options'].get(50)==hint and 54 not in discover['options'] and
            request['options'][50]==offer['yiaddr']==ack['yiaddr'],'historical preference only then new ACK')
        require(any(i>ack['ordinal'] and d=='TX' and bytes.fromhex(h)[12:14]==b'\x08\x06' and
            bytes.fromhex(h)[28:32]==bytes(4) and bytes.fromhex(h)[38:42]==ack['yiaddr']
            for i,(d,h) in enumerate(FRAME.findall(raw))),'new ACK then original conflict probe')
        saved=lease.journal(after)[-1][1]['/data/netd.lease'][1];lease.saved_matches(saved,row,dict(events=events))
        require(int.from_bytes(lease.journal(after)[-1][1]['/data/service.epoch'][1],'little')==epoch and
            'SERVICE_BOOT_EPOCH '+str(epoch)+'\n' in text(raw),'actual persistent controller epoch')
        previous=after;signed.append(exchanges(raw,2 if epoch==1 else 1));public_count+=public(raw,epoch==1)
    link=e.load('link/boot.json');clean=guest(link,[7,0]);public_count+=public(link['stdout']);signed.append(exchanges(link['stdout']))
    command_identity(link,original.parent/'unified-irq.raw')
    require(clean.index('EXTERNAL_LINK_STATE up=false initial=true')<clean.index('DEFAULT_OFFLINE_READY')<
        clean.index('EXTERNAL_LINK_TRANSITION from=false to=true')<clean.index('NETWORK_BOOT_TIME_READY'),'offline console then real recovery')
    qmp=e.load('link/qmp.json');require(not qmp['errors'] and [r['execute'] for r in qmp['commands']]==
        ['qmp_capabilities','set_link','cont','set_link'] and qmp['commands'][1]['arguments']==dict(name='guestnic',up=False) and
        qmp['commands'][3]['arguments']==dict(name='guestnic',up=True),'actual guest-only link control')
    for name in ['GETENT','HTTP']:
        part=clean.split('DEFAULT_'+name+'_BEGIN\n')[1].split('DEFAULT_'+name+'_END\n')[0]
        require(re.search(r'^0$',part,re.M) and (re.search(r'^HTTP/1[.][01] 200',part,re.M) if name=='HTTP' else
            re.search(r'^[0-9.]+ www[.]baidu[.]com$',part,re.M)),'ordinary CLI '+name)
    descendants=e.load('descendants/boot.json');guest(descendants,[2,0]);command_identity(descendants,original.parent/'unified-irq.raw')
    permission_row=e.load('permissions/boot.json');permission=guest(permission_row,[0x300000009,0])
    command_identity(permission_row,original.parent.parent/'permissions/permission.raw')
    require('DEFAULT_PROBE_DENIED time_control=true console_controller=true diagnostics=allowed' in permission and
        'DEFAULT_PROBE_SELF_KILL' in permission and 'NETD_SUPERVISION phase=Ready' in permission,'real permission and signal boundary')
    with tarfile.open(fileobj=io.BytesIO(e.read('permissions/permission.raw')[1048576:2097152])) as package:
        for name,binary in [('bin/boot-probe','permissions/probe.full'),('bin/netd','permissions/netd.full')]:
            actual=package.extractfile(name).read();built=bytearray(e.read(binary))
            import struct
            offset=struct.unpack_from('<Q',built,32)[0];count=struct.unpack_from('<H',built,56)[0]
            end=max([64,offset+56*count]+[r[2]+r[5] for r in
                [struct.unpack_from('<IIQQQQQQ',built,offset+56*i) for i in range(count)] if r[0]])
            struct.pack_into('<Q',built,40,0);struct.pack_into('<HHH',built,58,0,0,0)
            require(actual==built[:end] and end<=16384,'executed acceptance probe identity '+name)
    stdio=e.load('stdio/stdio.json');guest(dict(stdout=stdio['stdout'],exit_code=33),[7,0])
    require(stdio['exit_code']==0 and not stdio['timeout'] and 'NETWORK_DEFAULT_CONSOLE_EXIT_OK' in stdio['stdout'],'actual console CLI stdin')
    native=e.load('native/native.json');require(len(native['identities'])==len(set(native['identities']))==1400 and
        '1400 passed; 0 failed;' in native['run']['output'] and all(native[k]['exit_code']==0 for k in
        ['compile','listing','run','format','clippy']) and len(native['no_std'])==4 and
        all(r['exit_code']==0 for r in native['no_std'].values()),'complete shared native and strict checks')
    policy=e.load('policy/native.json');require('DEFAULT_BOOT_NATIVE_OK checks=697 ' in policy['run']['output'] and
        policy['run']['exit']==0 and policy['close_failure']['exit']==2 and len(policy['controls'])==7 and
        all(r['build']['exit']==0 and r['failed']['exit']==1 and 'DEFAULT_BOOT_NATIVE_FAIL '+r['assertion'] in r['failed']['output']
            for r in policy['controls']),'actual boot policy necessity')
    controls=e.load('controls/controls.json')['cases'];require(len(controls)==4 and all(r['build']['exit']==0 and
        r['failed']['exit']==101 and '0 passed; 1 failed;' in r['failed']['output'] and
        'test '+r['test']+' ... FAILED' in r['failed']['output'] and
        r['binary_sha256']==e.files['controls/'+r['name']+'.exe']['sha256'] for r in controls),'console necessity controls')
    checks=e.load('native-checks.json');require(all(r['exit_code']==0 for r in checks.values()) and
        '6 passed; 0 failed;' in checks['protocol']['output'] and '16 passed; 0 failed;' in checks['clock']['output'],'authenticated feature regressions')
    regressions(e,source);require(public_count==7,'seven real public HTTPS responses')
    return dict(guest_boots=6,regression_boots=6,public_https=public_count,native_tests=1400,signed=signed,
        frozen_inputs=len(source),complete_p3=True,complete_network_plan=False,windows_configuration_changes=0)

def tamper(e):
    raw=e.load('boot-1/boot.json')['stdout'];rejected=[]
    def rejects(name,call):
        try:call()
        except (AssertionError,KeyError,ValueError,IndexError,timewire.InvalidSignature):rejected.append(name)
        else:raise AssertionError('accepted corrupted evidence '+name)
    rx=next(row for row in timewire.udp_rows(wire(raw)) if row['direction']=='RX')
    nonce=timewire.field(timewire.tlv(rx['payload'][12:]),b'NONC',32)
    damaged=bytearray(rx['payload']);damaged[68]^=1
    rejects('time-signature',lambda:timewire.verify_response(bytes(damaged),nonce))
    rejects('time-nonce',lambda:timewire.verify_response(rx['payload'],bytes(32)))
    response=next(m[0] for m in FRAME.finditer(raw) if m[1]=='RX' and bytes.fromhex(m[2])[34:36]==(2002).to_bytes(2,'big'))
    rejects('missing-time-response',lambda:exchanges(raw.replace(response,'',1),2))
    rejects('duplicate-time-response',lambda:exchanges(raw.replace(response,response+response,1),2))
    rejects('missing-nonce-log',lambda:exchanges(re.sub(r'AUTHENTICATED_TIME_REQUEST [^\n]+\n','',raw,count=1),2))
    rejects('wrong-time-uncertainty',lambda:exchanges(re.sub(r'uncertainty_ns=[0-9]+','uncertainty_ns=0',raw,count=1),2))
    rejects('bad-certificate-flags',lambda:public(raw.replace('verify_flags=0','verify_flags=1',1),True))
    rejects('bad-provider-cleanup',lambda:public(raw.replace('live_bytes=0','live_bytes=1',1),True))
    changed=copy.deepcopy(e.load('boot-1/boot.json'));changed['stdout']=changed['stdout'].replace('SERVICE_RESOURCES_BALANCED','MISSING_RESOURCE_GATE')
    rejects('missing-resource-gate',lambda:guest(changed,[7,0]))
    changed2=copy.deepcopy(e.load('permissions/boot.json'));changed2['stdout']=changed2['stdout'].replace('NETWORK_BOOT_SHELL_EXIT status=12884901897','NETWORK_BOOT_SHELL_EXIT status=2')
    rejects('wrong-signal-status',lambda:guest(changed2,[0x300000009,0]))
    return rejected

def run(folder,roundtrip,receipt):
    require(folder.is_dir() and not roundtrip.exists() and not receipt.exists(),'fresh independent output paths')
    original=Evidence(folder=folder);result=audit(original,current=True);rejected=tamper(original);roundtrip.mkdir(parents=True)
    archive=roundtrip/'evidence.tar.gz'
    with tarfile.open(archive,'w|gz',compresslevel=6) as package:
        for name in sorted(original.files):package.add(folder/name,arcname='evidence/'+name,recursive=False)
    imported=Evidence(archive=archive);require(imported.files==original.files,'archive exact member/hash roundtrip')
    require(audit(imported)==result and tamper(imported)==rejected,'complete independently reimported semantics')
    value=dict(schema='elara.default-network-boot.acceptance.v1',status='milestone_passed',result=result,
        evidence=folder.relative_to(ROOT).as_posix(),archive=archive.relative_to(ROOT).as_posix(),
        archive_sha256=timewire.file_hash(archive),roundtrip=True,tamper_rejected=rejected)
    receipt.write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    require(json.loads(receipt.read_text(encoding='utf-8'))==value,'receipt serialization roundtrip')
    print('DEFAULT_BOOT_EVIDENCE_OK boots=12 public_https=7 roundtrip=true complete_p3=true network_plan_complete=false',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--roundtrip',type=Path,required=True);parser.add_argument('--receipt',type=Path,required=True)
    args=parser.parse_args();run(args.out_dir.resolve(),args.roundtrip.resolve(),args.receipt.resolve())
