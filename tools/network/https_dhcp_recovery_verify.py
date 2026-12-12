"""Independent frozen-image, UART and checksummed wire acceptance.

Does not import the DHCP/HTTPS producer checker or execute any guest/client.
The loopback peer is a TLS server; public evidence has its own separate gates.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tarfile
sys.dont_write_bytecode=True
import https_recovery_verify as previous
import https_lifecycle_verify as lifecycle
import https_public_acceptance as public
import netd_renewal_wire as udp
import tls_provider as provider
import tls_provider_verify as original

ROOT=provider.ROOT
load=lambda path:json.loads(path.read_text(encoding='utf-8'))
sha=provider.digest
SCENARIOS=('t1','t2','nak-same','nak-change','expiry-same','expiry-change')
INITIAL,CHANGED=bytes((10,0,2,15)),bytes((10,0,2,16))
HTTP=bytes((10,0,2,80))
BODY=b'ELARA_REAL_RING3_TLS_FIXTURE_OK\n'
COMMANDS=('start netd\nwait netd 3\nnetwork-ready\nnetwork-watch\nnetwork-shell\n'
          'network-change\nnetwork-shell\nstop netd\nwait netd 7\nresources\nquit\n')
NIC=re.compile(r'EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)\n')


def require(ok,message):
    if not ok:raise AssertionError(message)


def trace_window(raw,begin,end):
    """Separate whole IRQ records without dropping any user or wire bytes."""
    text=NIC.sub('',raw)
    require(text.count(begin)==text.count(end)==1,'unique original request window')
    start=text.index(begin)+len(begin);stop=text.index(end)
    require(start<=stop,'ordered request window')
    removed=0;frames=[]
    for match in NIC.finditer(raw):
        position=match.start()-removed
        if start<=position<stop:frames.append(match[0])
        removed+=len(match[0])
    return text[start:stop],''.join(frames)


def tcp(frame):
    if frame[12:14]!=b'\x08\x00' or frame[23]!=6:return None
    ip=frame[14:];require(ip[0]==0x45 and udp.checksum(ip[:20])==0,'TCP IPv4 checksum')
    total=int.from_bytes(ip[2:4],'big')
    require(40<=total<=len(ip) and int.from_bytes(ip[6:8],'big')&0x3fff==0,'unfragmented complete TCP IP')
    data=ip[20:total];width=(data[12]>>4)*4
    require(20<=width<=len(data) and udp.checksum(ip[12:20]+struct.pack('!BBH',0,6,len(data))+data)==0,'independent TCP checksum')
    first,second,seq,ack=struct.unpack_from('!HHII',data)
    return dict(source=ip[12:16],target=ip[16:20],first=first,second=second,seq=seq,ack=ack,
                flags=data[13],payload=data[width:])


def boot_check(boot,server,scenario,epoch,root=ROOT,dns_control=False):
    raw=boot['stdout'];text=NIC.sub('',raw);cmd=boot['command'];loss=scenario.startswith(('nak','expiry'))
    require(boot['exit_code']==33 and not re.search(r'^FAIL|SERVICE_INIT_FAIL',text,re.M),'original kernel/init success')
    for option,value in [('-m','20M'),('-smp','2'),('-cpu','max'),('-nic','none')]:
        require(cmd[cmd.index(option)+1]==value,'original bounded VM '+option)
    backend=cmd[cmd.index('-netdev')+1]
    require(re.fullmatch(r'socket,id=external,connect=127[.]0[.]0[.]1:[1-9][0-9]{0,4}',backend),'only private loopback Ethernet peer')
    require('TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion' in text,'explicit fixture RTC')
    require('EXTERNAL_GUEST_CONFIG ipv4=unconfigured gateway=none' in text,'unconfigured cold boot')
    expected=original.scenarios(root)[:-2];expected.insert(11,'ring3_async_device_block_irq_wake_shared_runtime')
    expected+=['service_init_ring3_supervision_reboot_reclaim']
    require(re.findall(r'^PASS (\S+)',text,re.M)==expected,'original full kernel scenario roster')
    for marker in ['SERVICE_BOOT_EPOCH '+str(epoch)+'\n','SERVICE_RESOURCES_BALANCED','SERVICE_INIT_COMPLETE',
                   'HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0','EXTERNAL_DMA_RECLAIM pages=3','USER_ACCEPTANCE_OK']:
        require(text.count(marker)==1,'unique resource/epoch gate '+marker)
    require(boot['uart_controls']==[0,1] and text.count('HTTPS_LIFECYCLE_SHELL_COMPLETE status=47')==2,'two real Shell exits and job controls')
    require(re.search(r'SERVICE_ACCEPTANCE_OK tasks=0 pages=[1-9][0-9]* fd=0 ipc=0 device=0 timers=0',text),'all service resources reclaimed')
    require(re.search(r'EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=[1-9][0-9]* rx=[1-9][0-9]* dropped=0 irq=[1-9][0-9]*',text),'network IRQ and resource ownership')
    grants=re.findall(r'^NETD_GRANT pid=(\d+) slot=(\d+) task_generation=(\d+) runtime=(\d+) generation=(\d+) dhcp_only=true$',text,re.M)
    require(len(grants)==1 and int(grants[0][0])>>32==epoch and int(grants[0][4])==(epoch<<32)+1,'one independent service in durable boot generation')
    require(text.count('NETD_LIFECYCLE_ISOLATION pid='+grants[0][0]+' query=denied udp=denied tcp443=denied')==1,'actual privilege isolation')
    ready=re.findall(r'^HTTPS_LIFECYCLE_READY publisher=(\d+) instance=(\d+) interface_generation=(\d+) publication_generation=(\d+) address=([0-9.]+) dns=([0-9.]+)$',text,re.M)
    address='10.0.2.16' if scenario.endswith('change') else '10.0.2.15'
    dns='10.0.2.5' if scenario=='t2' else '10.0.2.3'
    require(len(ready)==2 and ready[0][4:]==('10.0.2.15','10.0.2.3') and ready[1][4:]==(address,dns),'actual applied before/after IPv4 and DNS')
    require(ready[0][:3]==ready[1][:3] and int(ready[1][3])>int(ready[0][3])>0,'new publication under original interface/service')
    watch=re.findall(r'^HTTPS_DHCP_WATCH generation=(\d+) obtained=(\d+) renew=(\d+) rebind=(\d+) expires=(\d+)$',text,re.M)
    require(len(watch)==1,'original lease timer snapshot')
    generation,obtained,renew,rebind,expires=map(int,watch[0])
    require(generation==int(ready[0][3]) and (renew-obtained,rebind-obtained,expires-obtained)==(45000,65000,90000),'unscaled actual lease timers')
    withdrawal=re.findall(r'^HTTPS_DHCP_WITHDRAWN state=(\d+) detail=(\d+)$',text,re.M)
    require(withdrawal==([('2','514' if scenario.startswith('nak') else '513')] if loss else []),'typed NAK/expiry withdrawal')
    require(text.count('HTTPS_DHCP_CHANGED generation='+ready[1][3]+' old_send=stale old_retirement=closed lost='+str(int(loss))+'\n')==1,'retired old DNS binding')
    old_tcp=('send=bad-handle receive=bad-handle shutdown=bad-handle quiescence=bad-handle' if loss else 'stable=preserved fin=acknowledged')
    require(text.count('HTTPS_DHCP_OLD_TCP '+old_tcp+'\n')==1,'old TCP retirement/preservation contract')
    require(text.index('HTTPS_RECOVERY_1_END\n')<text.index('HTTPS_DHCP_CHANGED ')<text.index('HTTPS_RECOVERY_2_BEGIN\n'),'change between completed HTTPS requests')
    details=[]
    for index in (1,2):
        begin='HTTPS_RECOVERY_'+str(index)+'_BEGIN\n';end='HTTPS_RECOVERY_'+str(index)+'_END\n'
        require(text.count(begin)==text.count(end)==1,'unique HTTPS request window')
        user,window=trace_window(raw,begin,end)
        if dns_control and index==2:
            require(scenario=='t2' and 'net: dns error=10\n' in user and re.search(r'^1$',user,re.M),'actual DNS permission error and curl1')
            require('net: https detail ' not in user and 'HTTP/1.1' not in user and not previous.syn_ports(window) and public.tls_clienthello_sni(window) is None and not public.dns_query_names(window),'denied DNS has no packet/SYN/TLS/response')
            continue
        rows=re.findall(r'^net: https detail (.*)$',user,re.M);require(len(rows)==1,'one actual TLS completion')
        detail={key:int(value) for key,value in re.findall(r'([a-z_]+)=(-?[0-9]+)',rows[0])}
        require(all(detail.get(k)==0 for k in ['result','transfer','tls','system','cleanup','entropy','verify_flags','live_bytes','slot_exhaustions','byte_limit_exhaustions','allocator_failures']),'TLS verification and complete provider reclamation')
        require(0<detail['peak_bytes']<=131072 and detail['roots_read']==detail['roots_hashed']==detail['roots_parsed']==1,'isolated test root and memory bound')
        require(re.search(r'^HTTP/1[.]1 200(?: |$)',user,re.M) and BODY.decode().strip() in user and re.search(r'^0$',user,re.M),'HTTPS200/body/curl0')
        require(previous.syn_ports(window)==[53999+index] and public.tls_clienthello_sni(window)=='fixture.elara','distinct real SYN and TLS SNI')
        require(public.dns_query_names(window)==['fixture.elara'],'fresh real applied DNS each request')
        details.append(detail)
    require(details[0]['cleanup_tick']*10<renew,'first HTTPS finishes before T1')
    require(not server['errors'] and len(server['rows'])==(1 if dns_control else 2),'independent real TLS server exchange census')
    for row,port,source in zip(server['rows'],(54000,54001),(INITIAL,CHANGED if scenario.endswith('change') else INITIAL)):
        require(row['port']==port and row['source']==source.hex() and row['tls'] in ('TLSv1.2','TLSv1.3'),'server TLS and actual source tuple')
        request=bytes.fromhex(row['request_hex']);response=bytes.fromhex(row['response_hex'])
        require(request.startswith(b'GET /robots.txt HTTP/1.1\r\n') and b'Host: fixture.elara\r\n' in request and b'User-Agent: ElaraOS\r\n' in request,'real server received original guest HTTP request')
        require(response==b'HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n'+BODY,'exact TLS server response')
    wire_result=wire_check(raw,server['events'],scenario,dns_control)
    return dict(scenario=scenario,epoch=epoch,requests=details,wire=wire_result,production_time=False,public_https=False)


def dns_control_check(boot,server,epoch=1,root=ROOT):
    return boot_check(boot,server,'t2',epoch,root,dns_control=True)


def wire_check(text,events,scenario,dns_control=False):
    frames=list(NIC.finditer(text));require(len(frames)==text.count('EXTERNAL_NIC_TX hex=')+text.count('EXTERNAL_NIC_RX hex='),'complete NIC trace')
    require([e['ordinal'] for e in events]==list(range(len(events))) and all(a['elapsed_ns']<=b['elapsed_ns'] for a,b in zip(events,events[1:])),'independent ordered backend events')
    for direction in ('TX','RX'):
        require([m[2] for m in frames if m[1]==direction]==[e['hex'] for e in events if e['direction']==direction],'exact NIC/backend wire '+direction)
    dhcp=[];questions=[];tcp_rows=[]
    for event in events:
        raw=bytes.fromhex(event['hex']);value=tcp(raw)
        if value is not None:
            value.update(direction=event['direction'],ordinal=event['ordinal']);tcp_rows.append(value);continue
        value=udp.packet(raw)
        if value is None:continue
        value.update(direction=event['direction'],ordinal=event['ordinal'])
        if (value['first'],value['second']) in ((68,67),(67,68)):
            value.update(udp.dhcp(value['payload'],event['direction']));dhcp.append(value)
        else:questions.append(value)
    require([(v['direction'],v['kind']) for v in dhcp[:4]]==[('TX',1),('RX',2),('TX',3),('RX',5)],'actual initial DORA')
    xid=dhcp[0]['xid'];require(all(v['xid']==xid for v in dhcp[:4]),'initial transaction identity')
    acks=[v for v in dhcp if v['kind']==5 and v['direction']=='RX'];require(len(acks)==2,'exactly initial/replacement ACK')
    changed=CHANGED if scenario.endswith('change') else INITIAL
    for index,ack in enumerate(acks):
        expected_server=udp.SERVER2 if index==1 and scenario=='t2' else udp.SERVER1
        expected_dns=udp.DNS2 if index==1 and scenario=='t2' else udp.DNS1
        require(ack['source']==ack['options'].get(54)==expected_server and ack['yiaddr']==(INITIAL if index==0 else changed),'ACK issuer and address')
        require(ack['options'].get(6)==expected_dns and ack['options'].get(3)==udp.SERVER1 and ack['options'].get(1)==bytes((255,255,255,0)),'wire applied DNS/route/mask')
        require(tuple(int.from_bytes(ack['options'].get(k,b''),'big') for k in (51,58,59))==((90,45,65) if index==0 else (240,180,210)),'ordinary DHCP seconds')
    renewals=[v for v in dhcp if v['kind']==3 and v['direction']=='TX' and 50 not in v['options']]
    require(renewals and all(v['source']==INITIAL and v['ciaddr']==INITIAL and v['xid']==xid+1 for v in renewals),'bound renewal identity/source')
    if scenario=='t1':require(renewals[0]['target']==udp.SERVER1 and acks[1]['xid']==xid+1,'T1 unicast ACK')
    if scenario=='t2':require(renewals[0]['target']==udp.SERVER1 and any(v['target']==udp.BROADCAST for v in renewals) and acks[1]['xid']==xid+1,'T1 unanswered then T2 broadcast/rebind')
    naks=[v for v in dhcp if v['kind']==6]
    require(len(naks)==int(scenario.startswith('nak')),'NAK only in NAK case')
    if scenario.startswith(('nak','expiry')):
        fresh=[v for v in dhcp if v['xid']==xid+2]
        require([(v['direction'],v['kind']) for v in fresh]==[('TX',1),('RX',2),('TX',3),('RX',5)],'fresh full DORA after loss')
        require(fresh[2]['options'].get(50)==changed and fresh[2]['options'].get(54)==udp.SERVER1,'recovery requests exact offer')
        if naks:require(naks[0]['xid']==xid+1 and naks[0]['source']==udp.SERVER1,'current-server transaction NAK')
    query=[v for v in questions if v['direction']=='TX'];answers=[v for v in questions if v['direction']=='RX']
    require(len(query)==len(answers)==(1 if dns_control else 2),'exact real DNS exchange census')
    for index,(question,answer) in enumerate(zip(query,answers)):
        server=udp.DNS2 if index==1 and scenario=='t2' else udp.DNS1
        require(question['source']==(INITIAL if index==0 else changed) and question['target']==server and question['first']==53000 and question['second']==53,'current source and DHCP DNS server')
        require(answer['source']==server and answer['target']==question['source'] and answer['payload'][:2]==question['payload'][:2],'exact DNS reply tuple/id')
        require(question['payload'][12:]==b'\x07fixture\x05elara\x00\x00\x01\x00\x01' and answer['payload'][-4:]==HTTP,'DNS question and actual A answer')
    require(query[0]['ordinal']<acks[1]['ordinal'] and (dns_control or acks[1]['ordinal']<query[1]['ordinal']),'renewal strictly after first DNS and before next allowed query')
    syn=[v for v in tcp_rows if v['direction']=='TX' and v['flags']&2]
    require([(v['first'],v['second']) for v in syn]==([(54015,80),(54000,443)] if dns_control else [(54015,80),(54000,443),(54001,443)]),'original live sentinel and exact permitted HTTPS streams')
    if not dns_control:require(syn[-1]['source']==changed and syn[-1]['ordinal']>acks[1]['ordinal'],'new HTTPS uses recovered IPv4')
    old=b''.join(v['payload'] for v in tcp_rows if v['direction']=='TX' and v['first']==54015)
    require(old==(b'tcp-before-lease-change' if scenario.startswith(('nak','expiry')) else b'tcp-before-lease-changetcp-after-lease-renewal'),'old stream never sends retired marker')
    require(not any(b'stale-must-not-send' in v['payload'] for v in tcp_rows+questions),'no revoked bytes on wire')
    return dict(frames=len(events),initial_xid=xid,renewals=len(renewals),dns_exchanges=len(query),tcp_syn=len(syn))


def audit(out,source_root=ROOT,tool_root=ROOT):
    full=load(out/'full.json');source=load(out/'source.json')
    require(full['schema']=='elara.https-dhcp-recovery.v1' and full['status']=='formal_results_complete_pending_independent_verification','unsealed producer results')
    require(full['source']==source and full['source_sha256']==hashlib.sha256(json.dumps(source,sort_keys=True).encode()).hexdigest(),'exact frozen input manifest')
    for name,digest in source.items():require(sha(source_root/name)==sha(out/'frozen'/name)==digest,'frozen source '+name)
    require(set(full['tools'])==set(public.TOOLS),'compiler/emulator census')
    for name,digest in full['tools'].items():require(sha(tool_root/name)==digest,'exact tool '+name)
    require([full[k] for k in ['private_boots','private_https_connections','public_boots','public_https_connections','authority_control_boots','regression_boots','total_boots']]==[12,24,4,8,3,6,25],'complete applicable matrix')
    require(full['fixture_time'] and full['fixture_roots'] and not any(full[k] for k in ['production_time','complete_p3','lease_persistence_verified','link_recovery_verified','windows_network_configuration_changes']),'explicit remaining boundaries')
    for name,row in full['files'].items():
        path=(out/name).resolve();require(path.is_relative_to(out.resolve()) and path.is_file(),'bounded evidence path')
        require(path.stat().st_size==row['bytes'] and sha(path)==row['sha256'],'evidence hash '+name)
    build=load(out/'build/kernel-build.json');identity=load(out/'build/identity.json')
    require(build['source']==source and build['features']==['network-https-lifecycle-probe'] and sha(out/'build/kernel.bin')==build['artifact']['sha256']==identity['kernel_sha256'],'one actual frozen kernel')
    for row in [build['build'],build['clippy'],load(out/'build/init-build.json'),load(out/'build/netd-build.json')]:original.succeeded(row)
    helper=load(out/'build/helper-build.json');original.succeeded(helper['link'])
    require(helper['fixture_root_count']==1 and sha(out/'build/net_https.elf')==helper['sha256'],'fixture helper exact isolated root')
    require(sha(out/'build/unified-irq.raw')==identity['disk_sha256'],'pristine shared master disk')
    with (out/'build/unified-irq.raw').open('rb') as handle:handle.seek(1048576);volume=handle.read(1048576)
    with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
        require(len(archive.getnames())==len(set(archive.getnames())) and 'etc/resolv.conf' not in archive.getnames(),'no static resolver or duplicate archive members')
        for name,data in [('etc/init.commands',COMMANDS.encode()),('etc/hosts',b''),('etc/nss-dns.conf',b'dhcp 1 0\n'),('etc/nsswitch.conf',b'hosts: dns\n')]:
            require(archive.extractfile(name).read()==data,'actual input '+name)
        for name,path in [('bin/init','users/init'),('bin/netd','users/netd'),('lib/net-https','net_https.elf')]:
            require(archive.extractfile(name).read()==(out/'build'/path).read_bytes(),'actual executed ELF '+name)
        require(archive.getmember('etc/tls/server-auth-roots.bin').mode==0o444 and archive.extractfile('etc/tls/server-auth-roots.bin').read()==(out/'build/fixture-roots.bin').read_bytes(),'exact read-only fixture trust bundle')
    results=[]
    require(set(full['cases'])==set(SCENARIOS),'exact renewal/recovery roster')
    for scenario in SCENARIOS:
        folder=out/scenario
        with (folder/'unified-irq.raw').open('rb') as handle:handle.seek(1048576);require(handle.read(1048576)==volume,'same immutable boot archive in case disk')
        runs=[]
        for epoch in (1,2):
            boot=load(folder/('boot-'+str(epoch)+'.json'));server=load(folder/('boot-'+str(epoch)+'-server.json'))
            require((folder/('boot-'+str(epoch)+'-serial.log')).read_text(encoding='utf-8')==boot['stdout'],'streamed unmodified UART')
            require(Path(boot['command'][boot['command'].index('-kernel')+1])==ROOT/build['artifact']['path'],'actual common kernel path')
            expected_disk=ROOT/Path(build['artifact']['path']).parent.parent/scenario/'unified-irq.raw'
            require(boot['command'][boot['command'].index('-drive')+1]=='file='+str(expected_disk)+',format=raw,if=none,id=asyncblock,cache=writeback','actual case disk path')
            results.append(boot_check(boot,server,scenario,epoch,source_root));runs.append(boot)
        commands=[]
        for run in runs:
            command=original.fixed_vm_command(run['command'])
            command[command.index('-netdev')+1]='private-loopback-peer'
            commands.append(command)
        require(commands[0]==commands[1],'same boot image on warm restart')
    native=load(out/'native/native.json')
    require(len(native['identities'])==len(set(native['identities']))==1386 and len(native['no_std'])==4,'full shared native/no_std roster')
    for row in [native[k] for k in ['compile','listing','run','format','clippy']]+list(native['no_std'].values()):original.succeeded(row)
    require('1386 passed; 0 failed; 0 ignored;' in native['run']['output'] and sha(out/'native/shared.exe')==native['binary_sha256'],'actual native execution')
    dependency=native['dependency'];require(sha(tool_root/dependency['path'])==dependency['sha256'],'locked native dependency')
    sdk=load(out/'sdk/development.json');helper=load(out/'helper/native.json')
    for row in [sdk['build'],sdk['run'],sdk['freestanding'],helper['build'],helper['run']]:original.succeeded(row)
    require('HTTPS_NATIVE_OK cases=57 ' in sdk['run']['output'] and 'HTTPS_HELPER_NATIVE_OK cases=91 ' in helper['run']['output'],'SDK/helper boundary census')
    require(sha(out/'sdk/https-tests.exe')==sdk['binary_sha256'] and sha(out/'helper/native/helper-tests.exe')==helper['binary_sha256'],'executed native binaries')
    for control in ('query-denied','dhcp-denied'):
        require(load(out/control/'kernel-build.json')['source']==source,'authority control source')
        lifecycle.boot_check(load(out/control/'boot-1.json'),'www.baidu.com',1,control,source_root)
    control=out/'dns-authority-control';record=load(control/'necessity.json')
    require(record['epoch']==1 and record['before']==source[record['path']] and record['after']==sha(control/'source'/record['path']),'exact DNS authority mutation')
    for name,digest in source.items():
        require(sha(control/'source'/name)==(record['after'] if name==record['path'] else digest),'single changed candidate source '+name)
    before=(out/'frozen'/record['path']).read_text(encoding='utf-8');after=(control/'source'/record['path']).read_text(encoding='utf-8')
    prefix=('if cfg!(any(\n                feature = "network-dhcp-dns-probe",\n'
            '                feature = "network-https-lifecycle-probe"\n            )) {\n')
    for branch in ('                Ipv4([10, 0, 2, 0])','                24'):
        require(before.count(prefix+branch)==1,'one control peer/prefix gate')
        before=before.replace(prefix+branch,'if cfg!(feature = "network-dhcp-dns-probe") {\n'+branch,1)
    require(before==after and sha(control/'kernel.bin')==record['kernel_sha256'],'only fixed DNS address/prefix changed')
    candidate=load(control/'kernel-build.json')
    for key in ('build','clippy'):original.succeeded(candidate[key])
    boot=load(control/'boot.json');server=load(control/'server.json')
    require(Path(boot['command'][boot['command'].index('-kernel')+1])==ROOT/Path(build['artifact']['path']).parent.parent/'dns-authority-control/kernel.bin','actual counterexample kernel')
    require((control/'serial.log').read_text(encoding='utf-8')==boot['stdout'],'counterexample UART')
    with (control/'unified-irq.raw').open('rb') as handle:handle.seek(1048576);require(handle.read(1048576)==volume,'unchanged real counterexample apps')
    dns_control_check(boot,server,1,source_root)
    for host,_ in public.CASES:previous.case(out,host,source,source_root)
    lifecycle.regressions(out/'regressions',source,source_root)
    return dict(source_sha256=full['source_sha256'],boots=25,private_https_connections=24,public_https_connections=8,dns_control_https_connections=1,
        recovery=results,production_time=False,complete_p3=False,lease_persistence_verified=False,link_recovery_verified=False,
        windows_network_configuration_changes=0)


def tampering(out):
    original_boot=load(out/'nak-change/boot-1.json');server=load(out/'nak-change/boot-1-server.json');rejected=[]
    for name,old,new in [('epoch','SERVICE_BOOT_EPOCH 1','SERVICE_BOOT_EPOCH 9'),
        ('old_dns','old_send=stale','old_send=ok'),('old_tcp','send=bad-handle','send=ok'),
        ('withdrawal','detail=514','detail=513'),('tls','live_bytes=0','live_bytes=1'),
        ('resources','SERVICE_RESOURCES_BALANCED','MISSING_RESOURCE_GATE')]:
        boot=copy.deepcopy(original_boot);require(old in boot['stdout'],'tamper target '+name)
        boot['stdout']=boot['stdout'].replace(old,new,1)
        try:boot_check(boot,server,'nak-change',1)
        except AssertionError:rejected.append(name)
        else:raise AssertionError('accepted altered '+name)
    altered=copy.deepcopy(server);altered['events'][0]['hex']='00'+altered['events'][0]['hex'][2:]
    try:boot_check(original_boot,altered,'nak-change',1)
    except AssertionError:rejected.append('backend_wire')
    else:raise AssertionError('accepted altered independent wire')
    return rejected


def roundtrip(out,destination):
    require(out.is_relative_to(ROOT/'target') and destination.is_relative_to(ROOT/'target') and not destination.exists(),'fresh target roundtrip')
    result=audit(out);rejected=tampering(out);full=load(out/'full.json');destination.mkdir(parents=True)
    paths={'evidence/'+name:out/name for name in [*full['files'],'full.json']}
    paths.update({'evidence/frozen/'+name:out/'frozen'/name for name in full['source']})
    paths.update({'source/'+name:out/'frozen'/name for name in full['source']})
    paths.update({'tools/'+name:ROOT/name for name in full['tools']})
    dependency=load(out/'native/native.json')['dependency']['path'];paths['tools/'+dependency]=ROOT/dependency
    manifest={name:dict(bytes=path.stat().st_size,sha256=sha(path)) for name,path in paths.items()}
    package=destination/'https-dhcp-recovery-evidence.tar.gz'
    with tarfile.open(package,'x:gz') as archive:
        for name,path in paths.items():archive.add(path,arcname=name,recursive=False)
    restored=destination/'restored';restored.mkdir()
    with tarfile.open(package,'r:gz') as archive:
        members=archive.getmembers();require(len(members)==len({m.name for m in members})==len(manifest),'exact unique exported census')
        for member in members:
            relative=Path(member.name);require(member.isfile() and not relative.is_absolute() and '..' not in relative.parts and member.name in manifest,'safe member')
            path=restored/relative;path.parent.mkdir(parents=True,exist_ok=True)
            with archive.extractfile(member) as src,path.open('xb') as dst:shutil.copyfileobj(src,dst)
            require(path.stat().st_size==manifest[member.name]['bytes'] and sha(path)==manifest[member.name]['sha256'],'exact reimport '+member.name)
    require(audit(restored/'evidence',restored/'source',restored/'tools')==result,'full independent reimport audit')
    result.update(status='independent_verification_passed',rejected_tampering=rejected,
                  roundtrip=dict(bytes=package.stat().st_size,sha256=sha(package),members=len(manifest)))
    provider.save(destination/'manifest.json',manifest);provider.save(destination/'verification.json',result)
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True);parser.add_argument('--roundtrip',type=Path,required=True)
    parser.add_argument('--receipt',type=Path,required=True);args=parser.parse_args()
    result=roundtrip(args.out_dir.resolve(),args.roundtrip.resolve())
    receipt=args.receipt.resolve();require(receipt.is_relative_to(ROOT/'docs') and not receipt.exists(),'fresh receipt')
    provider.save(receipt,dict(result,status='milestone_passed',formal_acceptance=True))
    print('HTTPS_DHCP_RECOVERY_EVIDENCE_OK boots=25 roundtrip=true complete_p3=false',flush=True)
