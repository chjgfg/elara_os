"""Independent raw-log, image and frozen-input audit for netd/HTTPS recovery.

Does not run VMs or import the producer recovery checker. Exported evidence
is reimported byte-for-byte and audited again; RTC and lease-loss limitations
are retained in both receipts.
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
import https_lifecycle_verify as previous
import https_public_acceptance as wire
import https_ring3_verify as fixture
import netd_supervision_verify as supervision
import tls_provider as provider
import tls_provider_verify as original

ROOT=provider.ROOT
load=lambda path:json.loads(path.read_text(encoding='utf-8'))
sha=provider.digest


def require(ok,message):
    if not ok:raise AssertionError(message)


def syn_ports(text):
    ports=[]
    for frame in wire.frames(text,'TX'):
        parsed=wire.ipv4_payload(frame,6)
        if not parsed:continue
        frame,at=parsed
        if len(frame)>=at+20 and frame[at+13]&2 and struct.unpack_from('!H',frame,at+2)[0]==443:
            ports.append(struct.unpack_from('!H',frame,at)[0])
    return sorted(set(ports))


def boot_check(boot,host,epoch,control=None,source_root=ROOT):
    text=boot['stdout'];cmd=boot['command']
    require(boot['exit_code']==33 and not re.search(r'^FAIL|SERVICE_INIT_FAIL',text,re.M),'original kernel/init exit')
    for option,value in [('-m','20M'),('-smp','2'),('-cpu','max'),('-nic','none')]:
        require(cmd[cmd.index(option)+1]==value,'original guest profile '+option)
    require(cmd[cmd.index('-netdev')+1]=='user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off','ordinary public guest network')
    require('TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion' in text,'fixture RTC declaration')
    require('EXTERNAL_GUEST_CONFIG ipv4=unconfigured gateway=none' in text,'initial address/route absent')
    require('dhcp_control=false query=true tcp443=true' in text,'client is not DHCP controller')
    for marker in ['SERVICE_BOOT_EPOCH '+str(epoch)+'\n','SERVICE_RESOURCES_BALANCED','SERVICE_INIT_COMPLETE',
        'HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0','EXTERNAL_DMA_RECLAIM pages=3','USER_ACCEPTANCE_OK']:
        require(text.count(marker)==1,'unique complete gate '+marker)
    expected=original.scenarios(source_root)[:-2]
    expected.insert(11,'ring3_async_device_block_irq_wake_shared_runtime')
    expected+=['service_init_ring3_supervision_reboot_reclaim']
    require(re.findall(r'^PASS (\S+)',text,re.M)==expected,'all original kernel scenarios')
    require('HTTPS_OOM_SKIPPED' in text,'explicit existing OOM boundary')
    require(re.search(r'SERVICE_ACCEPTANCE_OK tasks=0 pages=[1-9][0-9]* fd=0 ipc=0 device=0 timers=0',text),'original service resource gate')
    require(re.search(r'EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=[1-9][0-9]* rx=[1-9][0-9]* dropped=0 irq=[1-9][0-9]*',text),'original network IRQ/resource gate')
    require(boot['uart_controls']==[0,1] and text.count('HTTPS_LIFECYCLE_SHELL_COMPLETE status=47')==2,'two real Shell exits and original job controls')
    for marker in ['hello shell','disk-input!','error=2','hello data\nagain','status=47',
                   'SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK','pipeline-ok','nested-ok','JOB_WAIT_READY']:
        require(marker in text,'complete original Shell regression '+marker)
    grants=[list(map(int,row)) for row in re.findall(
        r'^NETD_GRANT pid=(\d+) slot=(\d+) task_generation=(\d+) runtime=(\d+) generation=(\d+) dhcp_only=true$',text,re.M)]
    require(len(grants)==2,'two actual isolated service grants')
    a,b=grants
    require(a[0]!=b[0] and a[0]>>32==b[0]>>32==epoch and a[1]==b[1] and a[2]+1==b[2] and a[3]==b[3] and
            [a[4],b[4]]==[(epoch<<32)+1,(epoch<<32)+2],'fresh PID/TaskKey/domain generation under original Runtime')
    for pid,*_ in grants:
        require(text.count('NETD_LIFECYCLE_ISOLATION pid='+str(pid)+' query=denied udp=denied tcp443=denied')==1,'actual netd privilege isolation')
    states=[{k:int(v) for k,v in re.findall(r'([a-z_]+)=(\d+)',line)} for line in re.findall(r'^SERVICE_STATUS netd (.*)$',text,re.M)]
    require(len(states)==3 and [row['phase'] for row in states]==[3,6,3] and
        [row['restarts'] for row in states]==[0,1,1] and [states[i]['pid'] for i in [0,2]]==[a[0],b[0]],'ready/backoff/restarted actual identities')
    backoff=re.findall(r'^NETD_SUPERVISION phase=Backoff generation=(\d+) tick=(\d+) deadline=(\d+) restarts=1 failure=0$',text,re.M)
    starting=re.findall(r'^NETD_SUPERVISION phase=Starting generation=(\d+) tick=(\d+) deadline=(\d+) restarts=1 failure=0$',text,re.M)
    require(len(backoff)==len(starting)==1,'one bounded restart')
    g,t,d=map(int,backoff[0]);ng,nt,nd=map(int,starting[0])
    require(g==a[4] and ng==b[4] and d-t==20 and nt>=d and nd-nt==200,'real configured backoff/start timeout')
    require(text.count('TCP_RECOVERY_POOL_ATTACHED epoch=1 original_buffers=true')==1,'one original TCP pool attachment')
    ready=re.findall(r'^HTTPS_LIFECYCLE_READY publisher=(\d+) instance=(\d+) interface_generation=(\d+) publication_generation=(\d+) address=10.0.2.15 dns=10.0.2.3$',text,re.M)
    require(len(ready)==2 and ready[0]==ready[1] and all(int(x)>0 for x in ready[0]),'unchanged actual shared DNS/address publication')
    exchange=previous.wire._exchange(text.split('HTTPS_LIFECYCLE_READY',1)[0])
    leases=[list(map(int,row)) for row in re.findall(r'^NETD_LEASE generation=(\d+) pid=(\d+) xid=(\d+) obtained=(\d+) address=10.0.2.15 tick=(\d+)$',text,re.M)]
    require(len(leases)==2 and [leases[i][:2] for i in [0,1]]==[[a[4],a[0]],[b[4],b[0]]] and
        leases[0][2:4]==leases[1][2:4] and leases[0][2]==exchange['xid'],'same lease observed by real new service; no loss/reacquisition claim')
    require(text.index('HTTPS_RECOVERY_1_END')<text.index('HTTPS_RECOVERY_FAULT')<text.index('HTTPS_RECOVERY_2_BEGIN'),'fault between completed requests')
    details=[]
    for index in [1,2]:
        begin='HTTPS_RECOVERY_'+str(index)+'_BEGIN\n';end='HTTPS_RECOVERY_'+str(index)+'_END\n'
        require(text.count(begin)==text.count(end)==1,'unique request window')
        window=text.split(begin,1)[1].split(end,1)[0]
        user=re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',window)
        rows=re.findall(r'^net: https detail (.*)$',user,re.M)
        require(len(rows)==1,'one unaltered TLS report per request')
        detail={k:int(v) for k,v in re.findall(r'([a-z_]+)=(-?[0-9]+)',rows[0])}
        require(all(detail.get(k)==0 for k in ['cleanup','live_bytes','entropy','slot_exhaustions','byte_limit_exhaustions','allocator_failures']),'complete provider reclamation')
        require(host in wire.dns_query_names(window),'per-request actual system DNS')
        denied=control=='tcp-denied' or control=='single-port' and index==2
        if denied:
            error,system=(12,-13) if control=='tcp-denied' else (17,-99)
            require(detail['result']==detail['transfer']==error and detail['system']==system and detail['steps']==detail['tcp_sent']==detail['tcp_received']==0,'typed failure before TLS')
            require(re.search(r'^1$',user,re.M) and 'HTTP/1.1' not in user and not syn_ports(window) and wire.tls_clienthello_sni(window) is None,'failure has no response, SYN or TLS wire')
        else:
            require(re.search(r'^HTTP/1[.]1 200(?: |$)',user,re.M) and re.search(r'^0$',user,re.M) and 'net: https error=' not in user,'HTTPS200/curl0 actual response')
            require(all(detail.get(k)==0 for k in ['result','transfer','tls','system','verify_flags']) and 0<detail['peak_bytes']<=131072,'original authentication and allocation bound')
            require(syn_ports(window)==[53999+index] and wire.tls_clienthello_sni(window)==host,'distinct bounded source port and exact SNI')
        details.append(detail)
    return dict(host=host,epoch=epoch,control=control,exit_code=33,grants=grants,requests=details,shared_lease_preserved=True)


def case(out,name,source,source_root):
    folder=out/name;summary=load(folder/'development.json');build=load(folder/'kernel-build.json')
    control=name if name in ['single-port','tcp-denied'] else None
    host='www.baidu.com' if control else name
    require(summary['source']==build['source']==source and not summary['formal_acceptance'],'exact frozen input and producer boundary')
    features=['network-https-lifecycle-probe']+(['network-https-shell-denied-control'] if control=='tcp-denied' else [])
    require(build['features']==features and build['artifact']['sha256']==sha(folder/'kernel.bin'),'exact kernel features/bytes')
    for row in [build['build'],build['clippy'],load(folder/'init-build.json'),load(folder/'netd-build.json')]:original.succeeded(row)
    helper=load(folder/'helper-build.json');original.succeeded(helper['link'])
    require(helper['sha256']==sha(folder/'net_https.elf') and helper['selected_ports']==([54000,54000] if control=='single-port' else [54000,54015]),'actual helper interval and ELF')
    ports='src/network_runtime/sockets/tcp_ports/mod.rs'
    require(helper['port_profile']['source']==ports and helper['port_profile']['source_sha256']==source[ports],'single authoritative immutable port profile')
    with (folder/'unified-irq.raw').open('rb') as handle:
        handle.seek(1048576);volume=handle.read(summary['archive']['bytes'])
    require(hashlib.sha256(volume).hexdigest()==summary['archive']['sha256'],'actual boot archive')
    with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
        require(len(archive.getnames())==len(set(archive.getnames())) and 'etc/resolv.conf' not in archive.getnames(),'unique archive without static resolver')
        commands=('start netd\nwait netd 3\nnetwork-ready\nstatus netd\nnetwork-shell\n'
            'mark HTTPS_RECOVERY_FAULT\nfault netd\nwait netd 6\nstatus netd\n'
            'wait netd 3\nstatus netd\nnetwork-ready\nnetwork-shell\n'
            'stop netd\nwait netd 7\nresources\nquit\n')
        for name,payload in [('etc/init.commands',commands.encode()),('etc/nss-dns.conf',b'dhcp 1 0\n'),
                ('etc/nsswitch.conf',b'hosts: dns\n'),('etc/hosts',b''),
                ('etc/services',b'netd|/bin/netd|daemon|notify|failure|200|15|20|80|3|10000|64|10|81920|/home|-|-|netd,--supervised|-\n')]:
            require(archive.extractfile(name).read()==payload,'actual immutable input '+name)
        for name,path in [('bin/init','users/init'),('bin/netd','users/netd'),('lib/net-https','net_https.elf')]:
            require(archive.extractfile(name).read()==(folder/path).read_bytes(),'actual executed ELF '+name)
        roots='src/user_runtime/sdk/tls/roots/server-auth-roots.bin'
        require(source[roots]=='76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d' and
            archive.getmember('etc/tls/server-auth-roots.bin').mode==0o444 and
            archive.extractfile('etc/tls/server-auth-roots.bin').read()==(source_root/roots).read_bytes(),'fixed production roots')
    rows=[];runs=[]
    for epoch in ([1] if control else [1,2]):
        boot=load(folder/('boot-'+str(epoch)+'.json'))
        require((folder/('boot-'+str(epoch)+'-serial.log')).read_text(encoding='utf-8')==boot['stdout'],'streamed original UART equals receipt')
        require(Path(boot['command'][boot['command'].index('-kernel')+1])==ROOT/build['artifact']['path'],'executed exact kernel path')
        require(boot['command'][0]==str(ROOT/wire.TOOLS[0]),'executed exact emulator path')
        require(boot['command'][boot['command'].index('-drive')+1]=='file='+str(ROOT/build['artifact']['path'].replace('kernel.bin','unified-irq.raw'))+',format=raw,if=none,id=asyncblock,cache=writeback','executed exact disk')
        expected_uart=['echo HTTPS_RECOVERY_1_BEGIN','run /bin/curl -i https://'+host+'/robots.txt','status','echo HTTPS_RECOVERY_1_END','exec /bin/linked',
                      'echo HTTPS_RECOVERY_2_BEGIN','run /bin/curl -i https://'+host+'/robots.txt','status','echo HTTPS_RECOVERY_2_END']
        require(boot['uart_commands'][:9]==expected_uart,'exact two user-requested public URIs')
        rows.append(boot_check(boot,host,epoch,control,source_root));runs.append(boot)
    if not control:require(original.fixed_vm_command(runs[0]['command'])==original.fixed_vm_command(runs[1]['command']),'same kernel/disk/network on reboot')
    require(len(summary['boots'])==len(rows),'full declared boot census')
    return rows


def audit(out,source_root=ROOT,tool_root=ROOT):
    full=load(out/'full.json');source=load(out/'source.json')
    require(full['schema']=='elara.https-service-recovery.v1' and full['status']=='formal_results_complete_pending_independent_verification','producer awaits independent review')
    require(full['source']==source and full['source_sha256']==hashlib.sha256(json.dumps(source,sort_keys=True).encode()).hexdigest(),'source identity')
    for name,digest in source.items():require(sha(source_root/name)==sha(out/'frozen'/name)==digest,'frozen source '+name)
    require(set(full['tools'])==set(wire.TOOLS),'explicit tools')
    for name,digest in full['tools'].items():require(sha(tool_root/name)==digest,'actual tool '+name)
    require([full[k] for k in ['recovery_boots','connection_control_boots','configuration_control_boots','tls_fixture_boots','regression_boots','supervision_boots','public_connections']]==[4,2,2,9,6,4,9],'complete frozen acceptance matrix')
    require(full['fixture_time'] and not any(full[k] for k in ['production_time','complete_p3','dhcp_loss_recovery','lease_persistence_verified','windows_network_configuration_changes']),'precise unverified boundaries')
    for name,row in full['files'].items():
        path=(out/name).resolve();require(path.is_relative_to(out.resolve()) and path.is_file(),'bounded required evidence path')
        require(path.stat().st_size==row['bytes'] and sha(path)==row['sha256'],'evidence bytes '+name)
    native=load(out/'native/native.json')
    require(len(native['identities'])==len(set(native['identities']))==1386 and len(native['no_std'])==4,'complete shared native/no_std roster')
    for row in [native[k] for k in ['compile','listing','run','format','clippy']]+list(native['no_std'].values()):original.succeeded(row)
    require('1386 passed; 0 failed; 0 ignored;' in native['run']['output'] and sha(out/'native/shared.exe')==native['binary_sha256'],'executed native tests')
    dependency=native['dependency'];require(sha(tool_root/dependency['path'])==dependency['sha256'],'locked dependency')
    sdk=load(out/'sdk/development.json');helper=load(out/'helper/native.json')
    require('HTTPS_NATIVE_OK cases=57 ' in sdk['run']['output'] and 'HTTPS_HELPER_NATIVE_OK cases=91 ' in helper['run']['output'],'HTTPS SDK/helper complete native boundary census')
    require(all(source.get(k)==v for k,v in sdk['source_sha256'].items()),'SDK native exact source subset')
    for row in [sdk['build'],sdk['run'],sdk['freestanding'],helper['build'],helper['run']]:original.succeeded(row)
    require(sha(out/'sdk/https-tests.exe')==sdk['binary_sha256'] and sha(out/'sdk/https-client.o')==sdk['object_sha256'] and
            sha(out/'helper/native/helper-tests.exe')==helper['binary_sha256'],'actual SDK/helper binaries')
    require(set(full['cases'])=={'www.baidu.com','ping.chinaz.com','single-port','tcp-denied'},'endpoint/control census')
    results=[]
    for name in full['cases']:results+=case(out,name,source,source_root)
    for control in ['query-denied','dhcp-denied']:
        folder=out/control;summary=load(folder/'development.json');build=load(folder/'kernel-build.json')
        require(summary['source']==build['source']==source and build['artifact']['sha256']==sha(folder/'kernel.bin'),'configuration control exact source/kernel')
        for row in [build['build'],build['clippy']]:original.succeeded(row)
        previous.boot_check(load(folder/'boot-1.json'),'www.baidu.com',1,control,source_root)
    tls=fixture.audit(out/'tls-fixture',source_root,tool_root)
    require(all(source.get(k)==v for k,v in load(out/'tls-fixture/source.json').items()),'TLS fixture exact source subset')
    previous.regressions(out/'regressions',source,source_root)
    supervision_rows=sorted((out/'supervision').glob('allowed-*.json'));require(len(supervision_rows)==4,'four original supervision boots')
    for path in supervision_rows:supervision.supervision(load(path),out/'supervision/allowed')
    return dict(source_sha256=full['source_sha256'],boots=27,public_connections=9,recovery=results,
        tls_fixture=tls,production_time=False,complete_p3=False,dhcp_loss_recovery=False,
        lease_persistence_verified=False,windows_network_configuration_changes=0)


def tampering(out):
    run=load(out/'www.baidu.com/boot-1.json');rejected=[]
    for name,old,new in [('epoch','SERVICE_BOOT_EPOCH 1','SERVICE_BOOT_EPOCH 8'),
        ('isolation','NETD_LIFECYCLE_ISOLATION','MISSING'),('backoff','restarts=1','restarts=0'),
        ('lease','NETD_LEASE generation=','REMOVED generation='),('dns','dns=10.0.2.3','dns=10.0.2.4'),
        ('tls','live_bytes=0','live_bytes=1'),('resources','HTTPS_LIFECYCLE_FINAL actors=0','HTTPS_LIFECYCLE_FINAL actors=1')]:
        changed=copy.deepcopy(run);require(old in changed['stdout'],'tamper target '+name)
        changed['stdout']=changed['stdout'].replace(old,new,1)
        try:boot_check(changed,'www.baidu.com',1)
        except AssertionError:rejected.append(name)
        else:raise AssertionError('accepted altered evidence '+name)
    return rejected


def roundtrip(out,destination):
    require(out.is_relative_to(ROOT/'target') and destination.is_relative_to(ROOT/'target') and not destination.exists(),'fresh target export/reimport')
    result=audit(out);rejected=tampering(out);full=load(out/'full.json');destination.mkdir(parents=True)
    paths={'evidence/'+name:out/name for name in [*full['files'],'full.json']}
    paths.update({'evidence/frozen/'+name:out/'frozen'/name for name in full['source']})
    paths.update({'source/'+name:out/'frozen'/name for name in full['source']})
    paths.update({'tools/'+name:ROOT/name for name in full['tools']})
    dependency=load(out/'native/native.json')['dependency']['path'];paths['tools/'+dependency]=ROOT/dependency
    manifest={name:dict(bytes=path.stat().st_size,sha256=sha(path)) for name,path in paths.items()}
    archive_path=destination/'https-service-recovery-evidence.tar.gz'
    with tarfile.open(archive_path,'x:gz') as archive:
        for name,path in paths.items():archive.add(path,arcname=name,recursive=False)
    restored=destination/'restored';restored.mkdir()
    with tarfile.open(archive_path,'r:gz') as archive:
        members=archive.getmembers();require(len(members)==len({m.name for m in members})==len(manifest),'exact unique export census')
        for member in members:
            relative=Path(member.name)
            require(member.isfile() and not relative.is_absolute() and '..' not in relative.parts and member.name in manifest,'safe member')
            path=restored/relative;path.parent.mkdir(parents=True,exist_ok=True)
            with archive.extractfile(member) as src,path.open('xb') as dst:shutil.copyfileobj(src,dst)
            require(path.stat().st_size==manifest[member.name]['bytes'] and sha(path)==manifest[member.name]['sha256'],'byte-for-byte reimport '+member.name)
    require(audit(restored/'evidence',restored/'source',restored/'tools')==result,'independent reimport audit')
    result.update(status='independent_verification_passed',rejected_tampering=rejected,
        roundtrip=dict(archive_bytes=archive_path.stat().st_size,archive_sha256=sha(archive_path),members=len(manifest)))
    provider.save(destination/'manifest.json',manifest);provider.save(destination/'verification.json',result)
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True);parser.add_argument('--roundtrip',type=Path,required=True)
    parser.add_argument('--receipt',type=Path,required=True);args=parser.parse_args()
    result=roundtrip(args.out_dir.resolve(),args.roundtrip.resolve())
    receipt=args.receipt.resolve();require(receipt.is_relative_to(ROOT/'docs') and not receipt.exists(),'fresh scoped receipt')
    provider.save(receipt,dict(result,status='milestone_passed',formal_acceptance=True))
    print('HTTPS_SERVICE_RECOVERY_EVIDENCE_AUDIT_OK boots=27 public_connections=9 roundtrip=true complete_p3=false',flush=True)
