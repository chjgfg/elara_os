"""Independent raw-evidence audit for DHCP HTTPS cold boot and same-disk reboot.

Does not run a VM or certify renewal, link recovery, or production trusted time.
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
import sys
import tarfile
sys.dont_write_bytecode = True
import config_ring3_wire as wire
import https_public_acceptance as public
import netd_supervision_verify as supervision
import tls_provider as provider
import tls_provider_verify as original

ROOT = provider.ROOT
def require(condition, message):
    if not condition:
        raise AssertionError(message)
sha = provider.digest
load = lambda path: json.loads(path.read_text(encoding='utf-8'))
TEST = ('user_runtime::tests::service_manager_runtime::'
        'restricted_service_does_not_inherit_controller_network_grants_but_ordinary_child_does')


def input_subset(snapshot, source):
    entries=snapshot['entries']
    require(entries and all(source.get(name) == digest for name,digest in entries.items()),'original regression inputs are an exact subset of this freeze')


def boot_check(boot, host, epoch, control=None, root=ROOT):
    text, command = boot['stdout'], boot['command']
    require(boot['exit_code'] == 33 and not re.search(r'^FAIL|SERVICE_INIT_FAIL',text,re.M), 'original success gate')
    require(command[command.index('-m')+1] == '20M' and command[command.index('-smp')+1] == '2', 'original guest budget')
    require(command[command.index('-nic')+1] == 'none' and command[command.index('-cpu')+1] == 'max', 'explicit NIC/CPU')
    require(command[command.index('-netdev')+1] == 'user,id=external,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3,dhcpstart=10.0.2.15,ipv6=off', 'ordinary user network without forwarding overrides')
    require('EXTERNAL_GUEST_CONFIG ipv4=unconfigured gateway=none' in text, 'guest starts without address or route')
    require('TLS_TIME_SOURCE source=rtc quality=unverified policy=fixture_operator_assertion' in text, 'fixture time boundary')
    for marker in ['SERVICE_BOOT_EPOCH '+str(epoch)+'\n','SERVICE_RESOURCES_BALANCED','SERVICE_INIT_COMPLETE',
                   'HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0','EXTERNAL_DMA_RECLAIM pages=3','USER_ACCEPTANCE_OK']:
        require(text.count(marker) == 1,'unique original completion '+marker)
    require(re.search(r'SERVICE_ACCEPTANCE_OK tasks=0 pages=[1-9][0-9]* fd=0 ipc=0 device=0 timers=0',text), 'original service resources')
    passes = original.scenarios(root)
    expected = passes[:-2]
    expected.insert(11,'ring3_async_device_block_irq_wake_shared_runtime')
    expected += ['service_init_ring3_supervision_reboot_reclaim']
    require(re.findall(r'^PASS (\S+)',text,re.M) == expected,'unchanged applicable original kernel scenarios')
    require('HTTPS_OOM_SKIPPED' in text,'explicit existing HTTPS OOM boundary')
    if control:
        marker = 'HTTPS_LIFECYCLE_QUERY_DENIED errno=13' if control == 'query-denied' else 'HTTPS_LIFECYCLE_DHCP_UNAVAILABLE no_fallback=true'
        require(text.count(marker) == 1,'actual independent permission/configuration refusal')
        require(not any(value in text for value in ['HTTPS_LIFECYCLE_READY','ELARA_SHELL_READY','EXTERNAL_NIC_TX','EXTERNAL_NIC_RX','NETD_GRANT pid=']), 'denied branch has no fallback or wire')
        if control == 'query-denied':
            require('dhcp_control=false query=false tcp443=true' in text and 'NETD_GRANT_REJECTED' not in text, 'only query grant removed')
        else:
            require('NETD_GRANT_REJECTED' in text and 'failure=105' in text,'actual netd grant rejection and collected failed service')
        return dict(control=control,epoch=epoch,exit_code=33,network_frames=0)
    require('dhcp_control=false query=true tcp443=true' in text,'init query/socket authority without DHCP control')
    grants = re.findall(r'^NETD_GRANT pid=(\d+) slot=(\d+) task_generation=(\d+) runtime=(\d+) generation=(\d+) dhcp_only=true$',text,re.M)
    require(len(grants) == 1,'one exact independent netd identity')
    pid,slot,task,runtime,generation = map(int,grants[0])
    require(generation == (epoch << 32)+1 and pid >> 32 == epoch,'durable boot and fresh service identity')
    require(text.count('NETD_LIFECYCLE_ISOLATION pid='+str(pid)+' query=denied udp=denied tcp443=denied') == 1,'runtime assertions prove netd has no client rights')
    exchange = wire._exchange(text.split('HTTPS_LIFECYCLE_READY',1)[0])
    require(text.count('TCP_RECOVERY_POOL_ATTACHED epoch=1 original_buffers=true') == 1,'original deferred TCP buffers attached after DHCP')
    lease = re.findall(r'^NETD_LEASE generation=(\d+) pid=(\d+) xid=(\d+) obtained=(\d+) address=10.0.2.15 tick=(\d+)$',text,re.M)
    require(len(lease) == 1 and list(map(int,lease[0][:3])) == [generation,pid,exchange['xid']],'wire lease belongs to actual service')
    ready = re.findall(r'^HTTPS_LIFECYCLE_READY publisher=(\d+) instance=(\d+) interface_generation=(\d+) publication_generation=(\d+) address=10.0.2.15 dns=10.0.2.3$',text,re.M)
    require(len(ready) == 1 and all(int(value)>0 for value in ready[0]),'actual applied DNS publication')
    require(text.index('NETD_LEASE ') < text.index('HTTPS_LIFECYCLE_READY ') < text.index('PUBLIC_CURL_BEGIN'),'lease/publication precedes HTTPS request')
    require(host in public.dns_query_names(text) and public.tls_clienthello_sni(text) == host,'actual DNS query and TLS SNI')
    part = public.segment(text,'CURL')
    require(re.search(r'^HTTP/1[.]1 200(?: |$)',part,re.M) and re.search(r'^0$',part,re.M) and 'net: https error=' not in part,'HTTPS200/curl0')
    user_stream = re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n', '', part)
    details = re.findall(r'^net: https detail (.*)$',user_stream,re.M)
    require(len(details) == 1,'one actual TLS completion')
    detail = {key:int(value) for key,value in re.findall(r'([a-z_]+)=(-?[0-9]+)',details[0])}
    require(all(detail.get(key) == 0 for key in ['result','transfer','tls','system','cleanup','entropy','verify_flags','live_bytes','slot_exhaustions','byte_limit_exhaustions','allocator_failures']), 'TLS authentication and complete reclamation')
    require(0 < detail['peak_bytes'] <= 131072,'original TLS memory bound')
    require(text.count('HTTPS_LIFECYCLE_SHELL_COMPLETE status=47') == 1 and boot['uart_controls'] == [0,1], 'original interactive Shell and terminal controls complete')
    require(boot['uart_commands'][:5] == ['echo PUBLIC_CURL_BEGIN','run /bin/curl -i https://'+host+'/robots.txt','status','echo PUBLIC_CURL_END','echo PUBLIC_HTTPS_END'],'exact user-requested URI')
    for marker in ['hello shell','disk-input!','error=2','hello data\nagain','status=47','SIGNAL_MASK_HANDLER_SIGRETURN_RING3_OK','pipeline-ok','nested-ok','JOB_WAIT_READY']:
        require(marker in text,'original Shell regression '+marker)
    require(re.search(r'EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=[1-9][0-9]* rx=[1-9][0-9]* dropped=0 irq=[1-9][0-9]*',text),'original network resource/IRQ gate')
    return dict(host=host,epoch=epoch,exit_code=33,https_status=200,dhcp=exchange,tls=detail,service_pid=pid,service_generation=generation)


def regressions(out, source, root):
    for name in ['baremetal.json','baremetal-sse.json']:
        value = load(out/'default'/name)
        input_subset(value['source'],source)
        require(value['image_sha256'] == sha(out/'default/kernel32.elf'),'default exact kernel')
        require(value['scenarios'] == original.scenarios(root),'original complete default scenario census')
        for key,marker in [('result','DATA_CREATED'),('reboot','DATA_RETAINED')]:
            run = value[key]
            require(run['exit_code'] == 33 and marker in run['stdout'] and 'USER_ACCEPTANCE_OK' in run['stdout'],'default cold/warm success')
            require(re.findall(r'^PASS (\S+)',run['stdout'],re.M) == value['scenarios'] and 'CONTEXT_MODE '+value['context'] in run['stdout'],'complete default scenarios/context')
    config = load(out/'config/regression.json')
    input_subset(config['source'],source)
    require(len(config['runs']) == 2,'config same frozen cold/warm pair')
    for group,build in [('default',load(out/'default/build.json')),('config',config['build'])]:
        input_subset(build['source'],source)
        original.succeeded(build['build']);original.succeeded(build['clippy'])
    import config_ring3_acceptance as contract
    for epoch,run in enumerate(config['runs'],1):
        kernel = Path(run['command'][run['command'].index('-kernel')+1])
        contract.check_run(run,False,epoch,kernel,Path(run['command'][0]),config['uart_commands'])
        observation = load(out/'config'/('observation-'+str(epoch)+'.json'))
        contract.observation_guard(observation,run,observation['identity'])
        require(observation['identity']['kernel_sha256'] == sha(out/'config/kernel32.elf'),'config exact observed kernel')


def audit(out, source_root=ROOT, tool_root=ROOT):
    full = load(out/'full.json'); source = load(out/'source.json')
    require(full['schema'] == 'elara.https-dhcp-boot.v1' and full['status'] == 'formal_results_complete_pending_independent_verification','producer awaiting independent acceptance')
    require(full['source'] == source and full['source_sha256'] == hashlib.sha256(json.dumps(source,sort_keys=True).encode()).hexdigest(),'source manifest identity')
    for name,digest in source.items():
        require(sha(source_root/name) == sha(out/'frozen'/name) == digest,'actual frozen source '+name)
    require(set(full['tools']) == set(public.TOOLS),'exact tool census')
    for name,digest in full['tools'].items():require(sha(tool_root/name) == digest,'actual compiler/emulator '+name)
    require([full[k] for k in ['positive_boots','control_boots','regression_boots','supervision_boots','public_connections']] == [4,2,6,4,4],'complete applicable matrix')
    require(full['fixture_time'] and not full['production_time'] and not full['complete_p3'] and not full['renewal_recovery_verified'] and full['windows_network_configuration_changes'] == 0,'unverified recovery/time boundaries')
    for name,row in full['files'].items():
        path = (out/name).resolve();require(path.is_relative_to(out.resolve()) and path.is_file(),'bounded required evidence path')
        require(path.stat().st_size == row['bytes'] and sha(path) == row['sha256'],'evidence bytes '+name)
    native = load(out/'native/native.json')
    require(sha(tool_root/native['dependency']['path']) == native['dependency']['sha256'],'actual locked native dependency')
    require(len(native['identities']) == len(set(native['identities'])) == 1386 and TEST in native['identities'],'full native census includes isolation regression')
    require(re.findall(r'^([A-Za-z0-9_:]+): test$',native['listing']['output'],re.M) == native['identities'],'actual listed native identities')
    for key in ['compile','listing','run','format','clippy']:original.succeeded(native[key])
    require('1386 passed; 0 failed; 0 ignored;' in native['run']['output'] and len(native['no_std']) == 4,'actual full execution/no_std census')
    for value in native['no_std'].values():original.succeeded(value)
    require(sha(out/'native/shared.exe') == native['binary_sha256'],'executed native test binary')
    necessity = load(out/'isolation-control/necessity.json');original.succeeded(necessity['build'])
    require(necessity['test'] == TEST and necessity['before'] == source[necessity['path']] and necessity['run']['exit'] == 101,'compiled isolation necessity control')
    require(necessity['run']['command'][1:] == [TEST,'--exact','--nocapture'] and '0 passed; 1 failed;' in necessity['run']['output'] and 'left: Ok(())' in necessity['run']['output'] and 'Err(Permission)' in necessity['run']['output'],'designated permission assertion is red')
    require(sha(out/'isolation-control/ambient-control.exe') == necessity['binary_sha256'],'actual mutated test binary')
    original_program=(source_root/necessity['path']).read_text(encoding='utf-8')
    pattern=r'(        let install = \(\|\| \{\n)            if restricted \{.*?\n            \}\n(            self.processes)'
    mutated,count=re.subn(pattern,r'\1            inherit_services(io, parent, boot.pid)?;\n\2',original_program,count=1,flags=re.S)
    require(count == 1 and (out/'isolation-control/source'/necessity['path']).read_text(encoding='utf-8') == mutated,'only actual isolation branch removed')
    for name,digest in source.items():
        if name.endswith('.rs'):
            require(sha(out/'isolation-control/source'/name) == (necessity['after'] if name == necessity['path'] else digest),'only isolated-domain gate mutated '+name)
    results=[]
    require(set(full['cases']) == {'query-denied','dhcp-denied',*[h for h,_ in public.CASES]},'exact endpoint/control census')
    for case,summary in full['cases'].items():
        folder=out/case;control=case if case.endswith('-denied') else None
        require(load(folder/'development.json') == summary and summary['source'] == source and not summary['formal_acceptance'],'raw case identity/producer boundary')
        build=load(folder/'kernel-build.json');features=['network-https-lifecycle-probe']
        if control:features.append('network-https-lifecycle-query-denied-control' if control == 'query-denied' else 'network-netd-supervision-denied-control')
        require(build['source'] == source and build['features'] == features and build['artifact']['sha256'] == sha(folder/'kernel.bin'),'exact feature/source/kernel')
        for value in [build['build'],build['clippy'],load(folder/'init-build.json'),load(folder/'netd-build.json')]:original.succeeded(value)
        with (folder/'unified-irq.raw').open('rb') as disk:
            disk.seek(1048576);volume=disk.read(summary['archive']['bytes'])
        require(hashlib.sha256(volume).hexdigest() == summary['archive']['sha256'],'actual immutable boot archive')
        with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
            names=archive.getnames();require(len(names) == len(set(names)) and 'etc/resolv.conf' not in names,'unique archive paths and no static DNS')
            for name,payload in [('etc/nss-dns.conf',b'dhcp 1 0\n'),('etc/nsswitch.conf',b'hosts: dns\n'),('etc/hosts',b'')]:
                require(archive.extractfile(name).read() == payload,'actual DHCP NSS input '+name)
            commands=('network-query-denied\nresources\nquit\n' if control == 'query-denied' else
                'start netd\nwait netd 8\nassert-failed netd\nstatus netd\nnetwork-unavailable\nresources\nquit\n' if control else
                'start netd\nwait netd 3\nnetwork-ready\nnetwork-shell\nstop netd\nwait netd 7\nresources\nquit\n')
            require(archive.extractfile('etc/init.commands').read() == commands.encode(),'actual boot lifecycle commands')
            require(archive.extractfile('etc/services').read() == b'netd|/bin/netd|daemon|notify|failure|200|15|20|80|3|10000|64|10|81920|/home|-|-|netd,--supervised|-\n','original bounded supervision policy')
            for name,path in [('bin/init','users/init'),('bin/netd','users/netd'),('lib/net-https','net_https.elf')]:
                require(archive.extractfile(name).read() == (folder/path).read_bytes(),'executed ELF '+name)
            root='src/user_runtime/sdk/tls/roots/server-auth-roots.bin'
            require(sha(source_root/root) == '76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d','fixed production NSS ServerAuth pin')
            require(archive.getmember('etc/tls/server-auth-roots.bin').mode == 0o444 and archive.extractfile('etc/tls/server-auth-roots.bin').read() == (source_root/root).read_bytes(),'ordinary read-only production roots')
        pair=[]
        for epoch in ([1] if control else [1,2]):
            prefix='boot-'+str(epoch);run=load(folder/(prefix+'.json'))
            require((folder/(prefix+'-serial.log')).read_text(encoding='utf-8') == run['stdout'],'original streamed/captured serial agreement')
            require(Path(run['command'][run['command'].index('-kernel')+1]).name == 'kernel.bin' and str(folder.name) in run['command'][run['command'].index('-kernel')+1],'executed case kernel')
            kernel=Path(run['command'][run['command'].index('-kernel')+1])
            require(kernel == ROOT/build['artifact']['path'] and run['command'][0] == str(ROOT/public.TOOLS[0]),'executed exact build/emulator paths')
            drive=run['command'][run['command'].index('-drive')+1]
            require(drive == 'file='+str(kernel.parent/'unified-irq.raw')+',format=raw,if=none,id=asyncblock,cache=writeback','executed exact case disk')
            results.append(boot_check(run,case,epoch,control,source_root));pair.append(run)
        if not control:require(original.fixed_vm_command(pair[0]['command']) == original.fixed_vm_command(pair[1]['command']),'same disk/kernel and network on reboot')
    regressions(out/'regressions',source,source_root)
    rows=sorted((out/'supervision').glob('allowed-*.json'));require(len(rows) == 4,'four original supervision boots')
    build=load(out/'supervision/allowed/build.json')
    input_subset(build['source'],source)
    require(build['kernel'] == sha(out/'supervision/allowed/kernel32.elf'),'supervision kernel')
    original.succeeded(build['manifest']['build']);original.succeeded(build['manifest']['clippy'])
    expected_images = {
        'completion', 'exec_threads', 'init', 'interpreted', 'kthreads',
        'ld-elara.so', 'libfourth.so', 'libsample.so', 'libsecond.so',
        'libthird.so', 'life.so', 'linked', 'netd', 'plugin.so',
        'sdk', 'service-a', 'shell',
    }
    require(set(build['images']) == expected_images, 'explicit supervision ELF census ignores stale shared-cache programs')
    for path in rows:
        record = load(path); supervision.supervision(record,out/'supervision/allowed')
        disk = out/'supervision/allowed'/('services-'+record['cpu'].replace(',','_')+'.raw')
        with disk.open('rb') as stream:
            stream.seek(1048576); volume = stream.read(record['volume']['bytes'])
        require(hashlib.sha256(volume).hexdigest() == record['volume']['sha256'], 'unchanged executed supervision boot archive')
        with tarfile.open(fileobj=io.BytesIO(volume)) as archive:
            files = [m.name for m in archive.getmembers() if m.isfile()]
            expected = {('lib/' if name.endswith('.so') else 'bin/')+name for name in expected_images}
            expected.update(['bin/prog','etc/services','etc/init.commands','home/input','etc/tls/server-auth-roots.bin'])
            require(len(files) == len(expected) == 22 and set(files) == expected, 'exact bounded boot files without cache pollution')
            for name in expected_images | {'prog'}:
                target = ('lib/' if name.endswith('.so') else 'bin/')+name
                require(archive.extractfile(target).read() == (out/'supervision/allowed'/name).read_bytes(), 'actual supervision ELF '+name)
    return dict(schema='elara.https-dhcp-boot-verification.v1',source_sha256=full['source_sha256'],positive_boots=4,control_boots=2,regression_boots=6,supervision_boots=4,shared_tests=1386,no_std=4,public_connections=4,results=results,production_time=False,complete_p3=False,renewal_recovery_verified=False,windows_network_configuration_changes=0)


def tampering(out):
    run=load(out/'www.baidu.com/boot-1.json');rejected=[]
    for name,old,new in [('epoch','SERVICE_BOOT_EPOCH 1','SERVICE_BOOT_EPOCH 9'),('isolation','NETD_LIFECYCLE_ISOLATION','OMITTED'),('lease','NETD_LEASE generation=','REMOVED generation='),('dns','dns=10.0.2.3','dns=10.0.2.4'),('tls','live_bytes=0','live_bytes=1'),('resources','HTTPS_LIFECYCLE_FINAL actors=0','HTTPS_LIFECYCLE_FINAL actors=1')]:
        changed=copy.deepcopy(run);require(old in changed['stdout'],'tamper target exists')
        changed['stdout']=changed['stdout'].replace(old,new,1)
        try:boot_check(changed,'www.baidu.com',1)
        except AssertionError:rejected.append(name)
        else:raise AssertionError('accepted tampered raw observation '+name)
    return rejected


def roundtrip(out,destination):
    require(out.resolve().is_relative_to(ROOT/'target') and not destination.exists() and destination.resolve().is_relative_to(ROOT/'target'),'fresh target roundtrip')
    result=audit(out);rejected=tampering(out);full=load(out/'full.json');destination.mkdir(parents=True)
    paths={'evidence/'+name:out/name for name in [*full['files'],'full.json']}
    paths.update({'evidence/frozen/'+name:out/'frozen'/name for name in full['source']})
    paths.update({'source/'+name:out/'frozen'/name for name in full['source']})
    paths.update({'tools/'+name:ROOT/name for name in full['tools']})
    dependency=load(out/'native/native.json')['dependency']['path']
    paths['tools/'+dependency]=ROOT/dependency
    manifest={name:dict(bytes=path.stat().st_size,sha256=sha(path)) for name,path in paths.items()}
    archive_path=destination/'https-dhcp-boot-evidence.tar.gz'
    with tarfile.open(archive_path,'x:gz') as archive:
        for name,path in paths.items():archive.add(path,arcname=name,recursive=False)
    restored=destination/'restored';restored.mkdir()
    with tarfile.open(archive_path,'r:gz') as archive:
        members=archive.getmembers();require(len(members) == len({m.name for m in members}) == len(manifest),'exact unique export census')
        for member in members:
            relative=Path(member.name)
            require(member.isfile() and not relative.is_absolute() and '..' not in relative.parts and member.name in manifest,'safe archive member')
            path=restored/relative;path.parent.mkdir(parents=True,exist_ok=True)
            with archive.extractfile(member) as src,path.open('xb') as dst:shutil.copyfileobj(src,dst)
            require(path.stat().st_size == manifest[member.name]['bytes'] and sha(path) == manifest[member.name]['sha256'],'byte-for-byte roundtrip '+member.name)
    require(audit(restored/'evidence',restored/'source',restored/'tools') == result,'independent reimport audit')
    result.update(status='independent_verification_passed',rejected_tampering=rejected,roundtrip=dict(archive_bytes=archive_path.stat().st_size,archive_sha256=sha(archive_path),members=len(manifest)))
    provider.save(destination/'verification.json',result)
    return result


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True);parser.add_argument('--roundtrip',type=Path,required=True)
    parser.add_argument('--receipt',type=Path,required=True);args=parser.parse_args()
    result=roundtrip((ROOT/args.out_dir).resolve(),(ROOT/args.roundtrip).resolve())
    receipt=(ROOT/args.receipt).resolve();require(receipt.is_relative_to(ROOT/'docs') and not receipt.exists(),'fresh formal receipt')
    provider.save(receipt,dict(result,status='milestone_passed',formal_acceptance=True))
    print('HTTPS_DHCP_BOOT_EVIDENCE_AUDIT_OK '+json.dumps(result,ensure_ascii=False),flush=True)
