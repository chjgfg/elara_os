"""Ring3 HTTPS before/after supervised netd crash, then same-disk reboot.

The shared lease deliberately survives netd exit. This is service recovery,
not a DHCP loss, link recovery or production trusted-time claim. Only QEMU
user networking is used; Windows network configuration is never changed.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import shutil
import tarfile
sys.dont_write_bytecode = True
import https_lifecycle as lifecycle
import https_public_acceptance as public
import tls_provider as provider

ROOT = provider.ROOT
require = provider.require
COMMANDS = ('start netd\nwait netd 3\nnetwork-ready\nstatus netd\nnetwork-shell\n'
            'mark HTTPS_RECOVERY_FAULT\nfault netd\nwait netd 6\nstatus netd\n'
            'wait netd 3\nstatus netd\nnetwork-ready\nnetwork-shell\n'
            'stop netd\nwait netd 7\nresources\nquit\n')


def volume(app, out, disk):
    lifecycle.lifecycle_volume(app,out,disk)
    with disk.open('rb') as handle:
        handle.seek(1048576); old_volume=handle.read(1048576)
    stream=io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(old_volume)) as old, tarfile.open(
            fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as new:
        for member in old.getmembers():
            if member.name == 'etc/init.commands':
                data=COMMANDS.encode();member.size=len(data)
                new.addfile(member,io.BytesIO(data))
            else:new.addfile(member,old.extractfile(member) if member.isfile() else None)
    data=stream.getvalue();require(len(data)<=1048576,'unchanged bounded boot archive')
    app.boot_trust.audit(data)
    with disk.open('r+b') as handle:
        handle.seek(1048576);handle.write(data+bytes(1048576-len(data)))
    return dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
                dhcp=True,static_dns=False,hosts_override=False)


def command(host,kernel,disk):
    app,args=public.command(host,kernel,disk)
    original=app.UART_COMMANDS[5:]
    def request(index):
        return ['echo HTTPS_RECOVERY_'+str(index)+'_BEGIN',
                'run /bin/curl -i https://'+host+'/robots.txt',
                'status','echo HTTPS_RECOVERY_'+str(index)+'_END']
    app.UART_COMMANDS=[*request(1),'exec /bin/linked',*request(2),*original]
    return app,args


def check(boot,host,epoch,control=None):
    raw=boot['stdout']
    require(boot['exit_code']==33 and not re.search(r'^FAIL|SERVICE_INIT_FAIL',raw,re.M),'original completion')
    require(raw.count('SERVICE_BOOT_EPOCH '+str(epoch)+'\n')==1,'same-disk persistent boot epoch')
    for marker in ['HTTPS_LIFECYCLE_SHELL_COMPLETE status=47','HTTPS_LIFECYCLE_READY ',
                   'NETD_GRANT pid=','NETD_LIFECYCLE_ISOLATION pid=']:
        require(raw.count(marker)==2,'two actual service/client instances: '+marker)
    for marker in ['SERVICE_RESOURCES_BALANCED','HTTPS_LIFECYCLE_FINAL actors=0 sockets=0 references=0',
                   'EXTERNAL_DMA_RECLAIM pages=3','USER_ACCEPTANCE_OK']:
        require(raw.count(marker)==1,'unique original resource completion '+marker)
    require(boot['uart_controls']==[0,1],'original terminal job-control regression')
    require(raw.count('TCP_RECOVERY_POOL_ATTACHED epoch=1 original_buffers=true')==1,'original pool attached only once')
    require(raw.index('HTTPS_RECOVERY_1_END')<raw.index('HTTPS_RECOVERY_FAULT')<raw.index('HTTPS_RECOVERY_2_BEGIN'),'fault strictly between requests')
    services=[list(map(int,row)) for row in re.findall(
        r'^SERVICE_STATUS netd phase=(\d+) generation=(\d+) pid=(\d+) task=(\d+) restarts=(\d+) deadline=(\d+) exit=(\d+) failure=(\d+) owner=(\d+) cause=(\d+)$',raw,re.M)]
    require(len(services)==3 and [row[0] for row in services]==[3,6,3],'ready/backoff/ready')
    require(services[0][4]==0 and services[1][4]==services[2][4]==1 and services[2][1]==services[0][1]+1 and services[2][2]!=services[0][2],'new instance after one bounded restart')
    ready=re.findall(r'^HTTPS_LIFECYCLE_READY (.*)$',raw,re.M)
    require(ready[0]==ready[1],'shared applied configuration survives service restart')
    # A service restart does not invalidate the shared controller lease.
    dhcp=lifecycle.dhcp_wire._exchange(raw.split('HTTPS_LIFECYCLE_READY',1)[0])
    leases=re.findall(r'^NETD_LEASE generation=(\d+) pid=(\d+) xid=(\d+) obtained=(\d+) address=10.0.2.15 tick=(\d+)$',raw,re.M)
    require(len(leases)==2 and leases[0][2:4]==leases[1][2:4],'same original lease observed by both service instances')
    results=[]
    for index in [1,2]:
        marker='HTTPS_RECOVERY_'+str(index)
        part=raw.split(marker+'_BEGIN\n',1)[1].split(marker+'_END\n',1)[0]
        user=re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',part)
        rows=re.findall(r'^net: https detail (.*)$',user,re.M)
        require(len(rows)==1,'one SDK completion per request')
        detail={key:int(value) for key,value in re.findall(r'([a-z_]+)=(-?[0-9]+)',rows[0])}
        require(all(detail.get(key)==0 for key in ['cleanup','live_bytes','slot_exhaustions','byte_limit_exhaustions','allocator_failures']),'TLS provider memory reclaimed')
        rejected=control=='tcp-denied' or (control=='single-port' and index==2)
        if rejected:
            error,system=(12,-13) if control=='tcp-denied' else (17,-99)
            require(detail['result']==detail['transfer']==error and detail['system']==system and detail['steps']==0,'actual typed permission/exhaustion refusal')
            require('HTTP/1.1' not in user and 'net: https error='+str(error) in user and re.search(r'^1$',user,re.M),'no successful response on refusal')
            require(public.tls_clienthello_sni(part) is None,'no TLS handshake on refused connection')
        else:
            require(re.search(r'^HTTP/1[.]1 200(?: |$)',user,re.M) and re.search(r'^0$',user,re.M),'verified HTTPS200/curl0')
            require(all(detail.get(key)==0 for key in ['result','transfer','tls','system','verify_flags','entropy']) and 0<detail['peak_bytes']<=131072,'original TLS security and budget')
            require(public.tls_clienthello_sni(part)==host,'actual per-request TLS SNI')
        require(host in public.dns_query_names(part),'fresh actual DHCP-derived DNS query')
        results.append(detail)
    return dict(host=host,epoch=epoch,control=control,exit_code=33,requests=results,
                service_states=services,dhcp=dhcp,lease_preserved=True,
                dhcp_loss_recovery=False,production_time=False)


def run(out,host='www.baidu.com',boots=2,control=None):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh target development evidence')
    out.mkdir(parents=True)
    frozen=lifecycle.source();provider.save(out/'source.json',frozen)
    kernel,disk,_=lifecycle.build(out,control)
    app,args=command(host,kernel,disk)
    archive=volume(app,out,disk)
    rows=[]
    for epoch in range(1,boots+1):
        with (out/('boot-'+str(epoch)+'-serial.log')).open('x',encoding='utf-8',newline='') as serial:
            def observe(line):serial.write(line);serial.flush()
            boot=app.capture_vm(args,33,on_line=observe,timeout=900)
        provider.save(out/('boot-'+str(epoch)+'.json'),boot)
        rows.append(check(boot,host,epoch,control))
        require(lifecycle.source()==frozen,'unchanged source throughout probe')
        print('HTTPS_SERVICE_RECOVERY_BOOT_OK host='+host+' epoch='+str(epoch)+' control='+str(control),flush=True)
    result=dict(schema='elara.https-service-recovery.development.v1',source=frozen,
                archive=archive,boots=rows,formal_acceptance=False,
                windows_network_configuration_changes=0)
    provider.save(out/'development.json',result)
    return result


def full(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh formal evidence directory')
    out.mkdir(parents=True)
    frozen=lifecycle.source();provider.save(out/'source.json',frozen)
    for name,digest in frozen.items():
        path=out/'frozen'/name;path.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/name,path);require(provider.digest(path)==digest,'freeze '+name)
    lifecycle.shared.native(out/'native',expected_tests=1386,extra_rust=[
        'src/service_manager/kernel.rs','src/user_runtime/baremetal/external/mod.rs',
        'src/user_runtime/baremetal/external/netd.rs','tests/service_manager/runtime.rs'])
    import https_client
    import https_helper
    https_client.native(out/'sdk')
    helper_out=out/'helper';helper_out.mkdir()
    provider.save(helper_out/'native.json',https_helper.native(helper_out))
    rows={}
    for host,_ in public.CASES:rows[host]=run(out/host,host,2)
    for control in ['single-port','tcp-denied']:
        rows[control]=run(out/control,'www.baidu.com',1,control)
    for control in lifecycle.CONTROLS:
        lifecycle.run(out/control,'www.baidu.com',1,control)
    import https_ring3_acceptance as tls
    tls.run(out/'tls-fixture')
    import netd_supervision_acceptance as netd
    netd.regressions(out/'regressions')
    netd.build(out/'supervision',False)
    for cpu in ['max','max,-avx,-avx2,-xsave']:netd.boots(out/'supervision',False,cpu)
    require(lifecycle.source()==frozen,'one frozen source through complete formal matrix')
    files={p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=provider.digest(p))
        for p in sorted(out.rglob('*')) if p.is_file() and 'frozen' not in p.relative_to(out).parts and 'compiler-temp' not in p.parts}
    result=dict(schema='elara.https-service-recovery.v1',status='formal_results_complete_pending_independent_verification',
        source=frozen,source_sha256=hashlib.sha256(json.dumps(frozen,sort_keys=True).encode()).hexdigest(),
        tools={name:provider.digest(ROOT/name) for name in public.TOOLS},files=files,cases=rows,
        recovery_boots=4,connection_control_boots=2,configuration_control_boots=2,tls_fixture_boots=9,
        regression_boots=6,supervision_boots=4,public_connections=9,
        fixture_time=True,production_time=False,complete_p3=False,dhcp_loss_recovery=False,
        lease_persistence_verified=False,windows_network_configuration_changes=0)
    provider.save(out/'full.json',result)
    print('HTTPS_SERVICE_RECOVERY_FORMAL_RESULTS_OK boots=27 public_connections=9 production_time=false complete_p3=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--host',choices=[host for host,_ in public.CASES],default='www.baidu.com')
    parser.add_argument('--boots',type=int,choices=[1,2],default=2)
    parser.add_argument('--control',choices=['single-port','tcp-denied'])
    parser.add_argument('--formal',action='store_true')
    args=parser.parse_args()
    if args.formal:full(args.out_dir.resolve())
    else:run(args.out_dir.resolve(),args.host,args.boots,args.control)
