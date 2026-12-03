"""Real Ring3 TCP4 loss/recovery on private loopback Ethernet; no host configuration."""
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
sys.dont_write_bytecode=True
import build_cache
import netd_renewal_acceptance as old
import tcp_dhcp_recovery_fixture as fixture
import tcp_dhcp_recovery_wire as wire

ROOT,config=old.ROOT,old.config
require,sha,save=old.require,old.sha,old.save
FEATURE='network-netd-tcp-recovery-probe'
SCHEMA='elara.tcp-dhcp-recovery-ring3.v1'
MUTANT_FILE='src/network/engine/dhcp/mod.rs'
MUTANT_OLD='            && !(self.interface(at).tcp_ipv4_lost && self.interface(at).tcp_ipv4_retired)\n'
MUTANT_NEW=''


def read(path):return json.loads(path.read_text(encoding='utf-8'))


def ref(path):return dict(path=path.relative_to(ROOT).as_posix(),sha256=sha(path))


def artifact(value):
    path=config.artifact(value['path']);require(sha(path)==value['sha256'],'actual artifact '+value['path']);return path


def build_guard(build,root,binary):
    common=['--offline','--locked','--manifest-path',str(root/'src/user_runtime/baremetal/Cargo.toml'),'--release','--target','x86_64-unknown-none','--target-dir',str(build_cache.CACHE_ROOT.resolve()/'kernel'),'--features',FEATURE]
    for name in ('build','clippy'):
        require(build[name]['exit_code']==0 and build[name]['command']==['cargo',name,*common,*(['--','-D','warnings'] if name=='clippy' else [])],'actual strict exact-source and feature '+name)
    if root==ROOT:
        require(artifact(build['artifact'])==binary and build['features']==[FEATURE],'actual positive kernel artifact and feature')
    else:require(build['kernel_sha256']==sha(binary),'actual compiled isolated candidate kernel')


def build_controls(build,root,binary):
    build_guard(build,root,binary);results=[]
    for name in ('manifest','feature','clippy-manifest','kernel-sha'):
        value=copy.deepcopy(build)
        if name=='kernel-sha':
            if root==ROOT:value['artifact']['sha256']='0'*64
            else:value['kernel_sha256']='0'*64
        else:
            command=value['clippy' if name=='clippy-manifest' else 'build']['command'];flag='--features' if name=='feature' else '--manifest-path';command[command.index(flag)+1]='network-config-probe' if name=='feature' else str(root/'Cargo.toml')
        try:build_guard(value,root,binary)
        except AssertionError:results.append(name)
        else:raise AssertionError('accepted altered actual build '+name)
    return results


def build_probe(args,app,root,output):
    sdk=root/'src/user_runtime/sdk';path=output/'users/net_tcp_recovery'
    path.parent.mkdir(parents=True,exist_ok=True)
    exports=output/'users/tcp-recovery.exports';exports.write_text('{ global: _start; local: *; };',encoding='ascii')
    value=app.capture([*config.compiler_memory.flags(args.zig),'-flto','-fno-inline-functions','-Wl,--no-undefined',
                      '-Wl,--version-script='+str(exports),sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',
                      sdk/'net/dns_config/mod.c',root/'src/user_runtime/apps/net_tcp_recovery/mod.c','-o',path])
    audit=config.elf.elf_audit(path.read_bytes())
    print('TCP_RECOVERY_APP_BUILD_OK bytes='+str(audit['bytes']),flush=True)
    return dict(build=value,audit=audit)


def users(args):
    app=old.prior.users(args);original=app.build_users
    def build(root,output):
        original(root,output);build_probe(args,app,root,output)
    app.build_users=build
    return build_cache.wrap_guest_capture(app,args.cache_root)


def disk(app,output):
    path,block,_=old.prior.disk(app,output)
    with path.open('rb') as stream:stream.seek(1024*1024);before=stream.read(1024*1024)
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(before),mode='r:') as prior:
            for member in prior.getmembers():
                require(member.name!='bin/net_tcp_recovery','probe added only once');archive.addfile(member,prior.extractfile(member))
        data=(output/'users/net_tcp_recovery').read_bytes();item=tarfile.TarInfo('bin/net_tcp_recovery');item.mode,item.mtime,item.size=0o111,0,len(data)
        archive.addfile(item,io.BytesIO(data))
    data=stream.getvalue();require(len(data)<=1024*1024,'original one MiB boot archive')
    with path.open('r+b') as stream:stream.seek(1024*1024);stream.write(data+bytes(1024*1024-len(data)))
    return path,block,dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),disk=path.relative_to(ROOT).as_posix())


def commands(scenario):
    return ['echo NET_SHELL_MEMORY_BEGIN','/bin/compiler_memory','status','echo NET_SHELL_MEMORY_END',
            'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN','/bin/compiler_memory_override','status','echo NET_SHELL_MEMORY_OVERRIDE_END',
            'echo TCP_RECOVERY_BEGIN','/bin/net_tcp_recovery '+scenario,'status','echo TCP_RECOVERY_END',
            '/bin/netcfg dhcp status','/bin/ip -4 addr','/bin/ip -4 route','/bin/netcfg dhcp stop']


def kernel_guard(run):
    out=run['stdout']
    require(run['exit_code']==33 and run['uart_controls']==[0,1],'full original kernel completes')
    require(re.findall(r'^PASS (\S+)',out,re.M)==config.expected_passes(False),'original full kernel scenario identities')
    for marker in ('USER_ACCEPTANCE_OK','EXTERNAL_DMA_RECLAIM pages=3','DEVICE_ASYNC_SUBMITTED 2','DEVICE_ASYNC_COMPLETED 2 irq=',
                   'CONTEXT_MODE xsave-avx','SHELL_CONFIG_GRANT query_dhcp_explicit_tcp80 inherited=true',
                   'TCP_RECOVERY_POOL_ATTACHED epoch=1 original_buffers=true'):
        require(marker in out,'original lifecycle '+marker)
    require(out.count('TCP_RECOVERY_POOL_ATTACHED epoch=1 original_buffers=true')==1,'original pool attached once')
    config.shell.memory_guard(out)


def volume_guard(value):
    path=config.artifact(value['volume']['disk'])
    with path.open('rb') as stream:stream.seek(1024*1024);data=stream.read(value['volume']['bytes'])
    require(hashlib.sha256(data).hexdigest()==value['volume']['sha256'],'actual executed boot archive SHA')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
        members=archive.getmembers();require(len(members)==len({m.name for m in members}),'no duplicate boot members')
        for name,app in value['apps'].items():
            image=config.artifact(app['path']);require(config.elf.elf_audit(image.read_bytes())==app['audit'],'actual audited app '+name)
            require(archive.extractfile('bin/'+name).read()==image.read_bytes(),'actual boot app '+name)
    return path


def boot(args,app,binary,build,output,scenario,source,original):
    path,block,volume=disk(app,output);app.UART_COMMANDS=commands(scenario)+original
    with fixture.Fixture(scenario) as server:
        command=config.vm_command(app,binary,path)
        command[command.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(server.port)
        old.command_guard(list(map(str,command)),binary,args.qemu,server.port,path)
        identity=dict(scenario=scenario,source_sha256=source['sha256'],kernel_sha256=sha(binary))
        raw=output/(scenario+'-raw.json');run=config.capture(app,command,raw,identity)
    value=dict(schema='elara.tcp-dhcp-recovery-observation.v1',source=source,build=build,scenario=scenario,
               identity=identity,kernel=ref(binary),port=server.port,run=run,backend_events=server.events,fixture_errors=server.errors,
               peer_closed=server.peer_closed,raw_observation=ref(raw),volume=volume,
               apps={name:dict(path=(output/'users'/name).relative_to(ROOT).as_posix(),audit=config.elf.elf_audit((output/'users'/name).read_bytes())) for name in ('netd','net_tcp_recovery')},
               host_network_configuration_changes=False,public_network_connections=0)
    record=output/(scenario+'.json');save(record,value)
    with path.open('rb') as stream:stream.seek(-512,2);require(stream.read()==block,'original block fixture bytes retained')
    return value,record


def observation_guard(value,binary,original):
    require(not value['fixture_errors'],'private fixture clean: '+repr(value['fixture_errors']))
    kernel_guard(value['run'])
    require(artifact(value['kernel'])==binary,'observed actual immutable kernel artifact')
    require(value['run']['uart_commands']==commands(value['scenario'])+original,'exact Shell commands')
    require(value['identity']==dict(scenario=value['scenario'],source_sha256=value['source']['sha256'],kernel_sha256=sha(binary)),'actual boot identity')
    raw=read(artifact(value['raw_observation']));config.observation_guard(raw,value['run'],value['identity'])
    old.command_guard(value['run']['command'][:-2],binary,Path(value['run']['command'][0]),value['port'],config.artifact(value['volume']['disk']))
    volume_guard(value)
    require(value['host_network_configuration_changes'] is False and value['public_network_connections']==0,'private host boundary')
    return config.observation_controls(raw,value['run'],value['identity'])


def necessity(args,app,source,original,output):
    destination=output/'necessity';candidate=destination/'source';candidate.mkdir(parents=True,exist_ok=False)
    for name,digest in source['entries'].items():
        path=ROOT/name;require(sha(path)==digest,'frozen necessity original '+name)
        target=candidate/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,target)
    production=(ROOT/MUTANT_FILE).read_text(encoding='utf-8');require(production.count(MUTANT_OLD)==1,'one actual retired TCP DHCP reapplication gate')
    changed=production.replace(MUTANT_OLD,MUTANT_NEW,1);(candidate/MUTANT_FILE).write_text(changed,encoding='utf-8')
    before={name:sha(candidate/name) for name in source['entries']}
    require([name for name,digest in before.items() if digest!=source['entries'][name]]==[MUTANT_FILE],'only one production gate changed')
    binary=app.build_kernel(candidate=candidate,output=destination,features=[FEATURE]);build=read(destination/'kernel-build.json')
    require(build['build']['exit_code']==build['clippy']['exit_code']==0,'strict compiled mutant kernel')
    value,path=boot(args,app,binary,build,destination,'nak-same',source,original)
    value['mutation']=dict(path=MUTANT_FILE,old=MUTANT_OLD,new=MUTANT_NEW,original_sha256=source['entries'][MUTANT_FILE],candidate_sha256=sha(candidate/MUTANT_FILE),candidate_source={name:sha(candidate/name) for name in source['entries']})
    value['expected_application_exit']=206
    value['wire_failure']=wire.verify_blocked(value['run']['stdout'],value['backend_events'])
    value['build_controls']=build_controls(build,candidate,binary)
    control=destination/'control.json';save(control,value)
    verify_necessity(value,binary,original)
    require(config.u.snapshot()==source,'mutant leaves actual production source unchanged')
    return ref(control)


def verify_necessity(value,binary,original):
    observation_guard(value,binary,original);out=value['run']['stdout']
    require(value['build']['build']['exit_code']==value['build']['clippy']['exit_code']==0,'mutant compiled before business failure')
    require(value['expected_application_exit']==206 and out.count('TCP_RECOVERY_ERROR code=206 tick=')==1 and 'TCP_RECOVERY_ACCEPTANCE_OK' not in out and 'TCP_RECOVERY_RECOVERED' not in out,'exact application deadline fails without DHCP reapplication')
    require('TCP_RECOVERY_INITIAL generation=' in out and 'TCP_RECOVERY_WITHDRAWN detail=' in out and 'old_send=bad-handle old_receive=bad-handle' in out,'initial real TCP and old handle retirement still succeed')
    require(chr(10)+'shell>'+chr(10)+'206'+chr(10) in out,'real Shell returns specified failing app status')
    mutation=value['mutation'];require((mutation['path'],mutation['old'],mutation['new'])==(MUTANT_FILE,MUTANT_OLD,MUTANT_NEW),'only exact DHCP reapplication omission')
    production=(ROOT/MUTANT_FILE).read_text(encoding='utf-8')
    candidate_root=ROOT/Path(value['volume']['disk']).parent/'source';candidate=candidate_root/MUTANT_FILE
    build_guard(value['build'],candidate_root,binary)
    require(value['build_controls']==build_controls(value['build'],candidate_root,binary),'isolated manifest, feature and artifact record controls')
    require(candidate.read_text(encoding='utf-8')==production.replace(MUTANT_OLD,MUTANT_NEW,1) and sha(candidate)==mutation['candidate_sha256'],'actual compiled candidate source')
    require(set(mutation['candidate_source'])==set(value['source']['entries']),'candidate includes every source, test, and tool input')
    for name,digest in mutation['candidate_source'].items():require(sha(candidate_root/name)==digest,'actual complete candidate input '+name)
    require([name for name,digest in mutation['candidate_source'].items() if digest!=value['source']['entries'][name]]==[MUTANT_FILE],'candidate source only one gate differs')
    require(value['wire_failure']==wire.verify_blocked(out,value['backend_events']),'precise real controlled TCP/DHCP wire failure')
    try:wire.verify(out,'nak-same',value['backend_events'])
    except AssertionError:return
    raise AssertionError('positive wire gate accepted real missing-reapplication control')


def replay(path):
    value=read(path);require(value['schema']==SCHEMA and value['status']=='guest_development_passed','exact guest evidence scope')
    require(value['source']==config.u.snapshot(),'same complete current source')
    require(value['build']['source']==value['source'] and value['build']['features']==[FEATURE],'current source and exact feature built')
    binary=artifact(value['build']['artifact'])
    build_guard(value['build'],ROOT,binary)
    require(value['build_controls']==build_controls(value['build'],ROOT,binary),'positive manifest, feature and artifact controls replayed')
    require(value['build']['build']['exit_code']==value['build']['clippy']['exit_code']==0,'strict actual kernel build')
    require([g['scenario'] for g in value['groups']]==list(fixture.SCENARIOS) and value['guest_boots']==5,'four independent cases and necessary control')
    for group in value['groups']:
        observation=read(artifact(group['observation']));require(observation['source']==value['source'] and observation['build']==value['build'],'frozen current source group')
        require(group['observation_controls']==observation_guard(observation,binary,value['original_uart_commands']),'raw observation controls replay')
        require(group['wire']==wire.verify(observation['run']['stdout'],group['scenario'],observation['backend_events']),'recomputed full TCP wire')
        require(group['wire_controls']==wire.controls(observation['run']['stdout'],group['scenario'],observation['backend_events']),'wire alteration controls replay')
    control=read(artifact(value['necessity']));require(control['source']==value['source'],'same source control')
    control_binary=Path(control['run']['command'][control['run']['command'].index('-kernel')+1]);require(sha(control_binary)==control['identity']['kernel_sha256'],'mutant actual kernel hash')
    verify_necessity(control,control_binary,value['original_uart_commands'])
    require(value['host_network_configuration_changes']==0 and value['public_network_connections']==0 and value['ipv6_sibling_guest_verified'] is False,'exact guest scope')
    print('TCP_DHCP_RECOVERY_REPLAY_OK successful=4 necessary_failure=1 wire_controls='+str(sum(len(g['wire_controls']) for g in value['groups']))+' fresh_boots=0',flush=True)
    return value


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output-dir',type=Path)
    parser.add_argument('--cache-root',type=Path,default=build_cache.CACHE_ROOT)
    platform=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--qemu',type=Path,default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig',type=Path,default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--scenario',choices=fixture.SCENARIOS);parser.add_argument('--build-probe-only',action='store_true')
    parser.add_argument('--verify-receipt',type=Path)
    args=parser.parse_args()
    if args.verify_receipt:replay(args.verify_receipt.resolve());return
    require(args.output_dir is not None,'--output-dir is required for a new build')
    args.cache_root=build_cache.checked_cache(args.cache_root);output=args.output_dir.resolve()
    require(output.is_relative_to((ROOT/'target').resolve()),'all products in original worktree target')
    output.mkdir(parents=True,exist_ok=True);app=users(args)
    if args.build_probe_only:build_probe(args,app,ROOT,output);return
    source=config.u.snapshot();binary=app.build_kernel(output=output,features=[FEATURE]);build=read(output/'kernel-build.json');actual_build_controls=build_controls(build,ROOT,binary)
    original=list(app.UART_COMMANDS);groups=[]
    for scenario in ([args.scenario] if args.scenario else fixture.SCENARIOS):
        case=output/scenario;case.mkdir(exist_ok=False)
        for name in ('users','app'):
            # Final executables only, no build cache duplication.
            if name=='users':shutil.copytree(output/name,case/name)
            else:
                relative=Path('app/x86_64-unknown-none/release/elara-user-fixture');(case/relative).parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(output/relative,case/relative)
        observed,path=boot(args,app,binary,build,case,scenario,source,original)
        group=dict(scenario=scenario,observation=ref(path),observation_controls=observation_guard(observed,binary,original),
                   wire=wire.verify(observed['run']['stdout'],scenario,observed['backend_events']),
                   wire_controls=wire.controls(observed['run']['stdout'],scenario,observed['backend_events']))
        groups.append(group);require(config.u.snapshot()==source,'source frozen throughout guest scenario')
        print('TCP_DHCP_RECOVERY_GUEST_OK scenario='+scenario+' frames='+str(group['wire']['frames']),flush=True)
    if args.scenario:return
    negative=necessity(args,app,source,original,output)
    value=dict(schema=SCHEMA,status='guest_development_passed',source=source,build=build,build_controls=actual_build_controls,groups=groups,necessity=negative,guest_boots=5,
               original_uart_commands=original,host_network_configuration_changes=0,public_network_connections=0,ipv6_sibling_guest_verified=False)
    save(output/'receipt.json',value);replay(output/'receipt.json')
    print('TCP_DHCP_RECOVERY_GUEST_COMPLETE successful=4 necessary_failure=1 windows_network_changes=0',flush=True)


if __name__=='__main__':main()
