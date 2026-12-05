"""Six real ss boots over private Ethernet; all original Shell lifecycle gates."""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import zlib

sys.dont_write_bytecode = True
import build_cache
import cli_dns_entropy_acceptance as capture
import cli_socket_diagnostic_fixture as fixture
import cli_socket_diagnostic_wire as wire
import cli_vfs_denied_acceptance as vfs
import compiler_memory
import config_ring3_acceptance as config
import dhcp_shell_nss_acceptance as shared
import dhcp_shell_nss_fixed as fixed
import shell_acceptance as shell
import socket_diagnostic_image as image
import tcp_port_profile
import user_http11_ring3_acceptance as original

ROOT = shell.ROOT
SCHEMA = 'elara.cli-socket-diagnostic-guest.v1'
GROUPS = (('allow','intx','max'),('allow','msix','core2duo,+rdseed'),
          ('query-only','intx','max'),('diag-only','intx','max'))
PASS = dict(zip(wire.MODES, ('ring3_shell_ss_ipv4_live_descriptions',
    'ring3_shell_ss_query_without_diagnostic', 'ring3_shell_ss_diagnostic_only_no_socket_or_query')))
require, sha, save = shared.require, shared.sha, shared.save
ref, product = capture.ref, capture.product
WATCHDOG_SECONDS = capture.WATCHDOG_SECONDS
MIB = image.BLOCK


def snapshot():
    import cli_socket_diagnostic_mainline as mainline
    return mainline.snapshot()


def features(mode, irq):
    require(mode in wire.MODES and irq in ('intx','msix'), 'ss-known-features')
    selected = {'allow':'network-diagnostic-probe', 'query-only':'network-diagnostic-query-control',
                'diag-only':'network-diagnostic-only-control'}[mode]
    return [selected]+(['network-msix-probe'] if irq=='msix' else [])


def kernel_command(action,mode,irq):
    """Reconstruct the original locked builder after its shared-cache rewrite."""
    require(action in ('build','clippy'),'ss-known-kernel-action')
    common=['--offline','--locked','--manifest-path',ROOT/'src/user_runtime/baremetal/Cargo.toml',
            '--release','--target','x86_64-unknown-none','--target-dir',build_cache.CACHE_ROOT.resolve()/'kernel',
            '--features',','.join(features(mode,irq))]
    return list(map(str,['cargo',action,*common,*(['--','-D','warnings'] if action=='clippy' else [])]))


def kernel_build_guard(build,mode,irq):
    require(build['features']==features(mode,irq),'ss-exact-feature-roster')
    require(build['build']['exit_code']==build['clippy']['exit_code']==0,'ss-strict-kernel-build-status')
    for action in ('build','clippy'):
        require(build[action]['command']==kernel_command(action,mode,irq),'ss-exact-kernel-command:'+action)


def kernel_command_self_test():
    """Every real group rejects weakening either original Cargo invocation."""
    rejected=[]
    for mode,irq,_ in GROUPS:
        build=dict(features=features(mode,irq),**{action:dict(exit_code=0,command=kernel_command(action,mode,irq))
                   for action in ('build','clippy')})
        kernel_build_guard(build,mode,irq)
        for action,flag in (('build','--locked'),('clippy','-D')):
            changed=copy.deepcopy(build); changed[action]['command'].remove(flag)
            try: kernel_build_guard(changed,mode,irq)
            except AssertionError as error:
                require(str(error)=='ss-exact-kernel-command:'+action,'ss-designated-kernel-command-control')
                rejected.append(dict(mode=mode,irq=irq,action=action,gate=str(error)))
            else: raise AssertionError('accepted weakened kernel command:'+action)
    return rejected


def commands(mode):
    return ['echo NET_SHELL_MEMORY_BEGIN','/bin/compiler_memory','status','echo NET_SHELL_MEMORY_END',
        'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN','/bin/compiler_memory_override','status','echo NET_SHELL_MEMORY_OVERRIDE_END',
        '/bin/net_ss_fixture '+mode,'status']


def vm_command(qemu, kernel, disk, port, cpu):
    require(type(port) is int and 0<port<65536 and cpu in ('max','core2duo,+rdseed'), 'ss-private-vm-parameters')
    app=argparse.Namespace(QEMU=str(qemu))
    command=list(map(str,config.vm_command(app,kernel,disk)))
    command[command.index('-cpu')+1]=cpu
    command[command.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(port)
    return command


def command_guard(command,qemu,kernel,disk,port,cpu):
    require(command==vm_command(qemu,kernel,disk,port,cpu),'ss-exact-private-vm-command')


def expected_passes(mode):
    return [PASS[mode] if p=='ring3_shell_getent_curl_inherited_network' else p
            for p in original.expected_passes(False)]


def kernel_guard(run,mode,irq,cpu,boot):
    require(set(run)==config.RESULT_KEYS and run['exit_code']==33 and run['uart_controls']==[0,1], 'ss-original-kernel-status')
    out=run['stdout']
    require(re.findall(r'^PASS (\S+)',out,re.M)==expected_passes(mode),'ss-original-scenario-roster')
    require('FAIL ' not in out,'ss-no-hidden-kernel-failure')
    require(len(re.findall(r'^ENTROPY_SOURCE source=rdseed quality=hardware-seed supported=true virtualized=true instance=[1-9][0-9]* generation=[1-9][0-9]* object=[1-9][0-9]*$',out,re.M))==1
            and 'NETWORK_STARTUP_REFUSED' not in out,'ss-trusted-cpu-entropy')
    for marker in ('USER_ACCEPTANCE_OK','EXTERNAL_DMA_RECLAIM pages=3','DEVICE_ASYNC_SUBMITTED 2',
                   'CONTEXT_MODE '+('xsave-avx' if cpu=='max' else 'fxsave-sse')):
        require(marker in out,'ss-original-mechanism:'+marker)
    completed=re.findall(r'^DEVICE_ASYNC_COMPLETED 2 irq=([0-9]+)$',out,re.M)
    require(len(completed)==1 and int(completed[0])>0,'ss-original-async-irq')
    require(re.findall(r'^DATA_(CREATED|RETAINED)$',out,re.M)==['RETAINED' if boot=='warm' else 'CREATED'],'ss-original-disk-persistence')
    require(re.findall(r'^SHELL_DIAGNOSTIC_GRANT (.*)$',out,re.M)==[wire.GRANTS[mode]],'ss-original-diagnostic-grant')
    shell.memory_guard(out)


def kernel_controls(run,mode,irq,cpu,boot):
    kernel_guard(run,mode,irq,cpu,boot); cases=[]
    for identity in expected_passes(mode):
        changed=copy.deepcopy(run); changed['stdout']=changed['stdout'].replace('PASS '+identity+'\n','HIDDEN '+identity+'\n',1)
        cases.append(('missing:'+identity,'ss-original-scenario-roster',changed))
    for name,key,value,gate in [('exit','exit_code',0,'ss-original-kernel-status'),
                              ('controls','uart_controls',[0],'ss-original-kernel-status')]:
        changed=copy.deepcopy(run); changed[key]=value; cases.append((name,gate,changed))
    changed=copy.deepcopy(run)
    changed['stdout']=changed['stdout'].replace('source=rdseed quality=hardware-seed supported=true',
                                              'source=rdseed quality=hardware-seed supported=false',1)
    cases.append(('trusted-entropy','ss-trusted-cpu-entropy',changed))
    for marker in ('USER_ACCEPTANCE_OK','EXTERNAL_DMA_RECLAIM pages=3','DEVICE_ASYNC_SUBMITTED 2',
                   'CONTEXT_MODE '+('xsave-avx' if cpu=='max' else 'fxsave-sse')):
        changed=copy.deepcopy(run); changed['stdout']=changed['stdout'].replace(marker,'OMITTED',1)
        cases.append(('missing:'+marker,'ss-original-mechanism:'+marker,changed))
    rejected=[]
    for name,gate,changed in cases:
        require(changed!=run,'ss-effective-kernel-control')
        try: kernel_guard(changed,mode,irq,cpu,boot)
        except AssertionError as error:
            require(str(error)==gate,'ss-designated-kernel-control:'+name); rejected.append(dict(name=name,gate=gate))
        else: raise AssertionError('accepted ss kernel mutation:'+name)
    return rejected+[dict(name='memory:'+name,gate='original-memory') for name in shell.memory_controls(run['stdout'])]


def image_command(zig,output,name,profile):
    sdk=ROOT/'src/user_runtime/sdk'
    common=[sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',sdk/'net/diagnostic/mod.c']
    extra=[] if name=='ss' else [sdk/'net/config/mod.c',sdk/'net/dns/mod.c']
    flags=[] if name=='ss' else profile['compiler_flags']
    source=ROOT/'src/user_runtime/apps'/('net_ss' if name=='ss' else 'net_ss_fixture')/'mod.c'
    return list(map(str,[*compiler_memory.flags(zig),*flags,*common,*extra,source,'-o',output/'users'/name]))


def prepare(app,output):
    disk,block,proof=image.disk(app,output)
    payload=disk.read_bytes(); archive=output/'diagnostic-archive.tar'; archive.write_bytes(payload[MIB:2*MIB])
    initial=output/'initial.raw.zlib'; initial.write_bytes(zlib.compress(payload,9))
    require(zlib.decompress(initial.read_bytes())==payload,'ss-initial-full-disk-roundtrip')
    return dict(disk=disk.relative_to(ROOT).as_posix(),archive=ref(archive),initial=ref(initial),
                initial_state=vfs.disk_state(disk),proof=proof,fixture_hex=bytes(block).hex())


def nss_archive_guard(data):
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as handle:
        for name,payload in shell.FIXED_NSS.items():
            member=handle.getmember(name)
            require(member.mode==0o444 and handle.extractfile(member).read()==payload,
                    'ss-original-nss-configuration:'+name)


def nss_archive_self_test():
    def archive(changed=None,field=None):
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as handle:
            for name,payload in shell.FIXED_NSS.items():
                if name==changed and field=='content': payload+=b'INVALID'
                member=tarfile.TarInfo(name); member.size=len(payload)
                member.mode=0 if name==changed and field=='mode' else 0o444
                handle.addfile(member,io.BytesIO(payload))
        return stream.getvalue()
    nss_archive_guard(archive()); rejected=[]
    for name in shell.FIXED_NSS:
        for field in ('content','mode'):
            try: nss_archive_guard(archive(name,field))
            except AssertionError as error:
                require(str(error)=='ss-original-nss-configuration:'+name,'ss-designated-nss-control')
                rejected.append(dict(name=name,field=field,gate=str(error)))
            else: raise AssertionError('accepted ss original NSS mutation:'+name+':'+field)
    return rejected


def volume_guard(group):
    volume=group['volume']; archive=product(volume['archive']).read_bytes()
    payload=zlib.decompress(product(volume['initial']).read_bytes()); proof=volume['proof']
    require(len(payload)==proof['disk_bytes'] and payload[MIB:2*MIB]==archive,'ss-initial-disk-and-archive')
    rows,boundary=image.inspect_archive(archive)
    nss_archive_guard(archive)
    require(len(rows)==31 and rows==proof['members'] and rows[:29]==proof['original_members']
            and proof['original_count']==29 and proof['count']==31,'ss-original29-plus-two')
    require(proof['archive_bytes']<=MIB and hashlib.sha256(archive[:proof['archive_bytes']]).hexdigest()==proof['archive_sha256']
            and hashlib.sha256(archive).hexdigest()==proof['boot_window_sha256'],'ss-archive-proof')
    prefix=proof['original_prefix_bytes']
    require(prefix==sum(512+((r['bytes']+511)//512)*512 for r in rows[:29])
            and hashlib.sha256(archive[:prefix]).hexdigest()==proof['original_prefix_sha256'],'ss-original-prefix-bytes')
    require(hashlib.sha256(payload[:MIB]).hexdigest()==proof['prefix_sha256']
            and hashlib.sha256(payload[2*MIB:]).hexdigest()==proof['suffix_sha256']
            and hashlib.sha256(payload[-512:]).hexdigest()==proof['fixture_sha256']
            and payload[-512:].hex()==volume['fixture_hex'],'ss-unchanged-nonarchive-disk')
    initial_state=dict(bytes=len(payload),sha256=hashlib.sha256(payload).hexdigest(),
        archive_sha256=hashlib.sha256(archive).hexdigest(),tail_sha256=hashlib.sha256(payload[-512:]).hexdigest())
    require(volume['initial_state']==initial_state,'ss-full-initial-disk-state')
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:') as handle:
        members=dict(fixed.IMAGES,**{name:(member,) for name,member in image.EXTRAS})
        for name,paths in members.items():
            for member in paths:
                require(handle.getmember(member).mode==0o111 and handle.extractfile(member).read()==product(group['apps'][name]['artifact']).read_bytes(),'ss-real-executable-member:'+name)
    return payload


def identity(value,group,before,boot):
    return dict(mode=group['mode'],irq=group['irq'],cpu=group['cpu'],boot=boot,
        source_sha256=value['source']['sha256'],kernel_sha256=group['build']['artifact']['sha256'],
        archive_sha256=group['volume']['archive']['sha256'],disk_before=before,watchdog_seconds=WATCHDOG_SECONDS)


def failed_capture_result(error,code):
    """Keep the actual complete result constructed before the capture rejects it."""
    trace=error.__traceback__; found=[]
    while trace is not None:
        frame=trace.tb_frame; candidate=frame.f_locals.get('result')
        if frame.f_code is code and isinstance(candidate,dict) and set(candidate)==config.RESULT_KEYS:
            require(isinstance(candidate['stdout'],str),'ss-failed-capture-stdout')
            found.append(copy.deepcopy(candidate))
        trace=trace.tb_next
    require(len(found)<=1,'ss-unique-failed-capture-frame')
    return found[0] if found else None


def failure_capture_self_test():
    """A rejected exit retains all raw fields and still raises the same error."""
    expected=dict(command=['modeled-only'],exit_code=35,seconds=0.0,stdout='FAIL designated\n',uart_commands=[],uart_controls=[])
    def rejecting():
        result=copy.deepcopy(expected)
        raise AssertionError('ss-modeled-designated-capture-rejection')
    try: rejecting()
    except AssertionError as error:
        require(str(error)=='ss-modeled-designated-capture-rejection'
                and failed_capture_result(error,rejecting.__code__)==expected
                and failed_capture_result(error,failure_capture_self_test.__code__) is None,'ss-failed-capture-self-test')
        return dict(status='passed',actual_exit=35,complete_result=True,exception_preserved=True,guest_boots=0)
    raise AssertionError('ss-rejected-capture-self-test-did-not-raise')


def run_boot(args,app,kernel,value,group,boot):
    disk=ROOT/group['volume']['disk']; before=vfs.disk_state(disk)
    expected=group['boots'][-1]['disk_after'] if boot=='warm' else group['volume']['initial_state']
    require(before==expected,'ss-actual-same-disk-chain')
    label=group['mode']+'-'+group['irq']+'-'+boot; ident=identity(value,group,before,boot)
    raw_path=args.output_dir/(label+'-raw.json'); app.UART_COMMANDS=commands(group['mode'])+value['original_uart_commands']
    server=fixture.Server()
    try:
        with server:
            command=vm_command(args.qemu,kernel,disk,server.port,group['cpu'])
            command_guard(command,args.qemu,kernel,disk,server.port,group['cpu'])
            previous_capture=app.capture_vm
            def preserving_capture(command,expected,on_line=None):
                try: return previous_capture(command,expected,on_line)
                except BaseException as error:
                    actual=failed_capture_result(error,capture.capture_vm.__code__)
                    if actual is not None:
                        save(args.output_dir/(label+'-failed-complete-result.json'),dict(identity=ident,result=actual,
                            exception=dict(type=type(error).__name__,message=str(error))))
                    raise
            app.capture_vm=preserving_capture
            try: result=config.capture(app,command,raw_path,ident)
            finally: app.capture_vm=previous_capture
    except BaseException as error:
        save(args.output_dir/(label+'-failed-backend.json'),dict(identity=ident,backend_events=copy.deepcopy(server.events),
            http_rows=copy.deepcopy(server.rows),fixture_errors=list(server.errors),peer_closed=server.peer_closed,
            status='capture_raised',listener_closed=True,thread_stopped=not server.thread.is_alive(),
            complete_guest_acceptance=False,exception=dict(type=type(error).__name__,message=str(error))))
        raise
    after=vfs.disk_state(disk); payload=disk.read_bytes()
    compressed=args.output_dir/(label+'-after.raw.zlib'); compressed.write_bytes(zlib.compress(payload,9))
    require(zlib.decompress(compressed.read_bytes())==payload,'ss-full-postboot-disk-roundtrip')
    record=dict(schema=SCHEMA+'.observation',identity=ident,run=result,disk_before=before,disk_after=after,
        disk_snapshot=ref(compressed),raw_observation=ref(raw_path),port=server.port,backend_events=server.events,
        http_rows=server.rows,fixture_errors=server.errors,peer_closed=server.peer_closed,
        host_network_configuration_changes=False,public_network_connections=0)
    path=args.output_dir/(label+'.json'); save(path,record)
    require(not server.errors,'ss-private-fixture-errors:'+repr(server.errors))
    kernel_guard(result,group['mode'],group['irq'],group['cpu'],boot)
    item=dict(boot=boot,observation=ref(path),disk_before=before,disk_after=after,
        wire=wire.verify(result['stdout'],server.events,server.rows,group['mode']),
        wire_controls=wire.controls(result['stdout'],server.events,server.rows,group['mode']),
        raw_controls=config.observation_controls(json.loads(raw_path.read_text('utf-8')),result,ident),
        kernel_controls=kernel_controls(result,group['mode'],group['irq'],group['cpu'],boot))
    require(snapshot()==value['source'],'ss-same-source-through-boot')
    print('CLI_SOCKET_DIAGNOSTIC_BOOT_OK mode='+group['mode']+' irq='+group['irq']+' boot='+boot+' exit=33',flush=True)
    return item


def provenance_guard(value):
    require(value['original_uart_commands']==list(config.u.users(None,None).UART_COMMANDS),
            'ss-original-uart-authority')
    require(value['execution_root']==str(ROOT.resolve()),'ss-original-execution-root')
    require(value['build_cache']==str(build_cache.checked_cache(build_cache.CACHE_ROOT)),
            'ss-original-build-cache')
    require(value['cache_environment']==shared.cache_environment(build_cache.CACHE_ROOT),
            'ss-original-cache-environment')


def provenance_self_test():
    value=dict(original_uart_commands=list(config.u.users(None,None).UART_COMMANDS),
               execution_root=str(ROOT.resolve()),
               build_cache=str(build_cache.checked_cache(build_cache.CACHE_ROOT)),
               cache_environment=shared.cache_environment(build_cache.CACHE_ROOT))
    provenance_guard(value); rejected=[]
    for key,bad,gate in [('original_uart_commands',[],'ss-original-uart-authority'),
                         ('execution_root','invalid-root','ss-original-execution-root'),
                         ('build_cache','invalid-cache','ss-original-build-cache'),
                         ('cache_environment',{},'ss-original-cache-environment')]:
        changed=copy.deepcopy(value); changed[key]=bad
        require(changed!=value,'ss-effective-provenance-control:'+key)
        try: provenance_guard(changed)
        except AssertionError as error:
            require(str(error)==gate,'ss-designated-provenance-control:'+key)
            rejected.append(dict(name=key,gate=gate))
        else: raise AssertionError('accepted ss provenance mutation:'+key)
    return rejected


def preflight(value):
    """Cheap structural gates precede ZIP, disk products and wire replay."""
    require(value['schema']==SCHEMA and value['status']=='development_guest_passed','ss-guest-schema-status')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections']==0,'ss-host-boundary')
    require(value['guest_boots']==6 and [(g['mode'],g['irq'],g['cpu']) for g in value['groups']]==list(GROUPS),'ss-six-boot-roster')
    require(value['watchdog_seconds']==WATCHDOG_SECONDS and value['fixture_controls']==fixture.controls(),'ss-fixture-watchdog-contract')
    provenance_guard(value)
    for group in value['groups']:
        mode,irq,cpu=group['mode'],group['irq'],group['cpu']
        kernel_build_guard(group['build'],mode,irq)
        require([b['boot'] for b in group['boots']]==(['cold','warm'] if mode=='allow' else ['cold']),'ss-cold-warm-roster')
        require(group['tcp_profile']==tcp_port_profile.profile(),'ss-trusted-tcp-profile')
        require(set(group['diagnostic_builds'])=={'ss','net_ss_fixture'} and set(group['apps'])==set(fixed.IMAGES)|{'ss','net_ss_fixture'},'ss-real-image-roster')
        output=ROOT/group['volume']['disk']; output=output.parent
        for name,built in group['diagnostic_builds'].items():
            require(built['exit_code']==0 and built['command']==image_command(value['zig'],output,name,group['tcp_profile']),'ss-exact-image-build-command')


def group_guard(value,group):
    provenance_guard(value)
    mode,irq,cpu=group['mode'],group['irq'],group['cpu']; build=group['build']
    kernel_build_guard(build,mode,irq)
    kernel=shared.artifact(build['artifact']['path'])
    require(build['source']==value['source'] and sha(kernel)==build['artifact']['sha256'],'ss-frozen-kernel-source-artifact')
    require(config.sockets.entry_layout(product(group['kernel_elf']))==group['entry_layout'],'ss-original-kernel-entry-layout')
    for name,item in group['apps'].items():
        data=product(item['artifact']).read_bytes()
        require(config.elf.elf_audit(data)==item['audit'] and len(data)<=16*1024,'ss-original-elf-gate:'+name)
    require(set(group['http_profiles'])==set(shared.HTTP_IMAGES),'ss-original-http-profile-roster')
    for name,reader in shared.HTTP_IMAGES.items():
        profile=group['http_profiles'][name]
        require(profile['profile']==reader() and profile['image_sha256']==group['apps'][name]['artifact']['sha256']
                and profile['build']['exit_code']==0
                and profile['build']['command']==shared.http_command(value['zig'],ROOT,
                    product(group['apps'][name]['artifact']),profile['profile'],name=='net_http_dhcp'),
                'ss-original-http-profile:'+name)
    capture.dhcp_metadata_guard(value,group)
    volume_guard(group)
    before=group['volume']['initial_state']; disk=ROOT/group['volume']['disk']
    for boot in group['boots']:
        record=json.loads(product(boot['observation']).read_text('utf-8'))
        require(record['schema']==SCHEMA+'.observation' and record['host_network_configuration_changes'] is False
                and record['public_network_connections']==0 and not record['fixture_errors'],'ss-observation-host-scope')
        require(record['disk_before']==boot['disk_before']==before and record['disk_after']==boot['disk_after'],'ss-observed-disk-chain')
        ident=identity(value,group,before,boot['boot']); require(record['identity']==ident,'ss-observation-build-identity')
        raw_value=json.loads(product(record['raw_observation']).read_text('utf-8')); run=record['run']
        config.observation_guard(raw_value,run,ident)
        command_guard(raw_value['requested_command'],value['qemu'],kernel,disk,record['port'],cpu)
        require(run['uart_commands']==commands(mode)+value['original_uart_commands'],'ss-complete-original-uart-roster')
        kernel_guard(run,mode,irq,cpu,boot['boot'])
        require(boot['wire']==wire.verify(run['stdout'],record['backend_events'],record['http_rows'],mode)
                and boot['wire_controls']==wire.controls(run['stdout'],record['backend_events'],record['http_rows'],mode),'ss-independent-wire-replay')
        require(boot['raw_controls']==config.observation_controls(raw_value,run,ident)
                and boot['kernel_controls']==kernel_controls(run,mode,irq,cpu,boot['boot']),'ss-raw-kernel-counterexamples')
        payload=zlib.decompress(product(record['disk_snapshot']).read_bytes())
        state=dict(bytes=len(payload),sha256=hashlib.sha256(payload).hexdigest(),archive_sha256=hashlib.sha256(payload[MIB:2*MIB]).hexdigest(),tail_sha256=hashlib.sha256(payload[-512:]).hexdigest())
        require(state==record['disk_after'] and payload[MIB:2*MIB]==product(group['volume']['archive']).read_bytes()
                and payload[-512:].hex()==group['volume']['fixture_hex'],'ss-full-disk-reimport-after-boot')
        before=record['disk_after']
    require(vfs.disk_state(disk)==before,'ss-live-final-disk-matches-evidence')


def validate(value):
    preflight(value)
    require(value['source']==snapshot(),'ss-current-source')
    for group in value['groups']: group_guard(value,group)


def run(output,*,zig=None,qemu=None,cache_root=build_cache.CACHE_ROOT,development_allow=False):
    output=Path(output).resolve(); require(output.is_relative_to((ROOT/'target').resolve()) and not output.exists(),'ss-fresh-guest-output')
    platform=ROOT/'target/platform-tools'
    args=argparse.Namespace(output_dir=output,zig=Path(zig) if zig else platform/'zig-x86_64-windows-0.14.1/zig.exe',
        qemu=Path(qemu) if qemu else platform/'qemu-20260811/qemu-system-x86_64.exe')
    args.zig,args.qemu=args.zig.resolve(),args.qemu.resolve()
    require(args.zig.is_file() and args.qemu.is_file(),'ss-existing-compiler-qemu')
    cache=build_cache.checked_cache(cache_root); environment=shared.configure_build_cache(cache)
    output.mkdir(parents=True)
    value=dict(schema=SCHEMA,status='building',source=snapshot(),guest_boots=0,groups=[],execution_root=str(ROOT.resolve()),
        build_cache=str(cache),cache_environment=environment,qemu=str(args.qemu),zig=str(args.zig),watchdog_seconds=WATCHDOG_SECONDS,
        fixture_controls=fixture.controls(),host_network_configuration_changes=False,public_network_connections=0)
    for mode,irq,cpu in (GROUPS[:1] if development_allow else GROUPS):
        app=image.users(args,cache_root=cache); app.snapshot=snapshot
        app.capture_vm=lambda command,expected,on_line=None: capture.capture_vm(app,command,expected,on_line)
        if 'original_uart_commands' not in value: value['original_uart_commands']=list(app.UART_COMMANDS)
        require(value['original_uart_commands']==list(app.UART_COMMANDS),'ss-original-uart-roster-stable')
        groupdir=output/(mode+'-'+irq); groupdir.mkdir()
        kernel=app.build_kernel(output=groupdir,features=features(mode,irq))
        apps={}
        for name in (*fixed.IMAGES,'ss','net_ss_fixture'):
            path=groupdir/'users'/name
            apps[name]=dict(artifact=ref(path),audit=config.elf.elf_audit(path.read_bytes()))
        elf=groupdir/'kernel/x86_64-unknown-none/release/elara-user-kernel'
        group=dict(mode=mode,irq=irq,cpu=cpu,build=json.loads((groupdir/'kernel-build.json').read_text('utf-8')),
            kernel_elf=ref(elf),entry_layout=config.sockets.entry_layout(elf),apps=apps,
            diagnostic_builds=app.DIAGNOSTIC_BUILDS,tcp_profile=app.DIAGNOSTIC_TCP_PROFILE,
            http_profiles=shared.http_profiles(app,groupdir),
            dhcp_comment_metadata=copy.deepcopy(app.NET_CLI_IMAGES['net_cli_dhcp']['comment_metadata']),
            dhcp_link_objects=[ref(groupdir/'users'/('net-cli-dhcp-'+str(index)+'.o'))
                for index,_ in enumerate(compiler_memory.dhcp_cli_sources(ROOT))],
            volume=prepare(app,groupdir),boots=[])
        value['groups'].append(group)
        for boot in (('cold',) if development_allow else ('cold','warm') if mode=='allow' else ('cold',)):
            group['boots'].append(run_boot(args,app,kernel,value,group,boot)); value['guest_boots']+=1
            save(output/f'progress-{mode}-{irq}-{boot}.json',value)
    if development_allow:
        value['status']='development_probe_passed'
        require(value['guest_boots']==1 and snapshot()==value['source'],'ss-development-one-boot-only')
        group_guard(value,value['groups'][0]); save(output/'development.json',value)
    else:
        value['status']='development_guest_passed'; validate(value); save(output/'guest.json',value)
    print('CLI_SOCKET_DIAGNOSTIC_GUEST_OK boots='+str(value['guest_boots'])+' development='+str(development_allow)+' host_changes=0 public_connections=0',flush=True)
    return value


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir',type=Path)
    parser.add_argument('--verify',type=Path)
    parser.add_argument('--zig',type=Path); parser.add_argument('--qemu',type=Path)
    parser.add_argument('--development-allow',action='store_true')
    args=parser.parse_args()
    if args.verify:
        validate(json.loads(args.verify.read_text('utf-8'))); print('CLI_SOCKET_DIAGNOSTIC_GUEST_RECEIPT_OK boots=6',flush=True)
    else:
        require(args.output_dir is not None,'ss-explicit-guest-output'); run(args.output_dir,zig=args.zig,qemu=args.qemu,development_allow=args.development_allow)


if __name__=='__main__': main()
