"""Actual Echo RX ownership over four cold/warm private Ethernet guests."""
from __future__ import annotations
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import zlib

sys.dont_write_bytecode=True
import build_cache
import cli_dns_entropy_acceptance as capture
import cli_socket_diagnostic_acceptance as retained
import cli_vfs_denied_acceptance as vfs
import compiler_memory
import config_ring3_acceptance as config
import dhcp_shell_nss_acceptance as shared
import dhcp_shell_nss_fixed as fixed
import echo6_rx_fixture as fixture
import echo6_rx_wire as wire
import shell_acceptance as shell
import socket_diagnostic_image as archive
import user_http11_ring3_acceptance as original

ROOT=shell.ROOT
SCHEMA='elara.echo6-reader-rx-guest.v1'
GROUPS=(('intx','max'),('msix','core2duo,+rdseed'))
PASS='ring3_echo6_rx_actual_reader_wait_inheritance_and_control'
MIB=1024*1024
WATCHDOG_SECONDS=capture.WATCHDOG_SECONDS
require,save=shared.require,shared.save
ref,product=capture.ref,capture.product


def sha(data): return hashlib.sha256(data).hexdigest()


def snapshot():
    import echo6_rx_mainline as mainline
    return mainline.snapshot()


def fixture_controls():
    """Exercise only pure constructor negatives; never open a socket."""
    import struct
    body = bytearray(bytes((128, 0, 0, 0))
        + struct.pack('!HH', 127, 101) + b'E6X1' + bytes((1, 0, 0, 0))
        + (41).to_bytes(8, 'little') * 2 + bytes(range(0x98, 0xa0)))
    body[2:4] = fixture.checksum(fixture.pseudo(
        fixture.LOCAL, fixture.TARGET, body)).to_bytes(2, 'big')
    request = fixture.PEER + fixture.MAC + bytes.fromhex('86dd') + (
        struct.pack('!IHBB16s16s', 0x60000000, len(body), 58, 64,
                    fixture.LOCAL, fixture.TARGET)) + body
    return fixture.controls(request)


def integrated():
    """Target candidates may be imported but cannot build or boot."""
    require(Path(__file__).resolve() ==
        ROOT / 'tools/network/echo6_rx_guest.py',
        'echo6-target-guest-cannot-execute')


def features(irq):
    require(irq in ('intx','msix'),'echo6-known-irq')
    return ['network-echo6-rx-probe']+(['network-msix-probe'] if irq=='msix' else [])


def image_command(zig,output,root=ROOT):
    sdk=root/'src/user_runtime/sdk'
    return list(map(str,[*compiler_memory.flags(zig),sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',
        root/'src/user_runtime/apps/net_echo6_rx/mod.c','-o',output/'users/net_echo6_rx']))


def users(args,cache_root=build_cache.CACHE_ROOT):
    app=build_cache.wrap_guest_capture(shell.users(args.qemu,args.zig),build_cache.checked_cache(cache_root))
    previous=app.build_users
    def build_users(root,output):
        previous(root,output)
        result=app.capture(image_command(args.zig,output,root))
        require(result['exit_code']==0,'echo6-real-strict-ring3-build')
        data=(output/'users/net_echo6_rx').read_bytes()
        config.elf.elf_audit(data); require(len(data)<=16*1024,'echo6-original-16k-image-bound')
        app.ECHO6_RX_BUILD=result
    app.build_users=build_users
    return app


def extend(volume, data):
    """Append one executable to the actual bounded original archive."""
    before, boundary = archive.inspect_archive(volume)
    count = len(before)
    require(0 < count < 32 and not any(
        row['name'] == 'bin/net_echo6_rx' for row in before),
        'echo6-actual-original-member-capacity')
    require(0 < len(data) <= 16 * 1024, 'echo6-original-16k-image-bound')
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w',
                      format=tarfile.USTAR_FORMAT) as handle:
        member = tarfile.TarInfo('bin/net_echo6_rx')
        member.size, member.mode, member.mtime = len(data), 0o111, 0
        handle.addfile(member, io.BytesIO(data))
    extended = volume[:boundary] + stream.getvalue()
    after, _ = archive.inspect_archive(extended)
    require(len(extended) <= MIB and len(after) == count + 1
        and len(after) <= 32 and after[:count] == before
        and after[-1]['name'] == 'bin/net_echo6_rx'
        and extended[:boundary] == volume[:boundary],
        'echo6-one-app-original-prefix-and-capacity')
    return extended, dict(original_members=before, members=after,
        original_prefix_bytes=boundary,
        original_prefix_sha256=sha(volume[:boundary]),
        original_member_count=count, member_count=count + 1,
        archive_bytes=len(extended), archive_sha256=sha(extended))


def prepare(app,output):
    disk,block=shell.disk(app,output)
    before=disk.read_bytes(); window,proof=extend(before[MIB:2*MIB],(output/'users/net_echo6_rx').read_bytes())
    window+=bytes(MIB-len(window))
    with disk.open('r+b') as handle:
        handle.seek(MIB); require(handle.write(window)==MIB,'echo6-whole-original-archive-window'); handle.flush(); os.fsync(handle.fileno())
    payload=disk.read_bytes()
    require(payload==before[:MIB]+window+before[2*MIB:] and payload[-512:]==bytes(block),'echo6-roundtrip-unchanged-outside-archive')
    archive_path=output/'echo6-archive.tar'; archive_path.write_bytes(window)
    initial=output/'initial.raw.zlib'; initial.write_bytes(zlib.compress(payload,9))
    require(zlib.decompress(initial.read_bytes())==payload,'echo6-initial-disk-roundtrip')
    proof.update(disk_bytes=len(payload),prefix_sha256=sha(payload[:MIB]),suffix_sha256=sha(payload[2*MIB:]),
        boot_window_sha256=sha(window),fixture_sha256=sha(bytes(block)))
    return dict(disk=disk.relative_to(ROOT).as_posix(),archive=ref(archive_path),initial=ref(initial),proof=proof,
        initial_state=vfs.disk_state(disk),fixture_hex=bytes(block).hex())


def volume_guard(group):
    volume=group['volume']; window=product(volume['archive']).read_bytes(); proof=volume['proof']
    payload=zlib.decompress(product(volume['initial']).read_bytes())
    rows,_=archive.inspect_archive(window); count=proof['original_member_count']; retained.nss_archive_guard(window)
    require(len(window)==MIB and 0<count<32 and len(rows)==count+1==proof['member_count']<=32 and rows==proof['members'] and rows[:count]==proof['original_members']
            and rows[-1]['name']=='bin/net_echo6_rx','echo6-exact-dynamic-member-roster')
    prefix=proof['original_prefix_bytes']
    require(prefix==sum(512+((row['bytes']+511)//512)*512 for row in rows[:count])
            and sha(window[:prefix])==proof['original_prefix_sha256'],'echo6-all-original-members-verbatim-prefix')
    require(len(payload)==proof['disk_bytes'] and payload[MIB:2*MIB]==window and sha(window)==proof['boot_window_sha256']
            and sha(window[:proof['archive_bytes']])==proof['archive_sha256'] and sha(payload[:MIB])==proof['prefix_sha256']
            and sha(payload[2*MIB:])==proof['suffix_sha256'] and sha(payload[-512:])==proof['fixture_sha256']
            and payload[-512:].hex()==volume['fixture_hex'],'echo6-full-original-disk-proof')
    state=dict(bytes=len(payload),sha256=sha(payload),archive_sha256=sha(window),tail_sha256=sha(payload[-512:]))
    require(state==volume['initial_state'],'echo6-initial-full-disk-state')
    with tarfile.open(fileobj=io.BytesIO(window),mode='r:') as handle:
        for name,paths in dict(fixed.IMAGES,net_echo6_rx=('bin/net_echo6_rx',)).items():
            for member in paths:
                require(handle.getmember(member).mode==0o111 and handle.extractfile(member).read()==product(group['apps'][name]['artifact']).read_bytes(),'echo6-exact-executed-elf:'+name)
    return payload


def commands():
    return ['echo NET_SHELL_MEMORY_BEGIN','/bin/compiler_memory','status','echo NET_SHELL_MEMORY_END',
        'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN','/bin/compiler_memory_override','status','echo NET_SHELL_MEMORY_OVERRIDE_END',
        'echo ECHO6_RX_COMMAND_BEGIN','/bin/net_echo6_rx','status','echo ECHO6_RX_COMMAND_END']


def resource_profile():
    """Return detached metadata; 21 MiB remains subject to real guest gates."""
    return dict(schema='elara.echo6-scoped-resource-profile.v1',
        name='echo6-21MiB-two-numa-r1', memory='21M',
        numa_memory=['10752K', '10752K'], predecessor_memory='20M',
        changed_fields=['-m', 'mem0.size', 'mem1.size'],
        retained_gates='all-original-pressure-oom-wire-cpu-backend-kernel-disk',
        predecessor_status='failed-pressure-evidence-retained',
        guest_acceptance_required=True)


def resource_profile_guard(value):
    require(value.get('resource_profile') == resource_profile(),
            'echo6-exact-declared-resource-profile')


def resource_command(command, *, restore_original=False):
    """Change exactly three resource values, requiring one exact source profile."""
    require(isinstance(command, (list, tuple)) and bool(command)
            and all(isinstance(arg, str) for arg in command),
            'echo6-resource-command-string-vector')
    before = list(command)
    require(before.count('-m') == 1 and before.count('-object') == 2,
            'echo6-resource-exact-memory-option-roster')
    memory = before.index('-m') + 1
    nodes = [i + 1 for i, arg in enumerate(before) if arg == '-object']
    require(memory < len(before) and all(i < len(before) for i in nodes),
            'echo6-resource-complete-memory-options')
    old = ['20M', 'memory-backend-ram,id=mem0,size=10M',
           'memory-backend-ram,id=mem1,size=10M']
    new = ['21M', 'memory-backend-ram,id=mem0,size=10752K',
           'memory-backend-ram,id=mem1,size=10752K']
    source, target = (new, old) if restore_original else (old, new)
    positions = [memory, *nodes]
    require([before[i] for i in positions] == source,
            'echo6-resource-exact-source-profile')
    result = list(before)
    for i, value in zip(positions, target):
        result[i] = value
    require([i for i, pair in enumerate(zip(before, result))
             if pair[0] != pair[1]] == positions,
            'echo6-resource-only-three-fields-changed')
    return result


def resource_command_guard(actual, original):
    require(actual == resource_command(original),
            'echo6-resource-complete-command-preserved')


def vm_command(qemu, kernel, disk, port, cpu):
    original = list(map(str, retained.vm_command(qemu, kernel, disk, port, cpu)))
    command = resource_command(original)
    resource_command_guard(command, original)
    return command


def kernel_command(action,irq):
    common=['--offline','--locked','--manifest-path',ROOT/'src/user_runtime/baremetal/Cargo.toml','--release',
        '--target','x86_64-unknown-none','--target-dir',build_cache.CACHE_ROOT.resolve()/'kernel','--features',','.join(features(irq))]
    return list(map(str,['cargo',action,*common,*(['--','-D','warnings'] if action=='clippy' else [])]))


def kernel_build_guard(build,irq):
    require(build['features']==features(irq) and build['build']['exit_code']==build['clippy']['exit_code']==0,'echo6-strict-kernel-build')
    for action in ('build','clippy'):
        require(build[action]['command']==kernel_command(action,irq),'echo6-exact-kernel-command:'+action)


def expected_passes():
    return [PASS if name=='ring3_shell_getent_curl_inherited_network' else name for name in original.expected_passes(False)]


def kernel_guard(run,irq,cpu,boot):
    require(set(run)==config.RESULT_KEYS and run['exit_code']==33 and run['uart_controls']==[0,1],'echo6-original-kernel-status')
    out=run['stdout']
    require(re.findall(r'^PASS (\S+)',out,re.M)==expected_passes() and 'FAIL ' not in out,'echo6-original-scenario-roster')
    require(len(re.findall(r'^ENTROPY_SOURCE source=rdseed quality=hardware-seed supported=true virtualized=true instance=[1-9][0-9]* generation=[1-9][0-9]* object=[1-9][0-9]*$',out,re.M))==1
        and 'NETWORK_STARTUP_REFUSED' not in out,'echo6-trusted-cpu-entropy')
    for marker in ('USER_ACCEPTANCE_OK','EXTERNAL_DMA_RECLAIM pages=3','DEVICE_ASYNC_SUBMITTED 2',
        'CONTEXT_MODE '+('xsave-avx' if cpu=='max' else 'fxsave-sse')):
        require(marker in out,'echo6-original-mechanism:'+marker)
    irq_rows=re.findall(r'^DEVICE_ASYNC_COMPLETED 2 irq=([0-9]+)$',out,re.M)
    require(len(irq_rows)==1 and int(irq_rows[0])>0,'echo6-original-async-irq')
    require(re.findall(r'^DATA_(CREATED|RETAINED)$',out,re.M)==['RETAINED' if boot=='warm' else 'CREATED'],'echo6-original-disk-persistence')
    require(re.findall(r'^SHELL_NETWORK_GRANT (.*)$',out,re.M)==['explicit_udp53_tcp80 inherited=true'],'echo6-original-policy-grant')
    shell.memory_guard(out)
    interval=out.split('ECHO6_RX_COMMAND_BEGIN\n',1)[1].split('ECHO6_RX_COMMAND_END\n',1)[0]
    require(re.findall(r'^[0-9]+$',interval,re.M)==['0'],'echo6-real-ring3-app-zero-status')


def kernel_controls(run,irq,cpu,boot):
    kernel_guard(run,irq,cpu,boot); rejected=[]
    for identity in expected_passes():
        changed=copy.deepcopy(run); changed['stdout']=changed['stdout'].replace('PASS '+identity+'\n','HIDDEN '+identity+'\n',1)
        try: kernel_guard(changed,irq,cpu,boot)
        except AssertionError as error:
            require(str(error)=='echo6-original-scenario-roster','echo6-designated-original-scenario-control'); rejected.append(identity)
        else: raise AssertionError('echo6-accepted-kernel-control:'+identity)
    return rejected+[dict(name=name,gate='original-memory') for name in shell.memory_controls(run['stdout'])]


def identity(value,group,before,boot):
    return dict(irq=group['irq'],cpu=group['cpu'],boot=boot,source_sha256=value['source']['sha256'],
        kernel_sha256=group['build']['artifact']['sha256'],archive_sha256=group['volume']['archive']['sha256'],
        disk_before=before,watchdog_seconds=WATCHDOG_SECONDS,resource_profile=resource_profile())


def run_boot(args,app,kernel,value,group,boot):
    disk=ROOT/group['volume']['disk']; before=vfs.disk_state(disk)
    require(before==(group['boots'][-1]['disk_after'] if boot=='warm' else group['volume']['initial_state']),'echo6-actual-disk-chain')
    label=group['irq']+'-'+boot; ident=identity(value,group,before,boot)
    raw_path=args.output_dir/(label+'-raw.json'); app.UART_COMMANDS=commands()+value['original_uart_commands']
    server=fixture.Fixture()
    try:
        with server:
            command=vm_command(args.qemu,kernel,disk,server.port,group['cpu'])
            previous=app.capture_vm
            def preserving(command,expected,on_line=None):
                def lines(line):
                    server.on_line(line)
                    if on_line is not None: on_line(line)
                try: return previous(command,expected,lines)
                except BaseException as error:
                    result=retained.failed_capture_result(error,capture.capture_vm.__code__)
                    if result is not None: save(args.output_dir/(label+'-failed-complete-result.json'),dict(identity=ident,result=result,exception=dict(type=type(error).__name__,message=str(error))))
                    raise
            app.capture_vm=preserving
            try: result=config.capture(app,command,raw_path,ident)
            finally: app.capture_vm=previous
    except BaseException as error:
        save(args.output_dir/(label+'-failed-backend.json'),dict(identity=ident,backend_events=server.events,
            fixture_errors=server.errors,peer_closed=server.peer_closed,complete_guest_acceptance=False,
            exception=dict(type=type(error).__name__,message=str(error))))
        raise
    after=vfs.disk_state(disk); payload=disk.read_bytes()
    compressed=args.output_dir/(label+'-after.raw.zlib'); compressed.write_bytes(zlib.compress(payload,9))
    require(zlib.decompress(compressed.read_bytes())==payload,'echo6-postboot-disk-roundtrip')
    record=dict(schema=SCHEMA+'.observation',identity=ident,run=result,disk_before=before,disk_after=after,
        disk_snapshot=ref(compressed),raw_observation=ref(raw_path),port=server.port,backend_events=server.events,
        fixture_errors=server.errors,peer_closed=server.peer_closed,signals=server.signals,
        host_network_configuration_changes=False,public_network_connections=0)
    path=args.output_dir/(label+'.json'); save(path,record)
    require(not server.errors,'echo6-private-fixture-errors:'+repr(server.errors))
    kernel_guard(result,group['irq'],group['cpu'],boot)
    item=dict(boot=boot,observation=ref(path),disk_before=before,disk_after=after,wire=wire.verify(result['stdout'],server.events),
        wire_controls=wire.controls(result['stdout'],server.events),raw_controls=config.observation_controls(json.loads(raw_path.read_text('utf-8')),result,ident),
        kernel_controls=kernel_controls(result,group['irq'],group['cpu'],boot))
    require(snapshot()==value['source'],'echo6-same-source-through-boot')
    print('ECHO6_RX_BOOT_OK irq='+group['irq']+' boot='+boot+' exit=33',flush=True)
    return item


def provenance_guard(value):
    resource_profile_guard(value)
    require(value['original_uart_commands']==list(config.u.users(None,None).UART_COMMANDS),'echo6-original-uart-authority')
    require(value['execution_root']==str(ROOT.resolve()) and value['build_cache']==str(build_cache.checked_cache(build_cache.CACHE_ROOT))
            and value['cache_environment']==shared.cache_environment(build_cache.CACHE_ROOT),'echo6-original-root-cache-environment')
    platform=ROOT/'target/platform-tools'
    for key,relative in [('zig','zig-x86_64-windows-0.14.1/zig.exe'),
                         ('qemu','qemu-20260811/qemu-system-x86_64.exe')]:
        path=(platform/relative).resolve()
        require(value[key]==str(path) and path.is_file(),'echo6-exact-tool:'+key)


def preflight(value):
    require(value['schema']==SCHEMA and value['status']=='development_guest_passed','echo6-guest-schema-status')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections']==0,'echo6-host-boundary')
    require(value['guest_boots']==4 and [(g['irq'],g['cpu']) for g in value['groups']]==list(GROUPS),'echo6-four-boot-roster')
    require(value['watchdog_seconds']==WATCHDOG_SECONDS and value['fixture_controls']==fixture_controls(),'echo6-fixture-watchdog-contract')
    provenance_guard(value)
    for group in value['groups']:
        kernel_build_guard(group['build'],group['irq'])
        require([item['boot'] for item in group['boots']]==['cold','warm'],'echo6-cold-warm-roster')
        require(set(group['apps'])==set(fixed.IMAGES)|{'net_echo6_rx'},'echo6-original-app-roster')
        require(group['app_build']['exit_code']==0 and group['app_build']['command']==image_command(value['zig'],ROOT/group['volume']['disk'].rsplit('/',1)[0]),'echo6-exact-image-build-command')


def group_guard(value,group):
    provenance_guard(value); kernel_build_guard(group['build'],group['irq'])
    kernel=shared.artifact(group['build']['artifact']['path'])
    require(group['build']['source']==value['source'] and config.sha(kernel)==group['build']['artifact']['sha256'],'echo6-frozen-kernel-artifact')
    require(config.sockets.entry_layout(product(group['kernel_elf']))==group['entry_layout'],'echo6-original-kernel-entry-layout')
    for name,item in group['apps'].items():
        data=product(item['artifact']).read_bytes()
        require(config.elf.elf_audit(data)==item['audit'] and len(data)<=16*1024,'echo6-original-elf-gate:'+name)
    require(set(group['http_profiles'])==set(shared.HTTP_IMAGES),'echo6-original-http-roster')
    for name,reader in shared.HTTP_IMAGES.items():
        profile=group['http_profiles'][name]
        require(profile['profile']==reader() and profile['image_sha256']==group['apps'][name]['artifact']['sha256']
            and profile['build']['exit_code']==0 and profile['build']['command']==shared.http_command(value['zig'],ROOT,
            product(group['apps'][name]['artifact']),profile['profile'],name=='net_http_dhcp'),'echo6-original-http-profile:'+name)
    capture.dhcp_metadata_guard(value,group); volume_guard(group)
    before=group['volume']['initial_state']; disk=ROOT/group['volume']['disk']
    for boot in group['boots']:
        record=json.loads(product(boot['observation']).read_text('utf-8')); run=record['run']
        require(record['schema']==SCHEMA+'.observation' and record['host_network_configuration_changes'] is False
            and record['public_network_connections']==0 and not record['fixture_errors'] and record['signals']==[21,22],'echo6-observation-host-scope')
        require(record['disk_before']==boot['disk_before']==before and record['disk_after']==boot['disk_after'],'echo6-observed-disk-chain')
        ident=identity(value,group,before,boot['boot']); require(record['identity']==ident,'echo6-observed-build-identity')
        raw=json.loads(product(record['raw_observation']).read_text('utf-8')); config.observation_guard(raw,run,ident)
        require(raw['requested_command']==vm_command(value['qemu'],kernel,disk,record['port'],group['cpu']),'echo6-exact-private-vm-command')
        require(run['uart_commands']==commands()+value['original_uart_commands'],'echo6-complete-original-uart-roster')
        kernel_guard(run,group['irq'],group['cpu'],boot['boot'])
        require(boot['wire']==wire.verify(run['stdout'],record['backend_events']) and boot['wire_controls']==wire.controls(run['stdout'],record['backend_events']),'echo6-independent-wire-replay')
        require(boot['raw_controls']==config.observation_controls(raw,run,ident) and boot['kernel_controls']==kernel_controls(run,group['irq'],group['cpu'],boot['boot']),'echo6-original-observation-controls')
        payload=zlib.decompress(product(record['disk_snapshot']).read_bytes())
        state=dict(bytes=len(payload),sha256=sha(payload),archive_sha256=sha(payload[MIB:2*MIB]),tail_sha256=sha(payload[-512:]))
        require(state==record['disk_after'] and payload[MIB:2*MIB]==product(group['volume']['archive']).read_bytes()
            and payload[-512:].hex()==group['volume']['fixture_hex'],'echo6-postboot-full-disk-reimport')
        before=record['disk_after']
    require(vfs.disk_state(disk)==before,'echo6-final-live-disk-evidence')


def validate(value):
    preflight(value); require(value['source']==snapshot(),'echo6-current-source')
    for group in value['groups']: group_guard(value,group)


def run_controls(*args,**kwargs):
    import echo6_rx_guest_controls as controls
    return controls.run_controls(*args,**kwargs)


def validate_controls(value):
    import echo6_rx_guest_controls as controls
    return controls.validate_controls(value)


def controls_preflight(value):
    import echo6_rx_guest_controls as controls
    return controls.controls_preflight(value)


def run(output,*,zig=None,qemu=None,cache_root=build_cache.CACHE_ROOT,development_allow=False):
    integrated()
    output=Path(output).resolve(); require(output.is_relative_to((ROOT/'target').resolve()) and not output.exists(),'echo6-fresh-target-output')
    platform=ROOT/'target/platform-tools'
    args=argparse.Namespace(output_dir=output,zig=Path(zig) if zig else platform/'zig-x86_64-windows-0.14.1/zig.exe',
        qemu=Path(qemu) if qemu else platform/'qemu-20260811/qemu-system-x86_64.exe')
    args.zig,args.qemu=args.zig.resolve(),args.qemu.resolve()
    require(args.zig.is_file() and args.qemu.is_file(),'echo6-existing-compiler-qemu')
    cache=build_cache.checked_cache(cache_root); environment=shared.configure_build_cache(cache); output.mkdir(parents=True)
    value=dict(schema=SCHEMA,status='building',source=snapshot(),guest_boots=0,groups=[],execution_root=str(ROOT.resolve()),
        build_cache=str(cache),cache_environment=environment,qemu=str(args.qemu),zig=str(args.zig),watchdog_seconds=WATCHDOG_SECONDS,
        fixture_controls=fixture_controls(),resource_profile=resource_profile(),host_network_configuration_changes=False,public_network_connections=0)
    for irq,cpu in (GROUPS[:1] if development_allow else GROUPS):
        app=users(args,cache); app.snapshot=snapshot
        app.capture_vm=lambda command,expected,on_line=None:capture.capture_vm(app,command,expected,on_line)
        if 'original_uart_commands' not in value: value['original_uart_commands']=list(app.UART_COMMANDS)
        groupdir=output/irq; groupdir.mkdir(); kernel=app.build_kernel(output=groupdir,features=features(irq))
        apps={name:dict(artifact=ref(groupdir/'users'/name),audit=config.elf.elf_audit((groupdir/'users'/name).read_bytes())) for name in (*fixed.IMAGES,'net_echo6_rx')}
        elf=groupdir/'kernel/x86_64-unknown-none/release/elara-user-kernel'
        group=dict(irq=irq,cpu=cpu,build=json.loads((groupdir/'kernel-build.json').read_text('utf-8')),kernel_elf=ref(elf),entry_layout=config.sockets.entry_layout(elf),apps=apps,
            app_build=app.ECHO6_RX_BUILD,http_profiles=shared.http_profiles(app,groupdir),
            dhcp_comment_metadata=copy.deepcopy(app.NET_CLI_IMAGES['net_cli_dhcp']['comment_metadata']),
            dhcp_link_objects=[ref(groupdir/'users'/('net-cli-dhcp-'+str(i)+'.o')) for i,_ in enumerate(compiler_memory.dhcp_cli_sources(ROOT))],
            volume=prepare(app,groupdir),boots=[])
        value['groups'].append(group)
        for boot in (('cold',) if development_allow else ('cold','warm')):
            group['boots'].append(run_boot(args,app,kernel,value,group,boot)); value['guest_boots']+=1
            save(output/('progress-'+irq+'-'+boot+'.json'),value)
    if development_allow:
        value['status']='development_probe_passed'; require(value['guest_boots']==1 and snapshot()==value['source'],'echo6-development-one-boot')
        group_guard(value,value['groups'][0]); save(output/'development.json',value)
    else:
        value['status']='development_guest_passed'; validate(value); save(output/'guest.json',value)
    print('ECHO6_RX_GUEST_OK boots='+str(value['guest_boots'])+' development='+str(development_allow)+' host_changes=0 public_connections=0',flush=True)
    return value


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir',type=Path); parser.add_argument('--verify',type=Path)
    parser.add_argument('--zig',type=Path); parser.add_argument('--qemu',type=Path)
    parser.add_argument('--development-allow',action='store_true')
    args=parser.parse_args()
    if args.verify:
        validate(json.loads(args.verify.read_text('utf-8'))); print('ECHO6_RX_GUEST_RECEIPT_OK boots=4',flush=True)
    else:
        require(args.output_dir is not None,'echo6-explicit-output'); run(args.output_dir,zig=args.zig,qemu=args.qemu,development_allow=args.development_allow)


if __name__=='__main__': main()
