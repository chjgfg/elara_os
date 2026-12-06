"""Ping6 command profile over ten cold/warm private Ethernet guests."""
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
import ping6_fixture as fixture
import ping6_wire as wire
import shell_acceptance as shell
import socket_diagnostic_image as archive
import user_http11_ring3_acceptance as original

ROOT=shell.ROOT
SCHEMA='elara.ping6-command-guest.v1'
GROUPS=(('allowed','intx','max'),('allowed','msix','core2duo,+rdseed'),
        ('no-echo6-grant','intx','max'),('ND-ok-drop-Echo-Reply','intx','max'),
        ('valid-checksum-wrong-payload','intx','max'))
PASS='ring3_shell_ping6_literal_initial_grant_dad_nd_and_reader_charge'
MIB=1024*1024
WATCHDOG_SECONDS=capture.WATCHDOG_SECONDS
require,save=shared.require,shared.save
ref,product=capture.ref,capture.product


def sha(data): return hashlib.sha256(data).hexdigest()


def snapshot():
    import echo6_rx_mainline as prior
    entries = dict(prior.snapshot()['entries'])
    for name in ('tools/network/ping6_guest.py', 'tools/network/ping6_fixture.py',
                 'tools/network/ping6_wire.py', 'src/user_runtime/baremetal/external/ping6.rs',
                 'tools/network/ping6_candidate_checks.py',
                 'src/user_runtime/apps/net_ping6/mod.c', 'src/user_runtime/apps/net_ping6/address.c',
                 'src/user_runtime/apps/net_ping6/address.h', 'src/user_runtime/apps/net_ping6/native_tests.c'):
        entries[name] = sha((ROOT / name).read_bytes())
    entries = dict(sorted(entries.items()))
    return dict(entries=entries, files=len(entries), sha256=sha(json.dumps(entries,
        sort_keys=True, separators=(',', ':')).encode()))


def fixture_controls():
    from ping6_candidate_checks import fixture_controls as check
    return check()


def integrated():
    """Target candidates may be imported but cannot build or boot."""
    require(Path(__file__).resolve() ==
        ROOT / 'tools/network/ping6_guest.py',
        'ping6-target-guest-cannot-execute')


def features(mode, irq):
    require(mode in fixture.MODES and irq in ('intx', 'msix'), 'ping6-known-mode-irq')
    return ['network-ping6-denied-control' if mode == 'no-echo6-grant' else 'network-ping6-probe'] + (
        ['network-msix-probe'] if irq == 'msix' else [])


def image_command(zig, output, root=ROOT):
    sdk = root / 'src/user_runtime/sdk'
    app = root / 'src/user_runtime/apps/net_ping6'
    return list(map(str, [*compiler_memory.flags(zig), sdk/'start.S', sdk/'runtime.c',
        sdk/'threads.c', sdk/'thread.S', app/'mod.c', app/'address.c', '-o', output/'users/net_ping6']))


def users(args,cache_root=build_cache.CACHE_ROOT):
    app=build_cache.wrap_guest_capture(shell.users(args.qemu,args.zig),build_cache.checked_cache(cache_root))
    previous=app.build_users
    def build_users(root,output):
        previous(root,output)
        result=app.capture(image_command(args.zig,output,root))
        require(result['exit_code']==0,'ping6-real-strict-ring3-build')
        data=(output/'users/net_ping6').read_bytes()
        config.elf.elf_audit(data); require(len(data)<=16*1024,'ping6-original-16k-image-bound')
        app.PING6_BUILD=result
    app.build_users=build_users
    return app


def extend(volume, data):
    """Append one executable to the actual bounded original archive."""
    before, boundary = archive.inspect_archive(volume)
    count = len(before)
    require(0 < count < 32 and not any(
        row['name'] == 'bin/ping6' for row in before),
        'ping6-actual-original-member-capacity')
    require(0 < len(data) <= 16 * 1024, 'ping6-original-16k-image-bound')
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w',
                      format=tarfile.USTAR_FORMAT) as handle:
        member = tarfile.TarInfo('bin/ping6')
        member.size, member.mode, member.mtime = len(data), 0o111, 0
        handle.addfile(member, io.BytesIO(data))
    extended = volume[:boundary] + stream.getvalue()
    after, _ = archive.inspect_archive(extended)
    require(len(extended) <= MIB and len(after) == count + 1
        and len(after) <= 32 and after[:count] == before
        and after[-1]['name'] == 'bin/ping6'
        and extended[:boundary] == volume[:boundary],
        'ping6-one-app-original-prefix-and-capacity')
    return extended, dict(original_members=before, members=after,
        original_prefix_bytes=boundary,
        original_prefix_sha256=sha(volume[:boundary]),
        original_member_count=count, member_count=count + 1,
        archive_bytes=len(extended), archive_sha256=sha(extended))


def prepare(app,output):
    disk,block=shell.disk(app,output)
    before=disk.read_bytes(); window,proof=extend(before[MIB:2*MIB],(output/'users/net_ping6').read_bytes())
    window+=bytes(MIB-len(window))
    with disk.open('r+b') as handle:
        handle.seek(MIB); require(handle.write(window)==MIB,'ping6-whole-original-archive-window'); handle.flush(); os.fsync(handle.fileno())
    payload=disk.read_bytes()
    require(payload==before[:MIB]+window+before[2*MIB:] and payload[-512:]==bytes(block),'ping6-roundtrip-unchanged-outside-archive')
    archive_path=output/'ping6-archive.tar'; archive_path.write_bytes(window)
    initial=output/'initial.raw.zlib'; initial.write_bytes(zlib.compress(payload,9))
    require(zlib.decompress(initial.read_bytes())==payload,'ping6-initial-disk-roundtrip')
    proof.update(disk_bytes=len(payload),prefix_sha256=sha(payload[:MIB]),suffix_sha256=sha(payload[2*MIB:]),
        boot_window_sha256=sha(window),fixture_sha256=sha(bytes(block)))
    return dict(disk=disk.relative_to(ROOT).as_posix(),archive=ref(archive_path),initial=ref(initial),proof=proof,
        initial_state=vfs.disk_state(disk),fixture_hex=bytes(block).hex())


def volume_guard(group):
    volume=group['volume']; window=product(volume['archive']).read_bytes(); proof=volume['proof']
    payload=zlib.decompress(product(volume['initial']).read_bytes())
    rows,_=archive.inspect_archive(window); count=proof['original_member_count']; retained.nss_archive_guard(window)
    require(len(window)==MIB and 0<count<32 and len(rows)==count+1==proof['member_count']<=32 and rows==proof['members'] and rows[:count]==proof['original_members']
            and rows[-1]['name']=='bin/ping6','ping6-exact-dynamic-member-roster')
    prefix=proof['original_prefix_bytes']
    require(prefix==sum(512+((row['bytes']+511)//512)*512 for row in rows[:count])
            and sha(window[:prefix])==proof['original_prefix_sha256'],'ping6-all-original-members-verbatim-prefix')
    require(len(payload)==proof['disk_bytes'] and payload[MIB:2*MIB]==window and sha(window)==proof['boot_window_sha256']
            and sha(window[:proof['archive_bytes']])==proof['archive_sha256'] and sha(payload[:MIB])==proof['prefix_sha256']
            and sha(payload[2*MIB:])==proof['suffix_sha256'] and sha(payload[-512:])==proof['fixture_sha256']
            and payload[-512:].hex()==volume['fixture_hex'],'ping6-full-original-disk-proof')
    state=dict(bytes=len(payload),sha256=sha(payload),archive_sha256=sha(window),tail_sha256=sha(payload[-512:]))
    require(state==volume['initial_state'],'ping6-initial-full-disk-state')
    with tarfile.open(fileobj=io.BytesIO(window),mode='r:') as handle:
        for name,paths in dict(fixed.IMAGES,net_ping6=('bin/ping6',)).items():
            for member in paths:
                require(handle.getmember(member).mode==0o111 and handle.extractfile(member).read()==product(group['apps'][name]['artifact']).read_bytes(),'ping6-exact-executed-elf:'+name)
    return payload


def commands(mode):
    require(mode in fixture.MODES, 'ping6-known-command-mode')
    result = ['echo NET_SHELL_MEMORY_BEGIN', '/bin/compiler_memory', 'status', 'echo NET_SHELL_MEMORY_END',
        'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN', '/bin/compiler_memory_override', 'status', 'echo NET_SHELL_MEMORY_OVERRIDE_END',
        'echo PING6_REJECT_COUNT_BEGIN', '/bin/ping6 -c 2 2001:db8::2', 'status', 'echo PING6_REJECT_COUNT_END',
        'echo PING6_REJECT_ADDRESS_BEGIN', '/bin/ping6 -c 1 gateway.elara', 'status', 'echo PING6_REJECT_ADDRESS_END']
    if mode == 'no-echo6-grant':
        result += ['echo PING6_DAD_WAIT_BEGIN', 'sleep 110', 'status', 'echo PING6_DAD_WAIT_END']
    for index, literal in enumerate(wire.LITERALS if mode == 'allowed' else wire.LITERALS[:1]):
        result += ['echo PING6_COMMAND_' + str(index) + '_BEGIN', '/bin/ping6 -c 1 ' + literal,
            'status', 'echo PING6_COMMAND_' + str(index) + '_END']
    for index in range(4):
        result += ['echo PING6_BASELINE_DNS_' + str(index) + '_BEGIN', '/bin/getent hosts www.baidu.com',
            'status', 'echo PING6_BASELINE_DNS_' + str(index) + '_END']
    return result


def resource_profile():
    import echo6_rx_guest as prior
    return prior.resource_profile()


def resource_profile_guard(value):
    require(value.get('resource_profile') == resource_profile(),
            'ping6-exact-declared-resource-profile')


def resource_command(command, *, restore_original=False):
    """Change exactly three resource values, requiring one exact source profile."""
    require(isinstance(command, (list, tuple)) and bool(command)
            and all(isinstance(arg, str) for arg in command),
            'ping6-resource-command-string-vector')
    before = list(command)
    require(before.count('-m') == 1 and before.count('-object') == 2,
            'ping6-resource-exact-memory-option-roster')
    memory = before.index('-m') + 1
    nodes = [i + 1 for i, arg in enumerate(before) if arg == '-object']
    require(memory < len(before) and all(i < len(before) for i in nodes),
            'ping6-resource-complete-memory-options')
    old = ['20M', 'memory-backend-ram,id=mem0,size=10M',
           'memory-backend-ram,id=mem1,size=10M']
    new = ['21M', 'memory-backend-ram,id=mem0,size=10752K',
           'memory-backend-ram,id=mem1,size=10752K']
    source, target = (new, old) if restore_original else (old, new)
    positions = [memory, *nodes]
    require([before[i] for i in positions] == source,
            'ping6-resource-exact-source-profile')
    result = list(before)
    for i, value in zip(positions, target):
        result[i] = value
    require([i for i, pair in enumerate(zip(before, result))
             if pair[0] != pair[1]] == positions,
            'ping6-resource-only-three-fields-changed')
    return result


def resource_command_guard(actual, original):
    require(actual == resource_command(original),
            'ping6-resource-complete-command-preserved')


def vm_command(qemu, kernel, disk, port, cpu):
    original = list(map(str, retained.vm_command(qemu, kernel, disk, port, cpu)))
    command = resource_command(original)
    resource_command_guard(command, original)
    return command


def kernel_command(action,mode,irq):
    common=['--offline','--locked','--manifest-path',ROOT/'src/user_runtime/baremetal/Cargo.toml','--release',
        '--target','x86_64-unknown-none','--target-dir',build_cache.CACHE_ROOT.resolve()/'kernel','--features',','.join(features(mode,irq))]
    return list(map(str,['cargo',action,*common,*(['--','-D','warnings'] if action=='clippy' else [])]))


def kernel_build_guard(build,mode,irq):
    require(build['features']==features(mode,irq) and build['build']['exit_code']==build['clippy']['exit_code']==0,'ping6-strict-kernel-build')
    for action in ('build','clippy'):
        require(build[action]['command']==kernel_command(action,mode,irq),'ping6-exact-kernel-command:'+action)


def expected_passes():
    return [PASS if name=='ring3_shell_getent_curl_inherited_network' else name for name in original.expected_passes(False)]


def kernel_guard(run,mode,irq,cpu,boot):
    require(set(run)==config.RESULT_KEYS and run['exit_code']==33 and run['uart_controls']==[0,1],'ping6-original-kernel-status')
    out=run['stdout']
    require(re.findall(r'^PASS (\S+)',out,re.M)==expected_passes() and 'FAIL ' not in out,'ping6-original-scenario-roster')
    require(len(re.findall(r'^ENTROPY_SOURCE source=rdseed quality=hardware-seed supported=true virtualized=true instance=[1-9][0-9]* generation=[1-9][0-9]* object=[1-9][0-9]*$',out,re.M))==1
        and 'NETWORK_STARTUP_REFUSED' not in out,'ping6-trusted-cpu-entropy')
    for marker in ('USER_ACCEPTANCE_OK','EXTERNAL_DMA_RECLAIM pages=3','DEVICE_ASYNC_SUBMITTED 2',
        'CONTEXT_MODE '+('xsave-avx' if cpu=='max' else 'fxsave-sse')):
        require(marker in out,'ping6-original-mechanism:'+marker)
    irq_rows=re.findall(r'^DEVICE_ASYNC_COMPLETED 2 irq=([0-9]+)$',out,re.M)
    require(len(irq_rows)==1 and int(irq_rows[0])>0,'ping6-original-async-irq')
    require(re.findall(r'^DATA_(CREATED|RETAINED)$',out,re.M)==['RETAINED' if boot=='warm' else 'CREATED'],'ping6-original-disk-persistence')
    require(re.findall(r'^SHELL_NETWORK_GRANT (.*)$',out,re.M)==['explicit_udp53_tcp80 inherited=true'],'ping6-original-policy-grant')
    shell.memory_guard(out)
    wire.command_guard(out, mode)


def kernel_controls(run,mode,irq,cpu,boot):
    kernel_guard(run,mode,irq,cpu,boot); rejected=[]
    for identity in expected_passes():
        changed=copy.deepcopy(run); changed['stdout']=changed['stdout'].replace('PASS '+identity+'\n','HIDDEN '+identity+'\n',1)
        try: kernel_guard(changed,mode,irq,cpu,boot)
        except AssertionError as error:
            require(str(error)=='ping6-original-scenario-roster','ping6-designated-original-scenario-control'); rejected.append(identity)
        else: raise AssertionError('ping6-accepted-kernel-control:'+identity)
    return rejected+[dict(name=name,gate='original-memory') for name in shell.memory_controls(run['stdout'])]


def identity(value,group,before,boot):
    return dict(mode=group['mode'],irq=group['irq'],cpu=group['cpu'],boot=boot,source_sha256=value['source']['sha256'],
        kernel_sha256=group['build']['artifact']['sha256'],archive_sha256=group['volume']['archive']['sha256'],
        disk_before=before,watchdog_seconds=WATCHDOG_SECONDS,resource_profile=resource_profile())


def run_boot(args,app,kernel,value,group,boot):
    disk=ROOT/group['volume']['disk']; before=vfs.disk_state(disk)
    require(before==(group['boots'][-1]['disk_after'] if boot=='warm' else group['volume']['initial_state']),'ping6-actual-disk-chain')
    label=group['mode']+'-'+group['irq']+'-'+boot; ident=identity(value,group,before,boot)
    raw_path=args.output_dir/(label+'-raw.json'); app.UART_COMMANDS=commands(group['mode'])+value['original_uart_commands']
    server=fixture.Fixture(group['mode'])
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
    require(zlib.decompress(compressed.read_bytes())==payload,'ping6-postboot-disk-roundtrip')
    record=dict(schema=SCHEMA+'.observation',identity=ident,run=result,disk_before=before,disk_after=after,
        disk_snapshot=ref(compressed),raw_observation=ref(raw_path),port=server.port,backend_events=server.events,
        fixture_errors=server.errors,peer_closed=server.peer_closed,signals=server.signals,
        host_network_configuration_changes=False,public_network_connections=0)
    path=args.output_dir/(label+'.json'); save(path,record)
    require(not server.errors,'ping6-private-fixture-errors:'+repr(server.errors))
    kernel_guard(result,group['mode'],group['irq'],group['cpu'],boot)
    item=dict(boot=boot,observation=ref(path),disk_before=before,disk_after=after,wire=wire.verify(result['stdout'],server.events,group['mode']),
        wire_controls=wire.controls(result['stdout'],server.events,group['mode']),raw_controls=config.observation_controls(json.loads(raw_path.read_text('utf-8')),result,ident),
        kernel_controls=kernel_controls(result,group['mode'],group['irq'],group['cpu'],boot))
    require(snapshot()==value['source'],'ping6-same-source-through-boot')
    print('PING6_BOOT_OK mode='+group['mode']+' irq='+group['irq']+' boot='+boot+' exit=33',flush=True)
    return item


def provenance_guard(value):
    resource_profile_guard(value)
    require(value['original_uart_commands']==list(config.u.users(None,None).UART_COMMANDS),'ping6-original-uart-authority')
    require(value['execution_root']==str(ROOT.resolve()) and value['build_cache']==str(build_cache.checked_cache(build_cache.CACHE_ROOT))
            and value['cache_environment']==shared.cache_environment(build_cache.CACHE_ROOT),'ping6-original-root-cache-environment')
    platform=ROOT/'target/platform-tools'
    for key,relative in [('zig','zig-x86_64-windows-0.14.1/zig.exe'),
                         ('qemu','qemu-20260811/qemu-system-x86_64.exe')]:
        path=(platform/relative).resolve()
        require(value[key]==str(path) and path.is_file(),'ping6-exact-tool:'+key)


def preflight(value):
    require(value['schema']==SCHEMA and value['status']=='development_guest_passed','ping6-guest-schema-status')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections']==0,'ping6-host-boundary')
    require(value['guest_boots']==10 and [(g['mode'],g['irq'],g['cpu']) for g in value['groups']]==list(GROUPS),'ping6-ten-boot-roster')
    require(value['retained_contract']==retained_boot_contract(),'ping6-retained-twenty-boot-contract')
    require(value['watchdog_seconds']==WATCHDOG_SECONDS and value['fixture_controls']==fixture_controls(),'ping6-fixture-watchdog-contract')
    provenance_guard(value)
    for group in value['groups']:
        kernel_build_guard(group['build'],group['mode'],group['irq'])
        require([item['boot'] for item in group['boots']]==['cold','warm'],'ping6-cold-warm-roster')
        require(set(group['apps'])==set(fixed.IMAGES)|{'net_ping6'},'ping6-original-app-roster')
        require(group['app_build']['exit_code']==0 and group['app_build']['command']==image_command(value['zig'],ROOT/group['volume']['disk'].rsplit('/',1)[0]),'ping6-exact-image-build-command')


def group_guard(value,group):
    provenance_guard(value); kernel_build_guard(group['build'],group['mode'],group['irq'])
    kernel=shared.artifact(group['build']['artifact']['path'])
    require(group['build']['source']==value['source'] and config.sha(kernel)==group['build']['artifact']['sha256'],'ping6-frozen-kernel-artifact')
    require(config.sockets.entry_layout(product(group['kernel_elf']))==group['entry_layout'],'ping6-original-kernel-entry-layout')
    for name,item in group['apps'].items():
        data=product(item['artifact']).read_bytes()
        require(config.elf.elf_audit(data)==item['audit'] and len(data)<=16*1024,'ping6-original-elf-gate:'+name)
    require(set(group['http_profiles'])==set(shared.HTTP_IMAGES),'ping6-original-http-roster')
    for name,reader in shared.HTTP_IMAGES.items():
        profile=group['http_profiles'][name]
        require(profile['profile']==reader() and profile['image_sha256']==group['apps'][name]['artifact']['sha256']
            and profile['build']['exit_code']==0 and profile['build']['command']==shared.http_command(value['zig'],ROOT,
            product(group['apps'][name]['artifact']),profile['profile'],name=='net_http_dhcp'),'ping6-original-http-profile:'+name)
    capture.dhcp_metadata_guard(value,group); volume_guard(group)
    before=group['volume']['initial_state']; disk=ROOT/group['volume']['disk']
    for boot in group['boots']:
        record=json.loads(product(boot['observation']).read_text('utf-8')); run=record['run']
        require(record['schema']==SCHEMA+'.observation' and record['host_network_configuration_changes'] is False
            and record['public_network_connections']==0 and not record['fixture_errors'] and record['signals']==[],'ping6-observation-host-scope')
        require(record['disk_before']==boot['disk_before']==before and record['disk_after']==boot['disk_after'],'ping6-observed-disk-chain')
        ident=identity(value,group,before,boot['boot']); require(record['identity']==ident,'ping6-observed-build-identity')
        raw=json.loads(product(record['raw_observation']).read_text('utf-8')); config.observation_guard(raw,run,ident)
        require(raw['requested_command']==vm_command(value['qemu'],kernel,disk,record['port'],group['cpu']),'ping6-exact-private-vm-command')
        require(run['uart_commands']==commands(group['mode'])+value['original_uart_commands'],'ping6-complete-original-uart-roster')
        kernel_guard(run,group['mode'],group['irq'],group['cpu'],boot['boot'])
        require(boot['wire']==wire.verify(run['stdout'],record['backend_events'],group['mode']) and boot['wire_controls']==wire.controls(run['stdout'],record['backend_events'],group['mode']),'ping6-independent-wire-replay')
        require(boot['raw_controls']==config.observation_controls(raw,run,ident) and boot['kernel_controls']==kernel_controls(run,group['mode'],group['irq'],group['cpu'],boot['boot']),'ping6-original-observation-controls')
        payload=zlib.decompress(product(record['disk_snapshot']).read_bytes())
        state=dict(bytes=len(payload),sha256=sha(payload),archive_sha256=sha(payload[MIB:2*MIB]),tail_sha256=sha(payload[-512:]))
        require(state==record['disk_after'] and payload[MIB:2*MIB]==product(group['volume']['archive']).read_bytes()
            and payload[-512:].hex()==group['volume']['fixture_hex'],'ping6-postboot-full-disk-reimport')
        before=record['disk_after']
    require(vfs.disk_state(disk)==before,'ping6-final-live-disk-evidence')


def validate(value):
    preflight(value); require(value['source']==snapshot(),'ping6-current-source')
    for group in value['groups']: group_guard(value,group)


def retained_boot_contract():
    import echo6_rx_mainline as prior
    expected = [('echo6', 4), ('echo6-controls', 2), ('echo4', 10), ('udp6', 2), ('tcp6', 2)]
    require(list(prior.GROUPS) == expected, 'ping6-exact-retained-twenty-boot-roster')
    return dict(groups=[list(row) for row in expected], boots=20, new_ping6_boots=10,
        total_same_source_boots=30, same_source_required=True,
        caller_must_run_and_independently_verify=True, may_not_reuse_prior_binaries=True,
        original_pressure_oom_irq_dma_disk_gates=True)


def compiled_control_design():
    return [dict(name='initial-grant', path='src/user_runtime/baremetal/external/ping6.rs',
                 mutation='Policy::echo6(interface, address(2), 128, [true; 2]) -> address(3) at this exact initial grant',
                 expected='allowed command status must fail ping6-wire-exact-command-status'),
            dict(name='static-address', path='src/user_runtime/baremetal/external/ping6.rs',
                 mutation='in ping6::configure change Ipv6Config address(1) to address(3)', expected='strict DAD subject fixture rejection'),
            dict(name='actual-reader-admission', path='src/network_runtime/sockets/mod.rs',
                 mutation='in Service::ingest_observed preserve rx_attribution, but for RxAttribution::Echo6 choose worker owner as charged_owner before Session::open; retain every probe assertion and callback',
                 expected='PING6_RX_FULL_FRAME_READER_CHARGE'),
            dict(name='payload-comparison', owner='bridge native command controls', expected='exact payload assertion fails'),
            dict(name='timeout-close', owner='bridge native command controls', expected='exact close count assertion fails')]


def controls_preflight(value):
    require(value == compiled_control_design(), 'ping6-exact-pending-compiled-control-design')


def run(output,*,zig=None,qemu=None,cache_root=build_cache.CACHE_ROOT,development_allow=False):
    integrated()
    output=Path(output).resolve(); require(output.is_relative_to((ROOT/'target').resolve()) and not output.exists(),'ping6-fresh-target-output')
    platform=ROOT/'target/platform-tools'
    args=argparse.Namespace(output_dir=output,zig=Path(zig) if zig else platform/'zig-x86_64-windows-0.14.1/zig.exe',
        qemu=Path(qemu) if qemu else platform/'qemu-20260811/qemu-system-x86_64.exe')
    args.zig,args.qemu=args.zig.resolve(),args.qemu.resolve()
    require(args.zig.is_file() and args.qemu.is_file(),'ping6-existing-compiler-qemu')
    cache=build_cache.checked_cache(cache_root); environment=shared.configure_build_cache(cache); output.mkdir(parents=True)
    value=dict(schema=SCHEMA,status='building',source=snapshot(),retained_contract=retained_boot_contract(),guest_boots=0,groups=[],execution_root=str(ROOT.resolve()),
        build_cache=str(cache),cache_environment=environment,qemu=str(args.qemu),zig=str(args.zig),watchdog_seconds=WATCHDOG_SECONDS,
        fixture_controls=fixture_controls(),resource_profile=resource_profile(),host_network_configuration_changes=False,public_network_connections=0)
    for mode,irq,cpu in (GROUPS[:1] if development_allow else GROUPS):
        app=users(args,cache); app.snapshot=snapshot
        app.capture_vm=lambda command,expected,on_line=None:capture.capture_vm(app,command,expected,on_line)
        if 'original_uart_commands' not in value: value['original_uart_commands']=list(app.UART_COMMANDS)
        groupdir=output/(mode+'-'+irq); groupdir.mkdir(); kernel=app.build_kernel(output=groupdir,features=features(mode,irq))
        apps={name:dict(artifact=ref(groupdir/'users'/name),audit=config.elf.elf_audit((groupdir/'users'/name).read_bytes())) for name in (*fixed.IMAGES,'net_ping6')}
        elf=groupdir/'kernel/x86_64-unknown-none/release/elara-user-kernel'
        group=dict(mode=mode,irq=irq,cpu=cpu,build=json.loads((groupdir/'kernel-build.json').read_text('utf-8')),kernel_elf=ref(elf),entry_layout=config.sockets.entry_layout(elf),apps=apps,
            app_build=app.PING6_BUILD,http_profiles=shared.http_profiles(app,groupdir),
            dhcp_comment_metadata=copy.deepcopy(app.NET_CLI_IMAGES['net_cli_dhcp']['comment_metadata']),
            dhcp_link_objects=[ref(groupdir/'users'/('net-cli-dhcp-'+str(i)+'.o')) for i,_ in enumerate(compiler_memory.dhcp_cli_sources(ROOT))],
            volume=prepare(app,groupdir),boots=[])
        value['groups'].append(group)
        for boot in (('cold',) if development_allow else ('cold','warm')):
            group['boots'].append(run_boot(args,app,kernel,value,group,boot)); value['guest_boots']+=1
            save(output/('progress-'+mode+'-'+irq+'-'+boot+'.json'),value)
    if development_allow:
        value['status']='development_probe_passed'; require(value['guest_boots']==1 and snapshot()==value['source'],'ping6-development-one-boot')
        group_guard(value,value['groups'][0]); save(output/'development.json',value)
    else:
        value['status']='development_guest_passed'; validate(value); save(output/'guest.json',value)
    print('PING6_GUEST_OK boots='+str(value['guest_boots'])+' development='+str(development_allow)+' host_changes=0 public_connections=0',flush=True)
    return value


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir',type=Path); parser.add_argument('--verify',type=Path)
    parser.add_argument('--zig',type=Path); parser.add_argument('--qemu',type=Path)
    parser.add_argument('--development-allow',action='store_true')
    args=parser.parse_args()
    if args.verify:
        value=json.loads(args.verify.read_text('utf-8')); validate(value); print('PING6_GUEST_RECEIPT_OK boots='+str(value['guest_boots']),flush=True)
    else:
        require(args.output_dir is not None,'ping6-explicit-output'); run(args.output_dir,zig=args.zig,qemu=args.qemu,development_allow=args.development_allow)


if __name__=='__main__': main()
