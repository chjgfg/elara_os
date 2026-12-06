"""Two real strict-kernel negative boots from isolated source copies."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import re
import sys
import echo6_rx_guest as guest
import echo6_rx_fixture as fixture
import echo6_rx_wire as wire

ROOT,require,save,ref,product=guest.ROOT,guest.require,guest.save,guest.ref,guest.product
SCHEMA='elara.echo6-reader-rx-guest-controls.v1'


def cases():
    """Use the independently sealed exact production mutations."""
    return [{'name': 'discard-reader-selection', 'file': 'src/network_runtime/sockets/mod.rs', 'old': 'return self.echo6_rx_attribution(runtime, ingress, control);', 'new': 'let selected = self.echo6_rx_attribution(runtime, ingress, control);\n                return match selected {\n                    RxAttribution::Echo6 { .. } => RxAttribution::Echo6Control {\n                        owner: control,\n                        reason: Echo6RxControl::MissingDescription,\n                    },\n                    other => other,\n                };', 'assertion': 'ECHO6_RX_EXPECTED_SOCKET 1'}, {'name': 'charge-worker-after-selection', 'file': 'src/network_runtime/sockets/mod.rs', 'old': 'let charged_owner = self\n            .rx_attribution(runtime, interface, bytes, owner)\n            .owner();', 'new': 'let attribution = self.rx_attribution(runtime, interface, bytes, owner);\n        let charged_owner = match attribution {\n            RxAttribution::Echo6 { .. } => owner,\n            other => other.owner(),\n        };', 'assertion': 'ECHO6_RX_ACTUAL_CALLBACK_OWNER_AND_FULL_WIRE'}]


def candidate_manifest(path):
    return {p.relative_to(path).as_posix():guest.config.sha(p) for folder in ('src','tests')
        for p in sorted((path/folder).rglob('*')) if p.is_file()}


def changed_source(source,case):
    old,new=case['old'].encode('utf-8'),case['new'].encode('utf-8')
    if source.count(old)!=1:
        old,new=old.replace(b'\n',b'\r\n'),new.replace(b'\n',b'\r\n')
    require(source.count(old)==1,'echo6-negative-unique-production-gate')
    return source.replace(old,new,1)


def mutation_guard(value):
    case=value['case']; require(case in cases(),'echo6-negative-exact-mechanism')
    source=(ROOT/case['file']).read_bytes(); changed=changed_source(source,case)
    require(value['original_sha256']==guest.sha(source) and value['changed_sha256']==guest.sha(changed),'echo6-negative-exact-source-mutation')
    path=ROOT/value['candidate']; require(path.is_relative_to((ROOT/'target').resolve()) and path.is_dir(),'echo6-negative-target-candidate')
    manifest=candidate_manifest(path)
    require(manifest==value['candidate_manifest'],'echo6-negative-immutable-source-copy')
    originals={}
    for folder in ('src','tests'):
        for p in (ROOT/folder).rglob('*'):
            if p.is_file() and p.suffix in ('.rs','.S','.c','.h','.ld','.toml','.lock'):
                originals[p.relative_to(ROOT).as_posix()]=guest.config.sha(p)
    require(set(originals)==set(manifest),'echo6-negative-complete-original-source-roster')
    originals[case['file']]=guest.sha(changed)
    require(manifest==originals and (path/case['file']).read_bytes()==changed,'echo6-negative-only-designated-production-mutation')


def run_guard(value):
    guest.resource_profile_guard(value)
    case=value['case']; result=value['run']; raw=result['stdout']
    require(set(result)==guest.config.RESULT_KEYS and result['exit_code']==35 and result['uart_controls']==[], 'echo6-negative-real-kernel-exit35')
    require(result['uart_commands']==guest.commands()[:10],'echo6-negative-real-app-launched')
    require(raw.count('FAIL ')==1 and case['assertion'] in raw and 'ECHO6_RX_RESULT' not in raw
        and guest.PASS not in raw and 'USER_ACCEPTANCE_OK' not in raw,'echo6-negative-designated-business-assertion')
    require('ECHO6_RX_CHARGE case=1 ' not in raw and 'ECHO6_RX_WAIT case=1 ' not in raw
        and len(re.findall(r'^ECHO6_RX_CHARGE case=',raw,re.M))==9,'echo6-negative-no-reader-charge-or-wait')
    require(not value['fixture_errors'] and value['signals']==[],'echo6-negative-private-fixture')
    requested=value['requested_command']; actual=list(result['command'])
    require(requested==guest.vm_command(value['qemu'],product(value['kernel']),ROOT/value['volume']['disk'],value['port'],'max'),'echo6-negative-exact-private-vm')
    require(len(actual)==len(requested)+2 and actual[-2]=='-chardev'
        and re.fullmatch(r'socket,id=uart,host=127\.0\.0\.1,port=([1-9][0-9]*)',actual[-1]) is not None,'echo6-negative-private-uart')
    expected=list(requested); expected[expected.index('-serial')+1]='chardev:uart'
    require(actual[:-2]==expected and 0<int(actual[-1].rsplit('=',1)[1])<65536,'echo6-negative-requested-actual-command')
    require(raw.startswith(value['uart']) and value['uart'] and value['watchdog_seconds']==guest.WATCHDOG_SECONDS,'echo6-negative-actual-uart-watchdog')
    events=value['backend_events']
    for direction in ('TX','RX'):
        frames=[e['hex'] for e in events if e['direction']==direction]
        observed=re.findall(r'^EXTERNAL_NIC_'+direction+r' hex=([0-9a-f]+)$',raw,re.M)
        require(observed==(frames if direction=='TX' else frames[:-1]),'echo6-negative-actual-backend-uart:'+direction)
    echo_requests=[bytes.fromhex(e['hex']) for e in events if e['direction']=='TX' and len(bytes.fromhex(e['hex'])) in (94,102)]
    echo_replies=[bytes.fromhex(e['hex']) for e in events if e['direction']=='RX' and len(bytes.fromhex(e['hex'])) in (94,102)]
    require(len(echo_requests)==1 and [wire.packet(f,incoming=True)['case'] for f in echo_replies]==[*range(11,20),1],'echo6-negative-real-case1-nic-trigger')
    require(guest.sha(echo_replies[-1])==value['trigger_sha256'],'echo6-negative-exact-real-trigger-frame')
    require(value['failure_prefix_wire']==wire.verify_failure_prefix(raw,events)
        and value['failure_prefix_controls']==wire.failure_prefix_controls(raw,events),
        'echo6-negative-independent-partial-wire-and-controls')


def build_guard(value):
    candidate=ROOT/value['candidate']; build=value['build']
    require(build['build']['exit_code']==build['clippy']['exit_code']==0,'echo6-negative-strict-build-clippy')
    for action in ('build','clippy'):
        expected=guest.kernel_command(action,'intx')
        expected[expected.index('--manifest-path')+1]=str(candidate/'src/user_runtime/baremetal/Cargo.toml')
        require(build[action]['command']==expected,'echo6-negative-exact-kernel-command:'+action)
    require(build['kernel_sha256']==guest.config.sha(product(value['kernel'])) and build['app_sha256']==guest.config.sha(product(value['original_app'])),'echo6-negative-real-built-kernel-app')
    require(guest.config.sockets.entry_layout(product(value['kernel_elf']))==value['entry_layout'],'echo6-negative-original-entry-layout')
    for name,item in value['apps'].items():
        data=product(item['artifact']).read_bytes()
        require(guest.config.elf.elf_audit(data)==item['audit'] and len(data)<=16*1024,'echo6-negative-original-elf:'+name)
    require(set(value['apps'])==set(guest.fixed.IMAGES)|{'net_echo6_rx'},'echo6-negative-original-app-roster')
    require(value['app_build']['exit_code']==0 and value['app_build']['command']==guest.image_command(value['zig'],product(value['kernel']).parent,candidate),'echo6-negative-strict-actual-echo-app-build')
    for name,reader in guest.shared.HTTP_IMAGES.items():
        profile=value['http_profiles'][name]
        require(profile['profile']==reader() and profile['image_sha256']==value['apps'][name]['artifact']['sha256']
            and profile['build']['exit_code']==0 and profile['build']['command']==guest.shared.http_command(value['zig'],candidate,
            product(value['apps'][name]['artifact']),profile['profile'],name=='net_http_dhcp'),'echo6-negative-original-http-profile:'+name)
    adapted=copy.deepcopy(value)
    for key in ('original_artifact','artifact'):
        original=adapted['dhcp_comment_metadata'][key]
        original['path']=(Path(value['candidate'])/original['path']).as_posix()
    guest.capture.dhcp_metadata_guard(dict(execution_root=str(candidate.resolve()),zig=value['zig']),adapted)
    guest.volume_guard(value)


def controls_preflight(value):
    require(value['schema']==SCHEMA and value['status']=='designated_guest_failures' and value['guest_boots']==2,'echo6-negative-schema-roster')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections']==0,'echo6-negative-host-boundary')
    require([item['case'] for item in value['cases']]==cases(),'echo6-negative-two-designated-mechanisms')
    guest.provenance_guard(value)
    require(all(item['zig']==value['zig'] and item['qemu']==value['qemu'] for item in value['cases']),
        'echo6-negative-matching-tools')


def validate_controls(value):
    controls_preflight(value); require(value['source']==guest.snapshot(),'echo6-negative-current-source')
    for item in value['cases']:
        mutation_guard(item); build_guard(item); run_guard(item)


def run_controls(output,*,zig=None,qemu=None,cache_root=guest.build_cache.CACHE_ROOT):
    guest.integrated()
    output=Path(output).resolve(); require(output.is_relative_to((ROOT/'target').resolve()) and not output.exists(),'echo6-negative-fresh-target-output')
    platform=ROOT/'target/platform-tools'
    args=argparse.Namespace(output_dir=output,zig=Path(zig) if zig else platform/'zig-x86_64-windows-0.14.1/zig.exe',
        qemu=Path(qemu) if qemu else platform/'qemu-20260811/qemu-system-x86_64.exe')
    args.zig,args.qemu=args.zig.resolve(),args.qemu.resolve()
    cache=guest.build_cache.checked_cache(cache_root); environment=guest.shared.configure_build_cache(cache); output.mkdir(parents=True)
    value=dict(schema=SCHEMA,status='building',source=guest.snapshot(),guest_boots=0,cases=[],execution_root=str(ROOT.resolve()),
        original_uart_commands=list(guest.config.u.users(None,None).UART_COMMANDS),build_cache=str(cache),cache_environment=environment,
        zig=str(args.zig),qemu=str(args.qemu),resource_profile=guest.resource_profile(),host_network_configuration_changes=False,public_network_connections=0)
    for case in cases():
        folder=output/case['name']; folder.mkdir(); candidate=folder/'source'; guest.config.sockets.source_copy(candidate)
        path=candidate/case['file']; original=path.read_bytes(); changed=changed_source(original,case); path.write_bytes(changed)
        app=guest.users(args,cache); app.snapshot=guest.snapshot
        built=candidate/'target/guest'; built.mkdir(parents=True)
        kernel=app.build_kernel(candidate=candidate,output=built,features=guest.features('intx'))
        elf=built/'kernel/x86_64-unknown-none/release/elara-user-kernel'
        item=dict(case=case,candidate=candidate.relative_to(ROOT).as_posix(),candidate_manifest=candidate_manifest(candidate),
            original_sha256=guest.sha(original),changed_sha256=guest.sha(changed),build=json.loads((built/'kernel-build.json').read_text('utf-8')),
            kernel=ref(kernel),kernel_elf=ref(elf),entry_layout=guest.config.sockets.entry_layout(elf),
            original_app=ref(built/'app/x86_64-unknown-none/release/elara-user-fixture'),
            zig=str(args.zig),app_build=app.ECHO6_RX_BUILD,http_profiles=guest.shared.http_profiles(app,built),
            dhcp_comment_metadata=copy.deepcopy(app.NET_CLI_IMAGES['net_cli_dhcp']['comment_metadata']),
            dhcp_link_objects=[ref(built/'users'/('net-cli-dhcp-'+str(i)+'.o')) for i,_ in enumerate(guest.compiler_memory.dhcp_cli_sources(candidate))],
            apps={name:dict(artifact=ref(built/'users'/name),audit=guest.config.elf.elf_audit((built/'users'/name).read_bytes())) for name in (*guest.fixed.IMAGES,'net_echo6_rx')},
            volume=guest.prepare(app,built),qemu=str(args.qemu),watchdog_seconds=guest.WATCHDOG_SECONDS,resource_profile=guest.resource_profile())
        app.UART_COMMANDS=guest.commands()+value['original_uart_commands']; uart=[]; server=fixture.Fixture()
        try:
            with server:
                command=guest.vm_command(args.qemu,kernel,ROOT/item['volume']['disk'],server.port,'max')
                def on_line(line): uart.append(line); server.on_line(line)
                try: result=guest.capture.capture_vm(app,command,35,on_line)
                except BaseException as error:
                    result=guest.retained.failed_capture_result(error,guest.capture.capture_vm.__code__)
                    if result is None: raise
                    item['capture_exception']=dict(type=type(error).__name__,message=str(error))
        except BaseException as error:
            save(folder/'failed-capture.json',dict(item=item,backend_events=server.events,fixture_errors=server.errors,uart=''.join(uart),
                exception=dict(type=type(error).__name__,message=str(error)))); raise
        item.update(run=result,uart=''.join(uart),requested_command=command,port=server.port,backend_events=server.events,
            fixture_errors=server.errors,signals=server.signals,peer_closed=server.peer_closed)
        frames=[bytes.fromhex(e['hex']) for e in server.events if e['direction']=='RX' and len(bytes.fromhex(e['hex'])) in (94,102)]
        item['trigger_sha256']=guest.sha(frames[-1]) if frames else None
        item['failure_prefix_wire']=wire.verify_failure_prefix(result['stdout'],server.events)
        item['failure_prefix_controls']=wire.failure_prefix_controls(result['stdout'],server.events)
        save(folder/'observation.json',item); mutation_guard(item); build_guard(item); run_guard(item)
        value['cases'].append(item); value['guest_boots']+=1; save(output/('progress-'+case['name']+'.json'),value)
        require(value['source']==guest.snapshot(),'echo6-negative-same-production-through-boot')
        print('ECHO6_RX_GUEST_CONTROL_OK name='+case['name']+' exit=35 assertion='+case['assertion'],flush=True)
    value['status']='designated_guest_failures'; validate_controls(value); save(output/'controls.json',value)
    return value
