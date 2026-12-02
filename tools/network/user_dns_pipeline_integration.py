"""Formal C SDK DNS pipeline and explicit Rust fixture-wiring integration.

The prior DHCP receipt supplies historical shared tests, never a fresh rerun.
Default is read-only verification. Only --full compiles and starts QEMU.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode=True
import census
import user_dns_pipeline_ring3_acceptance as p

n,s,u,ROOT=p.n,p.s,p.u,p.ROOT
OUT=ROOT/'target/network-user-dns-pipeline-integration'
RECEIPT=ROOT/'docs/network-user-dns-pipeline-acceptance-2026-12-02.json'
DHCP='docs/network-dhcp-acceptance-2026-12-02.json'
SCHEMA='elara.network-user-dns-pipeline-integration.v1'
ADDITIONS=frozenset([
    'src/user_runtime/sdk/net/pipeline/mod.c','src/user_runtime/sdk/net/pipeline/tests.c',
    'src/user_runtime/apps/net_dns_pipeline/mod.c','src/user_runtime/apps/net_dns_pipeline/tests.c',
    'tools/network/user_dns_pipeline_acceptance.py','tools/network/user_dns_pipeline_ring3_acceptance.py',
    'tools/network/user_dns_pipeline_wire.py','tools/network/user_dns_pipeline_integration.py',
])


def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def module_contracts():
    paths=['src/user_runtime/sdk/net/pipeline/README.md','src/user_runtime/apps/net_dns_pipeline/README.md',
           'src/user_runtime/sdk/net/nss/README.md','src/user_runtime/sdk/net/resolver/README.md']
    n.require(all((ROOT/name).is_file() for name in paths),'all four current module contracts exist')
    return {name:sha(ROOT/name) for name in paths}


def historical(receipt):
    result={path.relative_to(ROOT).as_posix():sha(path)
            for path in sorted((ROOT/'docs').glob('network*-acceptance*.json'))
            if path.resolve()!=receipt.resolve()}
    n.require(len(result)>=38 and DHCP in result,'all prior raw receipts including formal DHCP')
    return result


def remove_once(raw,text):
    pattern=text.replace('\n','\r\n').encode() if b'\r\n' in raw else text.encode()
    n.require(raw.count(pattern)==1,'one exact bounded fixture-only source addition')
    return raw.replace(pattern,b'',1)


def source_delta(previous,current):
    old,new=previous['entries'],current['entries']
    n.require(set(old)<=set(new) and set(new)-set(old)==ADDITIONS,'only eight declared pipeline source/runner additions')
    changed={name for name in old if old[name]!=new[name]}
    allowed={'README.md','docs/network.md','src/user_runtime/sdk/net/net.h',
             'src/user_runtime/baremetal/Cargo.toml','src/user_runtime/baremetal/main.rs'}
    n.require(changed<=allowed,'C SDK plus explicit fixture wiring; original shared production stays frozen')
    manifest='src/user_runtime/baremetal/Cargo.toml'
    raw=(ROOT/manifest).read_bytes()
    raw=remove_once(raw,'network-user-dns-pipeline-probe = ["network-user-dns-probe"]\n'
        'network-user-dns-pipeline-deny-control = ["network-user-dns-pipeline-probe", "network-user-dns-deny-control"]\n')
    n.require(hashlib.sha256(raw).hexdigest()==old[manifest],'only two bounded fixture Cargo features')
    main='src/user_runtime/baremetal/main.rs';raw=(ROOT/main).read_bytes()
    raw=remove_once(raw,'        } else if cfg!(feature = "network-user-dns-pipeline-probe") {\n'
        '            "ring3_dns_persistent_pipeline_permission_cancel_reclaim"\n')
    raw=remove_once(raw,'        } else if cfg!(feature = "network-user-dns-pipeline-probe") {\n'
        '            let deny: &[u8] = if cfg!(feature = "network-user-dns-pipeline-deny-control") {\n'
        '                b"1"\n            } else {\n                b"0"\n            };\n'
        '            &[\n                b"network",\n                b"dns-pipeline",\n                role,\n'
        '                ready_text.as_bytes(),\n                deny,\n            ]\n')
    n.require(hashlib.sha256(raw).hexdigest()==old[main],'only fixture argv/PASS dispatch, no kernel policy change')
    header='src/user_runtime/sdk/net/net.h';raw=(ROOT/header).read_bytes()
    n.require(raw.count(b', EL_NET_BUSY, EL_NET_CANCELLED')==1,'two new terminal SDK results')
    raw=raw.replace(b', EL_NET_BUSY, EL_NET_CANCELLED',b'',1)
    begin=raw.index(b'/* Explicit caller-owned TCP53 connection;')
    end=raw.index(b'el_net_result el_net_http_request(',begin)
    raw=raw[:begin]+raw[end:]
    n.require(hashlib.sha256(raw).hexdigest()==old[header],'only pipeline SDK declarations, no EDNS or unrelated ABI')
    return dict(added=sorted(ADDITIONS),changed=sorted(changed),shared_production_changed=False,
                rust_changes='two fixture features and argv/PASS dispatch only')


def inherited(source,history):
    value=json.loads((ROOT/DHCP).read_text(encoding='utf-8'))
    n.require(value['schema']=='elara.network-dhcp-integration.v1' and value['status']=='milestone_passed'
        and value['shared_tests']==811 and value['dhcp_core_tests']==28 and value['dhcp_controls']==10
        and value['full_guest_boots']==4 and value['dhcp_ring3_verified'] is False,'accepted bounded DHCP baseline')
    n.require(all(history.get(name)==digest for name,digest in value['historical_receipts'].items()),
              'all DHCP-predecessor receipt hashes remain raw-byte identical')
    delta=source_delta(value['source'],source)
    # These validators replay recorded evidence only. They execute no compiler/VM
    # and deliberately do not require the older whole-source freeze to be current.
    import dhcp_integration as dhcp
    e=value['evidence'];dependency=e['dependency']
    n.require(dependency['exit']==0 and dependency['protocol']['version']=='0.14.0'
        and dependency['protocol']['name']=='smoltcp'
        and not {'alloc','std','default','phy-raw_socket','phy-tuntap_interface'}.intersection(
            dependency['protocol']['features']) and e['dhcp_formatting']['exit']==0,
        'historical strict DHCP formatting and pinned host-free dependency')
    names=dhcp.validate_shared(e['shared'])
    dhcp.validate_core(e['dhcp'],names);dhcp.validate_guests(e['compatibility'],value['source'])
    n.require(census.TOTAL==811 and e['shared']['test_groups']==census.GROUPS,'unchanged inherited exact shared census')
    return dict(receipt=DHCP,sha256=history[DHCP],source_sha256=value['source']['sha256'],
                shared_tests=811,shared_rerun=False,recorded_dhcp_boots=4,fresh_dhcp_boots=0,delta=delta)


def private_command(command,kernel):
    n.require(command and Path(command[0]).name.lower()=='qemu-system-x86_64.exe','actual original QEMU executable')
    hubs=[]
    for index,arg in enumerate(command):
        n.require(not str(arg).startswith(('-netdev=','-nic=','-net=')),
                  'no alternate unvalidated network option spelling')
        if arg=='-netdev':
            n.require(index+1<len(command),'complete netdev argument');hubs.append(command[index+1])
        if arg in ['-nic','-net']:
            n.require(index+1<len(command) and command[index+1]=='none','no implicit host networking')
    n.require(hubs==['hubport,id=n0,hubid=0','hubport,id=n1,hubid=0'] and '-nic' in command,'only original private hub ports')
    n.require(command.count('-kernel')==1 and Path(command[command.index('-kernel')+1]).resolve()==kernel.resolve(),
              'executed exact built kernel')


def artifact(name):
    path=(ROOT/name).resolve()
    n.require(path.is_relative_to((ROOT/'target').resolve()) and path.is_file(),'existing artifact inside target')
    return path


def capture_observed(original,command,expected,on_line,path,identity):
    lines=[]
    def observe(line):
        lines.append(line)
        if on_line is not None:on_line(line)
    value=dict(schema='elara.network-pipeline-boot-observation.v1',identity=identity,
        requested_command=list(map(str,command)),expected_exit=expected)
    try:
        result=original(command,expected,observe)
    except BaseException as error:
        value.update(status='capture_raised',uart=''.join(lines),
            uart_complete=False,exit_code=None,actual_serial_command=None,
            exception=dict(type=type(error).__name__,message=str(error)))
        persist_observation(path,value)
        raise
    value.update(status='capture_returned',result=result,uart=''.join(lines))
    persist_observation(path,value)
    return result


def persist_observation(path,value):
    with path.open('x',encoding='utf-8',newline='\n') as output:
        json.dump(value,output,ensure_ascii=False,indent=2);output.write('\n')
        output.flush();os.fsync(output.fileno())
    n.require(json.loads(path.read_text(encoding='utf-8'))==value,'immediate boot observation JSON roundtrip')
    print('PIPELINE_BOOT_OBSERVATION',path.relative_to(ROOT).as_posix(),value['status'],flush=True)


def validate_native(e):
    for entry,marker in [(e['sdk_native'],'USER_DNS_PIPE_NATIVE_OK cases=78 transport=modeled_only'),
        (e['fixture_native'],'DNS_PIPE_FIXTURE_NATIVE_OK cases=26 modeled_helpers_only=1'),
        (e['sdk_legacy'],'USER_DNS_NATIVE_OK cases=20 transport=modeled_only'),
        (e['sdk_legacy']['legacy'],'NET_NATIVE_TESTS_OK groups=5 hostile_cases=8192 transport=modeled_only')]:
        n.require(entry['build']['exit']==entry['tests']['exit']==0 and marker in entry['tests']['output'],'actual recorded SDK/fixture/legacy execution')
    n.require(e['sdk_native']['cases']==78 and e['fixture_native']['cases']==26 and len(e['sdk_controls'])==8,'exact new bounded native census')
    lifecycle=e['fixture_native']['server_lifecycle']
    n.require(lifecycle['build']['exit']==lifecycle['tests']['exit']==0
        and 'DNS_PIPE_SERVER_NATIVE_OK scenarios=4 checks=502 production_server=1 transport=modeled_only' in lifecycle['tests']['output']
        and lifecycle['scenarios']==4 and lifecycle['production_server'] is True
        and lifecycle['transport']=='modeled_only' and lifecycle['fresh_boots']==0,
        'actual production server executes four modeled deferred-UDP lifecycle scenarios')
    close_control=e['fixture_native']['server_lifecycle_control']
    n.require(close_control['name']=='udp-close-before-confirmation'
        and close_control['guard']=='PIPE_SERVER_ASSERT delivered==1&&!dropped&&done_reads==1'
        and close_control['synthetic_only'] is True and close_control['fresh_boots']==0,
        'restore original premature-close path, not a new kernel or network model claim')
    controls=[*e['sdk_controls'],e['diagnostic_control'],close_control]
    n.require(len({c['name'] for c in controls})==10,'eight SDK, one diagnostic and one server lifecycle control')
    for control in controls:
        n.require(control['build']['exit']==0 and control['tests']['exit']==1 and control['guard'] in control['tests']['output'],
                  'compiled then designated production assertion failed')
    n.require(e['synthetic_oracle']==p.wire.selftest() and all(x['synthetic_only'] is True for x in e['synthetic_oracle']),
              'independent synthetic-only oracle checks, never guest boots')
    app=e['app'];raw=artifact(app['artifact']).read_bytes()
    n.require(app['build']['exit']==0 and p.elf_audit(raw)==app['elf'] and p.elf_controls(raw)==app['elf_controls'],
              'actual strict standalone SDK/fixture ELF and its audit controls')
    n.require(app['runtime']==p.runtime_identity(p.SDK/'runtime.c') and app['runtime']['external'] is False,
              'only original local compiler-memory ABI, no external adapter')


def validate_guests(groups,source,mode,app):
    n.require(len(groups)==2 and [x['denied'] for x in groups]==[False,True],'one allowed and one denied image')
    a=u.users(Path('unused-qemu'),Path('unused-zig'));scenarios=a.SCENARIOS.copy()
    scenarios.insert(scenarios.index('smp_ring3_preemption_migration_reclaim')+1,u.ASYNC)
    extra=[*u.EXTRA,p.wire.PASS];boots=0
    for group in groups:
        denied=group['denied'];build=group['build'];batch=group['boots']
        feature='network-user-dns-pipeline-deny-control' if denied else 'network-user-dns-pipeline-probe'
        features=[feature]+(['network-msix-probe'] if mode=='msix' else [])
        n.require(group['mode']==mode and build['source']==source and build['features']==features
            and build['build']['exit_code']==build['clippy']['exit_code']==0,'same-source strict role-specific kernel build')
        kernel=artifact(build['artifact']['path']);kernel_elf=artifact(group['kernel_elf']['path'])
        n.require(sha(kernel)==build['artifact']['sha256']==batch['kernel_sha256']
            and sha(kernel_elf)==group['kernel_elf']['sha256'] and s.entry_layout(kernel_elf)==group['entry_layout'],
            'same built kernel binary/ELF and executable IRQ/context entry layout')
        raw=artifact(group['app_artifact']).read_bytes()
        n.require(p.elf_audit(raw)==group['app']==app and len(group['entry_layout']['executable_entries'])>20,
                  'each boot uses byte-identical strict Ring3 network ELF')
        n.require(batch['mode']==mode and batch['cpu']=='max' and batch['failure'] is None
            and batch['scenarios']==scenarios and batch['extra']==extra and len(batch['runs'])==2,'complete original fresh/reboot pair')
        n.require(group['preflight']==dict(private_hub_only=True,checked_starts=2),
                  'private network command checked before each actual startup')
        n.require(len(group['boot_records'])==2,'both boot observations persisted immediately')
        for index,run in enumerate(batch['runs']):
            observation=json.loads(artifact(group['boot_records'][index]).read_text(encoding='utf-8'))
            identity=dict(denied=denied,mode=mode,ordinal=index+1,
                source_sha256=source['sha256'],kernel_sha256=build['artifact']['sha256'],app_sha256=app['sha256'])
            n.require(observation['schema']=='elara.network-pipeline-boot-observation.v1'
                and observation['identity']==identity and observation['status']=='capture_returned'
                and observation['expected_exit']==33
                and all(observation['result'][key]==run[key] for key in observation['result'])
                and run['stdout'].startswith(observation['uart']),
                'immediate observation preserves original complete capture and its exact build identity')
            text=run['stdout'];passes=re.findall(r'^PASS (\S+)',text,re.M)
            n.require(run['exit_code']==33 and 'USER_ACCEPTANCE_OK' in text and not a.kernel_failed(text),'full original guest success')
            n.require([x for x in passes if x not in extra]==scenarios and all(passes.count(x)==1 for x in extra),
                      'every original scenario and all pipeline/IRQ/resource gates')
            n.require('DEVICE_ASYNC_SUBMITTED 2' in text and 'DEVICE_ASYNC_COMPLETED 2 irq=' in text
                and 'CONTEXT_MODE xsave-avx' in text,'original block IRQ and CPU context path')
            n.require(('DATA_CREATED' if index==0 else 'DATA_RETAINED') in text
                and (index==0 or 'DATA_CREATED' not in text),'original persistent fresh/reboot data')
            expected=dict(raw_irq=u.wire(text,mode),pipeline=p.wire.verify(text,denied),wire_controls=p.wire.controls(text,denied))
            n.require(run['independent_wire']==expected,'independent original captured wire, charge and lifecycle re-decode')
            private_command(run['command'],kernel);boots+=1
    n.require(boots==4 and len(s.qemu_runs(groups))==4,'exactly four new full original guest boots')


def validate(value,receipt):
    n.require(value['schema']==SCHEMA and value['status']=='milestone_passed','formal pipeline integration receipt')
    n.require(value['source']==u.snapshot(),'exact complete current source freeze')
    n.require(value['module_contracts']==module_contracts(),'exact four module README contract freeze')
    history=historical(receipt);n.require(value['historical_receipts']==history,'every prior raw network receipt remains intact')
    n.require(value['inherited_dhcp']==inherited(value['source'],history),'explicit unchanged historical shared evidence and current narrow delta')
    e=value['evidence'];validate_native(e);validate_guests(e['guests'],value['source'],value['mode'],e['app']['elf'])
    n.require(value['mode'] in ['intx','msix'] and value['full_guest_boots']==4 and value['sdk_native_cases']==78
        and value['fixture_native_cases']==26 and value['sdk_controls']==8 and value['diagnostic_controls']==1
        and value['server_lifecycle_scenarios']==4 and value['server_lifecycle_checks']==502 and value['server_lifecycle_controls']==1
        and value['shared_tests_rerun']==0 and value['shared_tests_inherited']==811 and value['public_network_connections']==0
        and value['host_network_configuration_changes'] is False and value['private_hub_only'] is True
        and value['dnssec_validated'] is False and value['external_dns_interoperability'] is False,'precise C SDK/private fixture scope')


def replay_controls(value,receipt):
    cases=['missing-original-pass','missing-reboot-data','duplicated-allowed-role','wrong-build-source',
           'foreign-kernel-command','missing-entry-layout','wrong-guest-elf','forged-boot-count',
           'changed-module-contract','missing-boot-observation']
    result=[]
    for name in cases:
        changed=copy.deepcopy(value);group=changed['evidence']['guests'][0];run=group['boots']['runs'][0]
        if name=='missing-original-pass':run['stdout']=run['stdout'].replace('PASS unified_boot_pool','HIDDEN unified_boot_pool',1)
        elif name=='missing-reboot-data':
            second=group['boots']['runs'][1];second['stdout']=second['stdout'].replace('DATA_RETAINED','HIDDEN_DATA',1)
        elif name=='duplicated-allowed-role':changed['evidence']['guests'][1]['denied']=False
        elif name=='wrong-build-source':group['build']['source']={'sha256':'0'*64}
        elif name=='foreign-kernel-command':run['command'][run['command'].index('-kernel')+1]=str(ROOT/'target/foreign-kernel.bin')
        elif name=='missing-entry-layout':group['entry_layout']={}
        elif name=='wrong-guest-elf':group['app']['sha256']='0'*64
        elif name=='forged-boot-count':changed['full_guest_boots']=8
        elif name=='changed-module-contract':changed['module_contracts']['src/user_runtime/sdk/net/pipeline/README.md']='0'*64
        else:group['boot_records']=[]
        n.require(changed!=value,'nonempty recorded receipt control')
        try:validate(changed,receipt)
        except (AssertionError,KeyError,ValueError):result.append(name)
        else:raise AssertionError('ineffective formal replay guard: '+name)
    return dict(synthetic_only=True,source='mutated_recorded_receipt',fresh_boots=0,rejected=result)


def guest(args,denied):
    a=p.users(args);output=OUT/args.mode/('denied' if denied else 'allowed')
    feature='network-user-dns-pipeline-deny-control' if denied else 'network-user-dns-pipeline-probe'
    features=[feature]+(['network-msix-probe'] if args.mode=='msix' else [])
    binary=a.build_kernel(output=output,features=features)
    build=json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    kernel_elf=output/'kernel/x86_64-unknown-none/release/elara-user-kernel'
    layout=s.entry_layout(kernel_elf)
    app_path=output/'users/network';app=p.elf_audit(app_path.read_bytes())
    original=a.capture_vm;checked=[];records=[]
    def private_vm(command,expected,on_line=None):
        private_command(list(map(str,command)),binary)
        n.require(Path(command[0]).resolve()==args.qemu.resolve()
            and sha(binary)==build['artifact']['sha256'],'exact selected QEMU and frozen kernel before startup')
        checked.append(True)
        path=output/('boot-observation-'+str(len(checked))+'.json')
        identity=dict(denied=denied,mode=args.mode,ordinal=len(checked),
            source_sha256=build['source']['sha256'],kernel_sha256=build['artifact']['sha256'],app_sha256=app['sha256'])
        result=capture_observed(original,command,expected,on_line,path,identity)
        records.append(path.relative_to(ROOT).as_posix())
        return result
    a.capture_vm=private_vm
    boots=p.guests(a,binary,output,args.mode,denied)
    n.require(len(checked)==2,'both fresh/reboot startups passed private hub preflight')
    return dict(denied=denied,mode=args.mode,build=build,entry_layout=layout,app=app,boot_records=records,
                app_artifact=app_path.relative_to(ROOT).as_posix(),boots=boots,
                preflight=dict(private_hub_only=True,checked_starts=len(checked)),
                kernel_elf=dict(path=kernel_elf.relative_to(ROOT).as_posix(),sha256=sha(kernel_elf)))


def main():
    global OUT
    parser=argparse.ArgumentParser(description=__doc__);mode=parser.add_mutually_exclusive_group()
    mode.add_argument('--full',action='store_true');mode.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--receipt',type=Path,default=RECEIPT);parser.add_argument('--output-dir',type=Path,default=OUT)
    platform=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--zig',type=Path,default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--qemu',type=Path,default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--mode',choices=['intx','msix'],default='intx')
    args=parser.parse_args();receipt=(args.verify_receipt or args.receipt).resolve();OUT=args.output_dir.resolve()
    n.require(receipt.is_relative_to(ROOT.resolve()),'receipt inside this workspace')
    if not args.full:
        value=json.loads(receipt.read_text(encoding='utf-8'));validate(value,receipt)
        n.require(value['replay_controls']==replay_controls(value,receipt),'same synthetic-only formal replay controls')
        print('USER_DNS_PIPE_INTEGRATION_RECEIPT_OK sdk=78 fixture=26 controls=8 diagnostic=1 server_scenarios=4 server_checks=502 server_controls=1 recorded_boots=4 fresh_boots=0 inherited_shared=811 rerun_shared=0 sha256='+sha(receipt),flush=True);return
    n.require(not receipt.exists() and receipt.parent==(ROOT/'docs').resolve(),'new formal docs receipt only; never overwrite')
    n.require(OUT.is_relative_to((ROOT/'target').resolve()) and not OUT.exists(),'fresh output directory inside target')
    n.require(args.zig.is_file() and args.qemu.is_file(),'existing verified Zig and QEMU tools')
    args.runtime_source=(p.SDK/'runtime.c').resolve();runtime=p.runtime_identity(args.runtime_source)
    before,history,contracts=u.snapshot(),historical(receipt),module_contracts();baseline=inherited(before,history)
    OUT.mkdir(parents=True);p.OUT=OUT
    previous=p.pipeline.OUT;p.pipeline.OUT=OUT/'sdk-native';p.pipeline.OUT.mkdir(parents=True)
    try:e=dict(sdk_native=p.pipeline.native(args.zig),sdk_controls=p.pipeline.controls(args.zig),sdk_legacy=p.pipeline.legacy(args.zig))
    finally:p.pipeline.OUT=previous
    e['fixture_native']=p.native_fixture(args.zig);e['diagnostic_control']=p.logging_control(args.zig);e['synthetic_oracle']=p.wire.selftest()
    e['app']=p.build_app(args,OUT/'app');e['app']['artifact']=(OUT/'app/network').relative_to(ROOT).as_posix()
    e['guests']=[guest(args,denied) for denied in [False,True]]
    n.require(before==u.snapshot() and history==historical(receipt) and contracts==module_contracts()
        and runtime==p.runtime_identity(args.runtime_source),
              'all source, four module contracts, original runtime and historical raw receipts stayed frozen')
    value=dict(schema=SCHEMA,status='milestone_passed',source=before,module_contracts=contracts,
        historical_receipts=history,inherited_dhcp=baseline,
        evidence=e,mode=args.mode,full_guest_boots=4,sdk_native_cases=78,fixture_native_cases=26,sdk_controls=8,diagnostic_controls=1,
        server_lifecycle_scenarios=4,server_lifecycle_checks=502,server_lifecycle_controls=1,
        shared_tests_inherited=811,shared_tests_rerun=0,public_network_connections=0,host_network_configuration_changes=False,
        private_hub_only=True,dnssec_validated=False,external_dns_interoperability=False,
        scope='bounded C SDK persistent/pipelined TCP DNS plus explicit baremetal Cargo feature and main argv/PASS Rust wiring; four full private-hub Ring3 fixtures; original 811 shared tests inherited from DHCP, not rerun',
        not_verified=['public DNS server interoperability','user EDNS/DNSSEC validation','automatic NSS persistent-connection integration',
                      'physical hardware or full SMP network scaling','complete network subsystem'])
    validate(value,receipt);value['replay_controls']=replay_controls(value,receipt)
    with receipt.open('x',encoding='utf-8',newline='\n') as output:
        json.dump(value,output,ensure_ascii=False,indent=2);output.write('\n');output.flush();os.fsync(output.fileno())
    n.require(json.loads(receipt.read_text(encoding='utf-8'))==value,'complete formal JSON roundtrip')
    print('USER_DNS_PIPE_INTEGRATION_MILESTONE_OK sdk=78 fixture=26 controls=8 diagnostic=1 server_scenarios=4 server_checks=502 server_controls=1 boots=4 inherited_shared=811 rerun_shared=0',flush=True)


if __name__=='__main__':main()
