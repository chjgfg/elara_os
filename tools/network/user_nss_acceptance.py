"""Explicit bounded Elara NSS config through original VFS and network grants."""
from __future__ import annotations
import argparse
import ast
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
sys.dont_write_bytecode=True
import build_cache
import user_dns_acceptance as prior
import user_dns_records as records
n,s,u,ROOT=prior.n,prior.s,prior.u,prior.ROOT
OUT=ROOT/'target/network-user-nss'
NET=ROOT/'src/user_runtime/sdk/net'
SCHEMA='elara.network-user-nss.v2'
CACHE_KEYS=('CARGO_TARGET_DIR','CARGO_INCREMENTAL','TEMP','TMP','TMPDIR',
            'ZIG_GLOBAL_CACHE_DIR','ZIG_LOCAL_CACHE_DIR')
CONTROL_CASES=[
        ('validate-before-root-dot','nss','el_net_result result=el_net_dns_query(out,0,query,sizeof(query),&used);',
         "if(out[s.n-1]=='.')out[s.n-1]=0;el_net_result result=el_net_dns_query(out,0,query,sizeof(query),&used);",
         'NSS_ASSERT lookup("LOCAL.ELARA..",&ip)==EL_NET_INVALID&&!dns_calls'),
        ('unusable-partial-config','nss', '!c->ready||','', 'NSS_ASSERT lookup("local.elara",&ip)==EL_NET_INVALID&&!dns_calls'),
        ('permission-must-stop-nss','nss','if(result!=EL_NET_NO_ADDRESS)return result;',
         'if(result==EL_NET_OK)return result;', 'NSS_ASSERT lookup("local.elara",&ip)==EL_NET_PERMISSION'),
        ('hosts-bound-must-not-silently-truncate','nss','if(c->names==EL_NET_NSS_NAMES)return EL_NET_TOO_BIG;',
         'if(c->names==EL_NET_NSS_NAMES)return EL_NET_OK;', 'NSS_ASSERT load(1000)==EL_NET_TOO_BIG&&!config.ready'),
        ('original-vfs-read-bound','nss','if(count>256)count=256;',
         '', 'NSS_ASSERT c<=256'),
        ('tc-question-identity','resolver','el_net_result identity=truncated_for(host,c->nonce,wire,p,(el_u64)count);',
         'el_net_result identity=((void)truncated_for,EL_NET_OK);', 'DNS_RESOLVER_ASSERT resolve(WRONG_QUESTION'),
        ('tcp-body-capacity','resolver','if(size>cap)return closed(fd,EL_NET_TOO_BIG,r);',
         'if(size>65535)return closed(fd,EL_NET_TOO_BIG,r);','DNS_RESOLVER_ASSERT resolve(LARGE_LENGTH'),
        ('typed-tcp-permission','resolver','return error==-13?EL_NET_PERMISSION:EL_NET_IO;',
         'return EL_NET_IO;','DNS_RESOLVER_ASSERT resolve(DENY_TCP'),
    ]


def environment(cache_root=build_cache.CACHE_ROOT):
    return records.environment(cache_root)


def cache_contract(cache_root=build_cache.CACHE_ROOT):
    actual=environment(cache_root)
    return dict(root=str(build_cache.checked_cache(cache_root)),
                compiler_environment={key:actual[key] for key in CACHE_KEYS})


def execution_context(output,zig,qemu,mode,cache_root):
    return dict(root=str(ROOT.resolve()),output_dir=str(Path(output).resolve()),
                zig=str(Path(zig).resolve()),qemu=str(Path(qemu).resolve()),
                python=str(Path(sys.executable).resolve()),mode=mode,
                cache_root=str(build_cache.checked_cache(cache_root)))


def validate_context(context,cache):
    expected=execution_context(context['output_dir'],context['zig'],context['qemu'],
                               context['mode'],context['cache_root'])
    output=Path(context['output_dir'])
    n.require(context==expected and context['cache_root']==cache['root']
              and ROOT.resolve()/'target' in output.parents and context['mode'] in ['intx','msix']
              and Path(context['zig']).is_file(),
              '[execution-context] canonical current root, selected compiler and output under original target')
    return output


def assertion_marker(program,guard):
    prefix,unused=guard.split(' ',1)
    candidates=[]
    for match in re.finditer(r'\b(?:CHECK|CASE)\(',program):
        begin=program.rfind('\n',0,match.start())+1
        if program[begin:match.start()].lstrip().startswith('#'):continue
        start=match.end();depth=1;quote=None;escaped=False
        for end in range(start,len(program)):
            char=program[end]
            if quote:
                if escaped:escaped=False
                elif char==chr(92):escaped=True
                elif char==quote:quote=None
            elif char in [chr(34),chr(39)]:quote=char
            elif char=='(':depth+=1
            elif char==')':
                depth-=1
                if not depth:break
        n.require(depth==0,'bounded designated C assertion expression')
        expression=' '.join(program[start:end].split())
        marker=prefix+' '+expression
        if marker.startswith(guard):
            candidates.append(marker+' line='+str(program.count('\n',0,match.start())+1))
    n.require(len(candidates)==1,'[exact-marker] one current generated-source assertion for '+guard)
    return candidates[0]


def control_program(case):
    name,kind,old,new,guard=case
    source=(NET/kind/'mod.c').read_text(encoding='utf-8')
    n.require(source.count(old)==1,'unique unchanged original code guard: '+name)
    override={'src/user_runtime/sdk/net/'+kind+'/mod.c':source.replace(old,new,1)}
    return native_source(override) if kind=='nss' else prior.native_source(override)


def scenarios():
    tree=ast.parse((ROOT/'tools/user_runtime/acceptance.py').read_text(encoding='utf-8'))
    assignments=[node for node in tree.body if isinstance(node,ast.Assign)
                 and any(isinstance(target,ast.Name) and target.id=='SCENARIOS' for target in node.targets)]
    n.require(len(assignments)==1,'one literal original SCENARIOS assignment without importing guest tools')
    values=ast.literal_eval(assignments[0].value)
    anchor='smp_ring3_preemption_migration_reclaim'
    n.require(isinstance(values,list) and len(values)==19
              and all(isinstance(item,str) for item in values) and len(set(values))==19
              and values.count(anchor)==1,'original 19 unique scenarios and exact async insertion anchor')
    values.insert(values.index(anchor)+1,u.ASYNC)
    return values


CANDIDATE_OVERRIDES={}

def native_source(overrides=None):
    selected=dict(CANDIDATE_OVERRIDES);selected.update(overrides or {});overrides=selected
    def read(path):return overrides.get(path.relative_to(ROOT).as_posix(),path.read_text(encoding='utf-8'))
    resolver=read(NET/'resolver/mod.c').replace('#include "../net.h"','')
    nss=read(NET/'nss/mod.c').replace('#include "../net.h"','')
    entropy=read(ROOT/'src/user_runtime/sdk/entropy/entropy.h').replace('#include "../elara.h"','')
    nss=nss.replace('#include "../../entropy/entropy.h"',entropy)
    tests=read(NET/'nss/tests.c').replace('#include "../net.h"','')
    # Preserve the actual SDK path-normalizing open wrapper, not a fake direct VFS open.
    runtime=read(ROOT/'src/user_runtime/sdk/runtime.c')
    open_wrapper=next(line for line in runtime.splitlines() if line.startswith('el_i64 el_open('))
    zero_wrapper=re.search(r'void \*el_memset\([\s\S]*?\n}',runtime).group()
    overrides['src/user_runtime/sdk/net/tests.c']='\n'.join([open_wrapper,zero_wrapper,resolver,nss,tests])
    return prior.old.native_source(overrides)


def native(zig,env=None):
    actual=environment() if env is None else dict(env)
    program=native_source();exe=OUT/'native-tests.exe'
    build=records.compile_native(zig,exe,program,actual)
    tests=n.run([str(exe.resolve())],env=actual)
    marker='USER_NSS_NATIVE_OK cases=42 transport=modeled_only'
    records.exact_marker(tests['output'],marker)
    return dict(build=build,tests=tests,cases=42,source_sha256=records.source_identity(program)['sha256'],
                expected_marker=marker)


def controls(zig,env=None):
    actual=environment() if env is None else dict(env)
    results=[]
    for case in CONTROL_CASES:
        name,kind,old,new,guard=case
        program=control_program(case);marker=assertion_marker(program,guard)
        exe=OUT/('control-'+name+'.exe')
        build=records.compile_native(zig,exe,program,actual)
        tests=n.run([str(exe.resolve())],expected=1,env=actual)
        records.exact_marker(tests['output'],marker)
        results.append(dict(name=name,guard=marker,build=build,tests=tests,expected_marker=marker,
                            source_sha256=records.source_identity(program)['sha256']))
    return results


def users(qemu,zig,denied,cache_root=build_cache.CACHE_ROOT):
    a=prior.users(qemu,zig);original=a.build_users
    a.compiler_commands=[]
    def capture(command,*,env=None,expected=0,timeout=1800):
        actual=environment(cache_root)
        if env:actual.update(env)
        fixed=environment(cache_root)
        for key in CACHE_KEYS:actual[key]=fixed[key]
        result=n.run(command,env=actual,expected=expected,timeout=timeout)
        a.compiler_commands.append(dict(command=result['command'],
                                       compiler_environment={key:actual[key] for key in CACHE_KEYS}))
        return dict(command=result['command'],exit_code=result['exit'],stdout=result['output'],seconds=result['seconds'])
    a.capture=capture
    def build_users(root,output):
        original(root,output);sdk=root/'src/user_runtime/sdk'
        flags=[zig,'cc','-target','x86_64-linux-musl','-nostdlib','-ffreestanding',
               # Omit frame pointers in this no-unwind freestanding probe to retain the original 16 KiB image gate.
               '-fomit-frame-pointer','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone',
               # Keep the original 16 KiB loader gate: vectorized byte-memory
               # loops cost more code than scalar loops in this bounded probe.
               '-Oz','-fno-vectorize','-fno-slp-vectorize','-g0','-Werror','-Wall','-Wextra','-fPIC','-ffunction-sections','-fdata-sections',
               '-fvisibility=hidden','-shared','-DEL_NET_NSS_PROBE',
               '-Wl,-e,_start,--no-undefined,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
        if denied:flags.append('-DEL_NET_NSS_DENIED')
        a.capture([*flags,sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',
                   sdk/'net/dns/mod.c',sdk/'net/resolver/mod.c',sdk/'net/nss/mod.c',
                   root/'src/user_runtime/apps/net_dns/mod.c','-o',output/'users/network'])
        n.require((output/'users/network').stat().st_size<=16*1024,'unchanged original Ring3 ELF capacity')
    a.build_users=build_users;return build_cache.wrap_guest_capture(a,cache_root)


def config_disk(a,output,denied):
    path,volume,fixture=s.socket_disk(a,output);stream=io.BytesIO()
    files=[('etc/nsswitch.conf',b'hosts: files dns\n',0o444),
           ('etc/hosts',b'203.0.113.9 local.elara local-alias\n',0o444),
           ('etc/resolv.conf',b'nameserver 10.0.0.2\n',0 if denied else 0o444)]
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(volume),mode='r') as old:
            for member in old.getmembers():archive.addfile(member,old.extractfile(member))
        for name,body,mode in files:
            info=tarfile.TarInfo(name);info.size,info.mode,info.mtime=len(body),mode,0
            archive.addfile(info,io.BytesIO(body))
    volume=stream.getvalue();n.require(len(volume)<=1024*1024,'original boot archive capacity')
    with path.open('r+b') as f:f.seek(1024*1024);f.write(volume)
    return path,volume,fixture


def nss_wire(out,denied):
    direct='RING3_NSS_INDEPENDENT_DIRECT_PROBE_BEGIN'
    begin=direct if denied else 'RING3_NSS_DNS_BEGIN source=resolv.conf'
    n.require(out.count(begin)==1,'one actual declared operation boundary')
    before,after=out.split(begin,1)
    n.require('SOCKET_NIC_TX' not in before,'no network frame before explicit DNS phase')
    if denied:
        n.require('RING3_NSS_CONFIG_DENIED_OK file=resolv.conf errno=-13 no_dns=1' in before,
                  'actual original VFS denied config and unusable partial NSS state')
    else:
        for marker in ['RING3_NSS_FILES_OK host=LOCAL.ELARA. ipv4=203.0.113.9 no_dns=1',
                       'RING3_NSS_LITERAL_OK ipv4=203.0.113.10 no_dns=1']:
            n.require(before.count(marker)==1,'actual NSS source result before network')
    return dict(config_read_denied=denied,pre_dns_wire_frames=0,dns=prior.wire.verify(out,False),
                wire_controls=prior.wire.controls(out,False),
                limitation='denied NSS never resolves; separate direct API then runs original wire regression' if denied else None)


def guests(a,binary,output,mode,denied):
    old_disk,old_wire,extra=u.disk,u.wire,u.EXTRA
    def disk(app,out):
        u.disk=old_disk
        try:return config_disk(app,out,denied)
        finally:u.disk=disk
    def combined(out,mode):return dict(raw_irq=old_wire(out,mode),nss=nss_wire(out,denied))
    u.disk,u.wire,u.EXTRA=disk,combined,[*extra,'ring3_dns_udp_tc_tcp_explicit_permission_and_reclaim']
    try:return u.guests(a,binary,output,mode)
    finally:u.disk,u.wire,u.EXTRA=old_disk,old_wire,extra


def build(args,denied):
    a=users(args.qemu,args.zig,denied,args.cache_root);output=OUT/args.mode/('permission-denied' if denied else 'configured')
    features=['network-user-dns-probe']+(['network-msix-probe'] if args.mode=='msix' else [])
    binary=a.build_kernel(output=output,features=features)
    return dict(denied=denied,mode=args.mode,build=json.loads((output/'kernel-build.json').read_text(encoding='utf-8')),
                boots=guests(a,binary,output,args.mode,denied),compiler_commands=a.compiler_commands)


def validate(value,*,require_guests=False):
    n.require(value['schema']==SCHEMA and value['status']=='development_passed','strict new NSS execution schema')
    n.require(value['source']==u.snapshot(),'same complete current source freeze')
    n.require(value['cache']==cache_contract(value['cache']['root']),'original D cache and compiler temporary contract')
    context=value['execution'];output=validate_context(context,value['cache']);zig=context['zig']
    e=value['evidence'];native=e['native']
    n.require(native['cases']==42,'42 actual same-source NSS native boundary cases')
    records.validate_native(native,zig=zig,exe=output/'native-tests.exe',source=native_source(),
                            marker='USER_NSS_NATIVE_OK cases=42 transport=modeled_only',expected=0)
    checks=e['controls']
    n.require(len(checks)==len(CONTROL_CASES)==8
              and [item['name'] for item in checks]==[item[0] for item in CONTROL_CASES],
              'exact eight ordered original necessary code-guard controls')
    for item,case in zip(checks,CONTROL_CASES):
        program=control_program(case);marker=assertion_marker(program,case[4])
        n.require(item['guard']==marker,'[exact-marker] complete designated original business assertion')
        records.validate_native(item,zig=zig,exe=output/('control-'+case[0]+'.exe'),
                                source=program,marker=marker,expected=1)
    records.validate(e['records'],zig=zig,output=output/'records')
    batches=e.get('guests',[])
    n.require(len(batches)==(2 if require_guests else len(batches)) and len(batches) in [0,2],
              'zero native-only images or two complete guest images')
    if batches:n.require([item['denied'] for item in batches]==[False,True],'configured and denied image order')
    boots=0
    for item in batches:
        audit=item['compiler_commands']
        n.require(audit and all(command['compiler_environment']==value['cache']['compiler_environment'] for command in audit),
                  'all recorded compiler commands use original D cache and temporary paths')
        components=set()
        for command in audit:
            args=command['command']
            if args and args[0]=='cargo':
                n.require(args.count('--target-dir')==1,'explicit single original guest component target')
                destination=Path(args[args.index('--target-dir')+1]).resolve()
                n.require(destination.parent==build_cache.checked_cache(value['cache']['root'])
                          and destination.name in build_cache.FINAL_NAMES,'guest Cargo target inside original D cache')
                components.add(destination.name)
        n.require(components==set(build_cache.FINAL_NAMES),'all three original Cargo components use original D cache')
        n.require(len(item['boots']['runs'])==2,'fresh and persistent reboot on each image')
        for index,run in enumerate(item['boots']['runs']):
            n.require(run['exit_code']==33 and nss_wire(run['stdout'],item['denied'])==run['independent_wire']['nss'],
                      'independent recorded original guest DNS wire')
            n.require(('DATA_CREATED' if index==0 else 'DATA_RETAINED') in run['stdout'],
                      'original cold boot and same-disk persistent reboot')
            boots+=1
    n.require(boots==(4 if require_guests else boots) and boots in [0,4],'exact original complete boot count')
    n.require(value['host_network_configuration_changes'] is False and value['new_public_connections']==0,
              'private fixture execution changes no Windows configuration or public connection')
    return boots


def verify(path):
    value=json.loads(path.read_text(encoding='utf-8'));boots=validate(value)
    print('USER_NSS_RECEIPT_OK recorded_boots='+str(boots)+' fresh_boots=0 sha256='+hashlib.sha256(path.read_bytes()).hexdigest(),flush=True)


def main():
    global OUT
    p=argparse.ArgumentParser(description=__doc__)
    platform=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    p.add_argument('--zig',type=Path,default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    p.add_argument('--native-only',action='store_true')
    p.add_argument('--qemu',type=Path,default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    p.add_argument('--mode',choices=['intx','msix'],default='intx')
    p.add_argument('--verify-receipt',type=Path)
    p.add_argument('--output-dir',type=Path,default=OUT)
    p.add_argument('--cache-root',type=Path,default=build_cache.CACHE_ROOT)
    args=p.parse_args()
    OUT=args.output_dir.resolve()
    if args.verify_receipt:verify(args.verify_receipt);return
    n.require(args.zig.is_file(),'existing verified Zig')
    actual=environment(args.cache_root);cache=cache_contract(args.cache_root)
    context=execution_context(OUT,args.zig,args.qemu,args.mode,args.cache_root)
    OUT.mkdir(parents=True,exist_ok=True);before=u.snapshot()
    evidence=dict(native=native(args.zig,actual),controls=controls(args.zig,actual),
                  records=records.native(args.zig,OUT/'records',env=actual))
    if not args.native_only:
        n.require(args.qemu.is_file(),'existing verified QEMU')
        evidence['guests']=[build(args,denied) for denied in [False,True]]
    n.require(before==u.snapshot(),'unchanged complete source')
    value=dict(schema=SCHEMA,status='development_passed',source=before,evidence=evidence,cache=cache,execution=context,
               host_network_configuration_changes=False,new_public_connections=0)
    validate(value,require_guests=not args.native_only)
    path=OUT/('native.json' if args.native_only else args.mode+'.json');path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8'))==value,'complete JSON roundtrip')
    print('USER_NSS_ACCEPTANCE_OK native=42 controls=8 records=9 record_controls=1 entry=4 entry_controls=1 boots='+str(0 if args.native_only else 4),flush=True)


if __name__=='__main__':main()
