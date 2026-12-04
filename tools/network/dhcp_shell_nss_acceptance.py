"""Real production getent follows netd lease DNS in private QEMU Ethernet.

Only a 127.0.0.1 fixture is opened. No public connection or Windows network
configuration is used. The test coordinator contains no DNS client.
"""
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
sys.dont_write_bytecode=True
import build_cache
import dhcp_shell_nss_driver as driver
import dhcp_shell_nss_wire as wire
import netd_renewal_acceptance as renewal
import dhcp_shell_nss_fixture as fixture
import dhcp_shell_nss_control as control
import tcp_port_profile

ROOT=renewal.ROOT
require,sha,save=renewal.require,renewal.sha,renewal.save
CONFIG={
    'etc/nss-dns.conf':(b'dhcp 1 0\n',0o444),
    'etc/nsswitch.conf':(b'hosts: files dns\n',0o444),
    'etc/hosts':(b'203.0.113.9 local.elara\n',0o444),
    'etc/resolv.conf':(b'INVALID MUST NOT BE READ\n',0),
}
APP_PATHS={'netd':'bin/netd','net_cli':'bin/getent','net_cli_fixed':'lib/net-cli-fixed',
           'net_cli_dhcp':'lib/net-cli-dhcp','net_cli_result':'lib/net-cli-result','net_http':'lib/net-http',
           'net_http_dhcp':'lib/net-http-dhcp',
           'dhcp_shell_nss':'bin/dhcp_shell_nss'}
BUILT_NOT_INSTALLED=['net_http']
INSTALLED_APP_PATHS={key:name for key,name in APP_PATHS.items()
                     if key not in BUILT_NOT_INSTALLED}
ARCHIVE_SOURCE='src/user_runtime/archive.rs'
CAPACITY_TAG='original BootArchive regular-file capacity'
SCHEMA='elara.dhcp-shell-nss.v1'
STOP_SCHEMA='elara.dhcp-shell-nss.v2'
FEATURES=['network-netd-renewal-probe','network-netd-tcp-recovery-probe']
HTTP_IMAGES={'net_http':tcp_port_profile.profile,
             'net_http_dhcp':tcp_port_profile.dhcp_profile}


def http_command(zig,root,destination,profile,dhcp):
    """Exact shared strict production compile with an explicit trusted profile."""
    sdk=root/'src/user_runtime/sdk'
    executable=['-DEL_NET_HTTP_EXECUTABLE="/lib/net-http-dhcp"'] if dhcp else []
    return list(map(str,[*renewal.config.compiler_memory.flags(zig),
        *profile['compiler_flags'],*executable,sdk/'start.S',sdk/'runtime.c',
        sdk/'threads.c',sdk/'thread.S',sdk/'net/http/mod.c',
        sdk/'net/client/mod.c',root/'src/user_runtime/apps/net_http/mod.c',
        '-o',destination]))


def http_profiles(app,output):
    """Freeze actual common-builder commands and both public image profiles."""
    require(set(app.NET_CLI_BUILDS)==set(HTTP_IMAGES),
            'both actual strict HTTP image builds recorded')
    return {name:dict(profile=reader(),build=app.NET_CLI_BUILDS[name],
        image_sha256=sha(output/'users'/name))
        for name,reader in HTTP_IMAGES.items()}


def http_profile_guard(value):
    """Bind each built image to its original strict compile and grant."""
    require(set(value['http_profiles'])==set(HTTP_IMAGES),
            'both fixed and DHCP trusted HTTP profiles preserved')
    root=execution_root(value['execution_root'])
    for name,reader in HTTP_IMAGES.items():
        item=value['http_profiles'][name];build=item['build']
        require(item['profile']==reader() and
                item['image_sha256']==value['apps'][name]['sha256'],
                'actual built HTTP profile and exact image identity: '+name)
        command=build['command']
        require(build['exit_code']==0 and command==http_command(
            Path(command[0]),root,root/value['apps'][name]['path'],
            item['profile'],name=='net_http_dhcp'),
            'exact same-source strict production HTTP profile build: '+name)
    wide,narrow=[value['http_profiles'][name]['profile']
                 for name in HTTP_IMAGES]
    require((wide['first'],wide['last'],wide['candidates'])==(54000,54015,16)
            and (narrow['first'],narrow['last'],narrow['candidates'])==
            (54000,54001,2),
            'original fixed interval and unchanged DHCP two-port grant')


def cache_environment(cache_root):
    native=build_cache.checked_cache(cache_root)/'native'
    require(native.is_dir(),'reuse the existing D-drive native cache without creating another cache')
    return dict(ZIG_GLOBAL_CACHE_DIR=str(native),ZIG_LOCAL_CACHE_DIR=str(native),
                TEMP=str(native),TMP=str(native),TMPDIR=str(native))


def configure_build_cache(cache_root):
    environment=cache_environment(cache_root);os.environ.update(environment)
    # The inherited capture calls n.environment before applying caller env and
    # again for each temporary key. Do not invoke its C-tree mkdir branch.
    def existing_cache_environment():
        return dict(os.environ,CARGO_INCREMENTAL='0',**environment)
    renewal.config.n.environment=existing_cache_environment
    require(all(os.environ.get(key)==value for key,value in environment.items()),'actual inherited compiler temporary and Zig cache variables use only the existing D-drive native cache')
    require(all(renewal.config.n.environment()[key]==value for key,value in environment.items()),'capture environment uses the same frozen existing D-drive cache without creating another directory')
    return environment


def execution_root(value):
    root=Path(value)
    require(root.is_absolute() and str(root.resolve())==value,'canonical recorded absolute execution root')
    return root


def execution_path(root,path):
    root=execution_root(root);relative=Path(path)
    require(not relative.is_absolute() and relative.parts and '..' not in relative.parts and relative.as_posix()==path,'canonical relative historical source or artifact reference')
    return root/relative


def artifact(path):
    resolved=(ROOT/path).resolve()
    require(resolved.is_relative_to((ROOT/'target').resolve()) and resolved.is_file(),'actual artifact under this worktree target: '+str(path))
    return resolved


def archive_preflight(data):
    """Use the unchanged kernel's regular-file capacity before disk/VM/replay."""
    source=ROOT/ARCHIVE_SOURCE;text=source.read_text(encoding='utf-8')
    limits=re.findall(r'entries: \[Option<Entry>; (\d+)\]',text)
    require(limits==['32'],'unchanged original BootArchive entries field')
    require(0<len(data)<=1024*1024,'original one-MiB archive limit')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
        members=archive.getmembers()
        require(len(members)==len({m.name for m in members}),
                'no shadowed archive paths')
        require(all(m.type in (tarfile.REGTYPE,tarfile.AREGTYPE,tarfile.DIRTYPE)
                    for m in members),'only original supported USTAR member types')
        count=sum(m.isfile() for m in members)
    limit=int(limits[0]);require(count<=limit,CAPACITY_TAG)
    return dict(source=ARCHIVE_SOURCE,source_sha256=sha(source),
                regular_file_limit=limit,regular_files=count)


def member_info(member):
    """Checksum is recomputed by tarfile; preserve every semantic header value."""
    value=member.get_info();value.pop('chksum');return value


def capacity_controls(data,wide):
    """Restoring only the actual built wide worker must exceed the same gate."""
    kept=archive_preflight(data);stream=io.BytesIO();before=[]
    require(kept['regular_files']==32,'all original 32 DHCP installed files retained')
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as restored:
        with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
            for member in archive.getmembers():
                require(member.name!='lib/net-http','wide HTTP worker is built only in DHCP volume')
                payload=archive.extractfile(member).read() if member.isfile() else None
                before.append((member_info(member),payload))
                restored.addfile(member,io.BytesIO(payload) if payload is not None else None)
        member=tarfile.TarInfo('lib/net-http');member.mode,member.mtime,member.size=0o111,0,len(wide)
        restored.addfile(member,io.BytesIO(wide))
    changed=stream.getvalue()
    with tarfile.open(fileobj=io.BytesIO(changed),mode='r:') as archive:
        after=[(member_info(m),archive.extractfile(m).read() if m.isfile() else None)
               for m in archive.getmembers()]
    require(after[:-1]==before and after[-1]==(member_info(member),wide),
            'restore exactly one actual built wide worker; every other member byte and metadata unchanged')
    try:archive_preflight(changed)
    except AssertionError as error:
        require(str(error)==CAPACITY_TAG,'restored 33rd file reaches exact original capacity gate')
    else:raise AssertionError('accepted 33 files beyond original BootArchive capacity')
    return dict(kept_regular_files=32,restored_regular_files=33,
                restored_path='lib/net-http',wide_sha256=hashlib.sha256(wide).hexdigest(),
                rejected=CAPACITY_TAG)


def installed_guard(data,output):
    """Bind all 16 original fixtures and every remaining DHCP member."""
    users=output/'users'
    files={'bin/prog':((output/'app/x86_64-unknown-none/release/elara-user-fixture').read_bytes(),0o111),
           'home/input':(b'disk-input!\n',0o444)}
    for prefix,names in [('bin',('linked','interpreted','sdk','kthreads','exec_threads','shell','completion')),
                         ('lib',('ld-elara.so','life.so','plugin.so','libsample.so','libsecond.so','libthird.so','libfourth.so'))]:
        files.update({prefix+'/'+name:((users/name).read_bytes(),0o111) for name in names})
    files.update({'bin/'+name:((users/name).read_bytes(),0o111)
                  for name in ('compiler_memory','compiler_memory_override','ip','netcfg')})
    files.update({name:((users/key).read_bytes(),0o111) for key,name in INSTALLED_APP_PATHS.items()})
    files['bin/curl']=((users/'net_cli').read_bytes(),0o111);files.update(CONFIG)
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
        members=archive.getmembers()
        require(len(members)==len(files)==32 and {m.name for m in members}==set(files),
                'exact DHCP installed members preserve all original fixtures and exclude only wide HTTP image')
        for member in members:
            payload,mode=files[member.name];expected=tarfile.TarInfo(member.name)
            expected.size,expected.mode,expected.mtime=len(payload),mode,0
            require(member_info(member)==member_info(expected) and
                    archive.extractfile(member).read()==payload,
                    'exact installed member metadata and payload: '+member.name)


def users(args):
    app=renewal.prior.users(args); original=app.build_users
    def build(root,output):
        original(root,output)
        build_driver(args,app,root,output)
    app.build_users=build
    return app


def driver_command(zig,root,source,exports,elf,execution_profile='lease'):
    sdk=root/'src/user_runtime/sdk'
    extra=[sdk/'net/dns_config/binding.c',sdk/'net/dhcp/mod.c'] if execution_profile=='active-stop' else []
    bounded=['-fno-inline-functions','-finline-hint-functions','-fomit-frame-pointer','-fno-ident'] if execution_profile=='active-stop' else []
    return list(map(str,[*renewal.config.compiler_memory.flags(zig),*bounded,'-I',sdk,'-Wl,--no-undefined',
                  '-Wl,--version-script='+str(exports),sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',
                  sdk/'net/dns_config/mod.c',*extra,source,'-o',elf]))


def execution_fields(profile):
    require(profile in driver.EXECUTION_PROFILES,'known explicit coordinator execution profile')
    return dict(execution_profile=profile) if profile=='active-stop' else {}


def build_driver(args,app,root,output):
    sdk=root/'src/user_runtime/sdk';source=output/'users/dhcp_shell_nss.c'
    execution_profile=getattr(args,'execution_profile','lease')
    source.write_text(driver.source(args.domain_profile,execution_profile),encoding='utf-8')
    exports=output/'users/dhcp_shell_nss.exports'
    exports.write_text('{ global: _start; local: *; };',encoding='ascii')
    built=app.capture(driver_command(args.zig,root,source,exports,output/'users/dhcp_shell_nss',execution_profile))
    app.DHCP_SHELL_NSS_DRIVER_BUILD=built
    renewal.config.elf.elf_audit((output/'users/dhcp_shell_nss').read_bytes())
    require((output/'users/dhcp_shell_nss').stat().st_size<=16384,'unchanged coordinator ELF loader bound')
    return built


def disk(app,output):
    path,block,_=renewal.prior.disk(app,output)
    with path.open('rb') as stream: stream.seek(1024*1024);original=stream.read(1024*1024)
    replacements={name:((output/'users'/key).read_bytes(),0o111) for key,name in INSTALLED_APP_PATHS.items()}
    replacements['bin/curl']=((output/'users/net_cli').read_bytes(),0o111)
    replacements.update(CONFIG);stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
        with tarfile.open(fileobj=io.BytesIO(original),mode='r:') as previous:
            for member in previous.getmembers():
                if member.name not in replacements and member.name!=APP_PATHS['net_http']:
                    archive.addfile(member,previous.extractfile(member) if member.isfile() else None)
        for name,(data,mode) in replacements.items():
            member=tarfile.TarInfo(name);member.size,member.mode,member.mtime=len(data),mode,0;archive.addfile(member,io.BytesIO(data))
    data=stream.getvalue();capacity=archive_preflight(data);installed_guard(data,output)
    controls=capacity_controls(data,(output/'users/net_http').read_bytes())
    with path.open('r+b') as stream:stream.seek(1024*1024);stream.write(data)
    return path,block,dict(disk=path.relative_to(ROOT).as_posix(),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
                          archive_capacity=capacity,capacity_controls=controls)


def commands(scenario):
    return ['echo NET_SHELL_MEMORY_BEGIN','/bin/compiler_memory','status','echo NET_SHELL_MEMORY_END',
            'echo NET_SHELL_MEMORY_OVERRIDE_BEGIN','/bin/compiler_memory_override','status','echo NET_SHELL_MEMORY_OVERRIDE_END',
            'echo DHCP_SHELL_NSS_LIFETIME_BEGIN','/bin/dhcp_shell_nss '+scenario,'status','echo DHCP_SHELL_NSS_LIFETIME_END',
            '/bin/netcfg dhcp status','/bin/ip -4 addr','/bin/ip -4 route','/bin/netcfg dhcp stop']


def kernel_guard(run):
    out=run['stdout']
    require(run['exit_code']==33 and run['uart_controls']==[0,1],'complete original kernel boot')
    require(re.findall(r'^PASS (\S+)',out,re.M)==renewal.config.expected_passes(False),'all original exact kernel scenarios')
    for marker in ('USER_ACCEPTANCE_OK','EXTERNAL_DMA_RECLAIM pages=3','DEVICE_ASYNC_SUBMITTED 2','DEVICE_ASYNC_COMPLETED 2 irq=','CONTEXT_MODE xsave-avx'):
        require(marker in out,'original kernel lifecycle '+marker)
    renewal.config.shell.memory_guard(out)
    require('SHELL_CONFIG_GRANT query_dhcp_explicit_tcp80 inherited=true' in out,'existing DHCP, explicit UDP53 and deferred TCP80 grants')
    require('FAIL ' not in out,'no hidden full-kernel failure')


def basic(run,scenario,events,http_rows,domain_profile='default',execution_profile='lease'):
    kernel_guard(run)
    require(re.search(r'DHCP_SHELL_NSS_ACCEPTANCE_OK scenario='+scenario+r'\n(?:shell>\n|foreground=[0-9]+\n)*0\n',run['stdout']),'actual lifecycle Shell command status zero')
    return wire.verify(run['stdout'],scenario,events,http_rows,domain_profile=domain_profile,execution_profile=execution_profile)


def volume_guard(value):
    volume=value['volume'];path=artifact(volume['disk'])
    require(type(volume['bytes']) is int and 0<volume['bytes']<=1024*1024,'original bounded boot archive descriptor')
    with path.open('rb') as stream:
        stream.seek(1024*1024);data=stream.read(volume['bytes']);stream.seek(-512,2);block=stream.read()
    require(hashlib.sha256(data).hexdigest()==volume['sha256'],'exact immutable executed boot volume')
    require(value['built_not_installed']==BUILT_NOT_INSTALLED,
            'only wide HTTP worker remains built but not installed in DHCP volume')
    require(volume['archive_capacity']==archive_preflight(data),
            'independent original archive capacity preflight replay')
    require(volume['capacity_controls']==capacity_controls(data,
            artifact(value['apps']['net_http']['path']).read_bytes()),
            'independent exact 32-file and restored 33-file capacity controls')
    installed_guard(data,artifact(value['apps']['net_cli']['path']).parent.parent)
    expected=bytearray(512);expected[:4],expected[252]=b'ELAR',73
    require(block==expected,'original async block fixture intact')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
        members=archive.getmembers();require(len(members)==len({m.name for m in members}),'no shadowed archive paths')
        for key,name in INSTALLED_APP_PATHS.items():
            member=archive.getmember(name);payload=archive.extractfile(member).read()
            require(member.isfile() and member.mode==0o111 and payload==artifact(value['apps'][key]['path']).read_bytes(),'exact production or coordinator ELF in volume: '+name)
        member=archive.getmember('bin/curl')
        require(member.isfile() and member.mode==0o111 and archive.extractfile(member).read()==artifact(value['apps']['net_cli']['path']).read_bytes(),'actual curl public path executes exact same production dispatcher')
        for name,(payload,mode) in CONFIG.items():
            member=archive.getmember(name);require(member.mode==mode and archive.extractfile(member).read()==payload,'exact explicit NSS source configuration: '+name)


def validate(value):
    execution_profile=value.get('execution_profile','lease');active=execution_profile=='active-stop';execution_fields(execution_profile)
    profile=value['domain_profile'];require(value['domain_manifest']==wire.domain_manifest(profile),'exact explicit DHCP domain profile manifest')
    require(value['necessity_domain_scope']==dict(domain_profile='default',scenario='t1',driver_domain_profile=profile,domain_manifest=value['domain_manifest']),'original two necessity boots retain explicit default-name T1 scope with same generated coordinator')
    require(value['schema']==(STOP_SCHEMA if active else SCHEMA) and value['status']=='milestone_passed','complete saved DHCP Shell NSS formal evidence')
    require(value['guest_boots']==(7 if active else 6) and value['necessity_guest_control_verified'] is True and value['http_profile_necessity_verified'] is True,'four positive lifetimes plus selector and narrow HTTP profile controls')
    if active:require(value['active_user_stop_verified'] is True and value['stop_necessity_verified'] is True,'active Stop requires all four positive lifetimes and the real omission boot')
    require(set(value['apps'])==set(APP_PATHS),'all exact production dispatcher, helpers, daemon and coordinator frozen')
    require(value['built_not_installed']==BUILT_NOT_INSTALLED,
            'formal receipt explicitly preserves wide build without DHCP installation')
    require(value['source']==renewal.config.u.snapshot(),'current frozen production source closure')
    closed=set(value['source']['entries'])
    require(all('tools/network/dhcp_shell_nss_'+name+'.py' in closed for name in ('acceptance','driver','wire','control','fixture')),'all untracked or tracked gate sources included in recursive source closure')
    require(all('src/user_runtime/apps/net_cli/'+name in closed for name in ('dispatch.c','mod.c','dhcp.c','result.c','internal.h','arguments.c','arguments.h')),'all actual production helpers and dispatcher included in source closure')
    require(value['host_network_configuration_changes'] is False and value['public_network_connections']==0 and value['file_nss_publication_verified'] is False,'precise private DHCP lookup scope')
    require(value['independent_supervision_verified'] is False,'no external supervision claim from bounded netd execution')
    execution_root(value['execution_root'])
    http_profile_guard(value)
    require(value['build_cache']==str(build_cache.checked_cache(build_cache.CACHE_ROOT)) and value['cache_environment']==cache_environment(build_cache.CACHE_ROOT),'both Zig caches explicitly use only the existing D-drive native cache')
    require(value['dhcp_getent_verified'] is True and value['dhcp_curl_http11_verified'] is True and value['fixed_dispatcher_regression_verified'] is False and value['tls_verified'] is False,'precise getent/curl coverage; separate fixed-selector regression and TLS remain external')
    kernel=artifact(value['build']['artifact']['path']);require(sha(kernel)==value['build']['artifact']['sha256'],'same kernel bytes')
    require(value['build']['source']==value['source'] and value['build']['features']==FEATURES,'exact existing DHCP UDP and deferred TCP acceptance features')
    require(value['build']['build']['exit_code']==value['build']['clippy']['exit_code']==0,'strict original kernel build and clippy completed successfully')
    for name,item in value['apps'].items():
        image=artifact(item['path']);require(sha(image)==item['sha256'] and renewal.config.elf.elf_audit(image.read_bytes())==item['audit'],'audited frozen ELF: '+name)
    source=artifact(value['driver_source']['path']);require(source.read_text(encoding='utf-8')==driver.source(profile,execution_profile) and sha(source)==value['driver_source']['sha256'],'exact acceptance-only coordinator source')
    if active:
        exports=artifact(value['driver_exports']['path']);built=value['driver_build'];root=execution_root(value['execution_root'])
        require(exports.read_text(encoding='ascii')=='{ global: _start; local: *; };' and sha(exports)==value['driver_exports']['sha256'],'active Stop exact original export boundary')
        require(built['exit_code']==0 and built['command']==driver_command(Path(built['command'][0]),root,root/value['driver_source']['path'],root/value['driver_exports']['path'],root/value['apps']['dhcp_shell_nss']['path'],execution_profile),'active Stop exact strict coordinator build flags SDK sources and executed image')
    actual_original=renewal.config.u.users(None,None).UART_COMMANDS
    require(value['original_uart_commands']==actual_original,'complete current original Shell command sequence preserved')
    require([g['scenario'] for g in value['groups']]==list(renewal.SCENARIOS),'all four real lease lifetimes')
    for group in value['groups']:
        record_path=artifact(group['observation']['path']);require(sha(record_path)==group['observation']['sha256'],'saved immutable VM observation')
        record=json.loads(record_path.read_text(encoding='utf-8'))
        require(record['schema']==(STOP_SCHEMA if active else SCHEMA)+'.observation' and record['scenario']==group['scenario'],'saved observation has exact group scenario identity')
        require(record['source']==value['source'] and record['apps']==value['apps'] and record['build']==value['build'] and record['execution_root']==value['execution_root'] and record['cache_environment']==value['cache_environment'] and record['http_profiles']==value['http_profiles'] and record['built_not_installed']==value['built_not_installed'] and record['domain_profile']==profile and record['domain_manifest']==value['domain_manifest'],'one frozen source, historical execution root, cache environment and all actual app, installation and profile identities')
        require(record.get('execution_profile','lease')==execution_profile,'same explicit execution profile in every observation')
        if active:require(record['driver_build']==value['driver_build'] and record['driver_exports']==value['driver_exports'],'same actual strict coordinator build and export script in every active Stop boot')
        require(record['identity']==dict(domain_profile=profile,domain_manifest=value['domain_manifest'],scenario=group['scenario'],source_sha256=value['source']['sha256'],kernel_sha256=value['build']['artifact']['sha256'],**execution_fields(execution_profile)),'raw identity independently derived from source, kernel and scenario')
        require(record['host_network_configuration_changes'] is False and record['public_network_connections']==0,'individual boot carries precise private-network facts')
        require(not record['fixture_errors'],'private fixture completed without errors')
        raw_path=artifact(record['raw_observation']['path']);require(sha(raw_path)==record['raw_observation']['sha256'],'exact raw capture bytes')
        raw_value=json.loads(raw_path.read_text(encoding='utf-8'))
        renewal.config.observation_guard(raw_value,record['run'],record['identity'])
        renewal.command_guard(record['run']['command'][:-2],execution_path(value['execution_root'],value['build']['artifact']['path']),Path(record['run']['command'][0]),record['port'],execution_path(value['execution_root'],record['volume']['disk']))
        require(record['run']['uart_commands']==commands(record['scenario'])+value['original_uart_commands'],'exact Shell command orchestration')
        derived=basic(record['run'],record['scenario'],record['backend_events'],record['http_rows'],profile,execution_profile)
        require(derived==group['wire'] and wire.controls(record['run']['stdout'],record['scenario'],record['backend_events'],record['http_rows'],profile,execution_profile)==group['wire_controls'],'independent wire and mutation replay')
        require(renewal.config.observation_controls(raw_value,record['run'],record['identity'])==group['observation_controls'],'raw observation controls replay')
        volume_guard(record)
    control.replay(value,sys.modules[__name__])
    control.profile_replay(value,sys.modules[__name__])
    if active:control.stop_replay(value,sys.modules[__name__])


def receipt_controls(value):
    cases={}
    names=('wrong-source','wrong-boot-count','missing-helper','wrong-helper','missing-lifetime','false-supervision','public-network','missing-necessity','wrong-wire','wrong-control','wrong-execution-root','wrong-zig-cache','wide-dhcp-profile','missing-profile-necessity','wrong-profile-control','wrong-built-not-installed','domain-profile','domain-manifest','necessity-domain-scope')
    if value['domain_profile']=='rootdot254':names+=('domain-schema','domain-invalid-roster')
    if value.get('execution_profile')=='active-stop':names+=('stop-profile','stop-proof','stop-necessity','stop-derived','stop-driver','stop-observation','stop-build-flags','stop-exports')
    for name in names:
        changed=copy.deepcopy(value)
        if name=='wrong-source':changed['source']['sha256']='0'*64
        elif name=='wrong-boot-count':changed['guest_boots']=4
        elif name=='missing-helper':changed['apps'].pop('net_cli_result')
        elif name=='wrong-helper':changed['apps']['net_cli_dhcp']['sha256']='0'*64
        elif name=='missing-lifetime':changed['groups'].pop()
        elif name=='false-supervision':changed['independent_supervision_verified']=True
        elif name=='public-network':changed['public_network_connections']=1
        elif name=='missing-necessity':changed['necessity_guest_control_verified']=False
        elif name=='wrong-wire':changed['groups'][0]['wire']['dns_queries']=0
        elif name=='wrong-control':changed['necessity']['derived']['dns_datagrams']=1
        elif name=='wrong-execution-root':changed['execution_root']=str(Path(value['execution_root']).parent/'wrong-execution-root')
        elif name=='wrong-zig-cache':changed['cache_environment']['ZIG_GLOBAL_CACHE_DIR']=str(ROOT/'target')
        elif name=='wide-dhcp-profile':changed['http_profiles']['net_http_dhcp']['profile']=changed['http_profiles']['net_http']['profile']
        elif name=='missing-profile-necessity':changed['http_profile_necessity_verified']=False
        elif name=='wrong-built-not-installed':changed['built_not_installed']=[]
        elif name=='wrong-profile-control':changed['http_profile_necessity']['derived']['tcp_frames']=1
        elif name=='domain-profile':changed['domain_profile']='default' if value['domain_profile']=='rootdot253' else 'rootdot253'
        elif name=='domain-manifest':changed['domain_manifest']['dhcp_t2']['http']='wrong.example'
        elif name=='domain-schema':changed['domain_manifest']['schema']='elara.net-cli-domain-manifest.v1' if value['domain_profile']=='rootdot254' else 'elara.net-cli-domain-manifest.v2'
        elif name=='domain-invalid-roster':changed['domain_manifest']['invalid'].append(dict(kind='WRONG',host='wrong.example',status=2))
        elif name=='stop-profile':changed['execution_profile']='lease'
        elif name=='stop-proof':changed['active_user_stop_verified']=False
        elif name=='stop-necessity':changed['stop_necessity_verified']=False
        elif name=='stop-derived':changed['stop_necessity']['derived']['application_exit']=0
        elif name=='stop-driver':changed['driver_source']['sha256']='0'*64
        elif name=='stop-observation':changed['groups'][0]['observation']['sha256']='0'*64
        elif name=='stop-build-flags':changed['driver_build']['command'].remove('-fno-inline-functions')
        elif name=='stop-exports':changed['driver_exports']['sha256']='0'*64
        else:changed['necessity_domain_scope']['scenario']='t2'
        cases[name]=changed
    rejected=[]
    for name,changed in cases.items():
        try:validate(changed)
        except (AssertionError,KeyError,ValueError):rejected.append(name)
        else:raise AssertionError('accepted tampered DHCP Shell NSS formal receipt: '+name)
    return rejected


def replay(path):
    value=json.loads(path.read_text(encoding='utf-8'));validate(value)
    require(value['replay_controls']==receipt_controls(value),'independent formal receipt tamper controls')
    print('DHCP_SHELL_NSS_RECEIPT_OK boots='+str(value['guest_boots'])+' fresh_boots=0 status=milestone_passed',flush=True)
    return value


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir',type=Path)
    parser.add_argument('--verify-receipt',type=Path)
    parser.add_argument('--scenario',choices=renewal.SCENARIOS)
    parser.add_argument('--domain-profile',choices=wire.DOMAIN_PROFILES,default='default')
    parser.add_argument('--execution-profile',choices=driver.EXECUTION_PROFILES,default='lease')
    parser.add_argument('--cache-root',type=Path,default=build_cache.CACHE_ROOT)
    platform=Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    parser.add_argument('--qemu',type=Path,default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    parser.add_argument('--zig',type=Path,default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--build-only',action='store_true')
    parser.add_argument('--driver-only',action='store_true')
    args=parser.parse_args()
    if args.verify_receipt:replay(args.verify_receipt);return
    profile=args.domain_profile;manifest=wire.domain_manifest(profile);execution_profile=args.execution_profile;active=execution_profile=='active-stop'
    require(args.output_dir is not None,'explicit fresh target output required')
    args.output_dir=args.output_dir.resolve();require(args.output_dir.is_relative_to((ROOT/'target').resolve()) and not args.output_dir.exists(),'fresh products under this worktree target')
    args.cache_root=build_cache.checked_cache(args.cache_root);environment=configure_build_cache(args.cache_root);args.output_dir.mkdir(parents=True)
    before=renewal.config.u.snapshot();app=users(args);build_cache.wrap_guest_capture(app,args.cache_root)
    output=args.output_dir/'guest';output.mkdir()
    if args.driver_only:
        (output/'users').mkdir();build_driver(args,app,ROOT,output)
        print('DHCP_SHELL_NSS_DRIVER_BUILD_OK bytes='+str((output/'users/dhcp_shell_nss').stat().st_size),flush=True);return
    kernel=app.build_kernel(output=output,features=FEATURES)
    build=json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    path,block,volume=disk(app,output)
    apps={name:dict(path=(output/'users'/name).relative_to(ROOT).as_posix(),sha256=sha(output/'users'/name),audit=renewal.config.elf.elf_audit((output/'users'/name).read_bytes())) for name in APP_PATHS}
    profiles=http_profiles(app,output)
    source=output/'users/dhcp_shell_nss.c';driver_source=dict(path=source.relative_to(ROOT).as_posix(),sha256=sha(source))
    driver_evidence=dict(driver_build=app.DHCP_SHELL_NSS_DRIVER_BUILD,driver_exports=dict(path=(output/'users/dhcp_shell_nss.exports').relative_to(ROOT).as_posix(),sha256=sha(output/'users/dhcp_shell_nss.exports'))) if active else {}
    if args.build_only:print('DHCP_SHELL_NSS_BUILD_OK images='+str(len(apps)),flush=True);return
    original=list(app.UART_COMMANDS);groups=[]
    for scenario in ([args.scenario] if args.scenario else renewal.SCENARIOS):
        volume_guard(dict(volume=volume,apps=apps,built_not_installed=BUILT_NOT_INSTALLED))
        app.UART_COMMANDS=commands(scenario)+original
        with fixture.Server(scenario) as server:
            server.domain_profile=profile
            command=renewal.config.vm_command(app,kernel,path)
            command[command.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(server.port)
            renewal.command_guard(list(map(str,command)),kernel,args.qemu,server.port)
            identity=dict(domain_profile=profile,domain_manifest=manifest,scenario=scenario,source_sha256=before['sha256'],kernel_sha256=sha(kernel),**execution_fields(execution_profile))
            raw_path=args.output_dir/(scenario+'-raw.json')
            run=renewal.config.capture(app,command,raw_path,identity)
        record=dict(schema=(STOP_SCHEMA if active else SCHEMA)+'.observation',domain_profile=profile,domain_manifest=manifest,source=before,build=build,apps=apps,built_not_installed=list(BUILT_NOT_INSTALLED),scenario=scenario,port=server.port,execution_root=str(ROOT.resolve()),cache_environment=environment,**execution_fields(execution_profile),**driver_evidence,
                    run=run,backend_events=server.events,http_rows=server.rows,fixture_errors=server.errors,peer_closed=server.peer_closed,volume=volume,http_profiles=profiles,
                    raw_observation=dict(path=raw_path.relative_to(ROOT).as_posix(),sha256=sha(raw_path)),identity=identity,
                    host_network_configuration_changes=False,public_network_connections=0)
        observed=args.output_dir/(scenario+'.json');save(observed,record)
        require(not server.errors,'private fixture without errors: '+repr(server.errors))
        renewal.config.observation_guard(json.loads(raw_path.read_text(encoding='utf-8')),run,identity)
        derived=basic(run,scenario,server.events,server.rows,profile,execution_profile)
        group=dict(scenario=scenario,wire=derived,wire_controls=wire.controls(run['stdout'],scenario,server.events,server.rows,profile,execution_profile),
                   observation_controls=renewal.config.observation_controls(json.loads(raw_path.read_text(encoding='utf-8')),run,identity),
                   observation=dict(path=observed.relative_to(ROOT).as_posix(),sha256=sha(observed)))
        groups.append(group);require(before==renewal.config.u.snapshot(),'frozen source throughout actual execution')
        with path.open('rb') as stream:stream.seek(-512,2);require(stream.read()==block,'block fixture unchanged')
        print('DHCP_SHELL_NSS_DEVELOPMENT_OK scenario='+scenario+' queries='+str(derived['dns_queries']),flush=True)
    if not args.scenario:
        negative=control.run(args,app,kernel,output,original,before,apps,build,sys.modules[__name__])
        profile_negative=control.profile_run(args,app,kernel,output,original,before,apps,build,sys.modules[__name__])
        value=dict(schema=(STOP_SCHEMA if active else SCHEMA),domain_profile=profile,domain_manifest=manifest,necessity_domain_scope=dict(domain_profile='default',scenario='t1',driver_domain_profile=profile,domain_manifest=manifest),status='milestone_passed',source=before,build=build,apps=apps,built_not_installed=list(BUILT_NOT_INSTALLED),driver_source=driver_source,execution_root=str(ROOT.resolve()),build_cache=str(args.cache_root),cache_environment=environment,**execution_fields(execution_profile),**driver_evidence,
                   groups=groups,original_uart_commands=original,guest_boots=7 if active else 6,host_network_configuration_changes=False,http_profiles=profiles,
                   public_network_connections=0,file_nss_publication_verified=False,independent_supervision_verified=False,
                   necessity_guest_control_verified=True,necessity=negative,dhcp_getent_verified=True,
                   http_profile_necessity_verified=True,http_profile_necessity=profile_negative,
                   dhcp_curl_http11_verified=True,fixed_dispatcher_regression_verified=False,tls_verified=False)
        if active:value.update(active_user_stop_verified=True,stop_necessity_verified=True,stop_necessity=control.stop_run(args,app,kernel,output,original,before,apps,build,sys.modules[__name__]))
        value['replay_controls']=receipt_controls(value)
        receipt=args.output_dir/'acceptance.json';save(receipt,value);replay(receipt)
    print('DHCP_SHELL_NSS_DEVELOPMENT_COMPLETE boots='+str(len(groups)),flush=True)


if __name__=='__main__':main()
