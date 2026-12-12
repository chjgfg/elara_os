"""Real Ring3 DHCP renewal/loss, applied DNS and verified private HTTPS.

Development evidence only until the independent frozen acceptance is run.
The isolated root and fixture RTC do not establish public or production time.
"""
from __future__ import annotations
import argparse
import io
import hashlib
import json
import re
import shutil
import sys
import tarfile
from pathlib import Path
sys.dont_write_bytecode = True
import https_dhcp_fixture as fixture
import https_lifecycle as lifecycle
import https_recovery as recovery
import https_shell as https
import tls_provider as provider

ROOT, require = provider.ROOT, provider.require
COMMANDS = ('start netd\nwait netd 3\nnetwork-ready\nnetwork-watch\nnetwork-shell\n'
            'network-change\nnetwork-shell\nstop netd\nwait netd 7\nresources\nquit\n')


def volume(app, out, disk):
    bundle = (out/'fixture-roots.bin').read_bytes()
    lifecycle.lifecycle_volume(app, out, disk, fixture_bundle=bundle)
    with disk.open('rb') as handle:
        handle.seek(1048576); previous = handle.read(1048576)
    stream = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(previous)) as old, tarfile.open(
            fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as new:
        for member in old.getmembers():
            if member.name == 'etc/init.commands':
                payload = COMMANDS.encode(); member.size = len(payload)
                new.addfile(member, io.BytesIO(payload))
            else:
                new.addfile(member, old.extractfile(member) if member.isfile() else None)
    payload = stream.getvalue(); require(len(payload) <= 1048576, 'original boot archive bound')
    lifecycle.audit_volume(app, payload, bundle)
    with disk.open('r+b') as handle:
        handle.seek(1048576); handle.write(payload+bytes(1048576-len(payload)))


def check(boot, scenario, server):
    require(not server.errors, 'independent fixture errors: '+repr(server.errors))
    wire = boot['stdout']
    raw = re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',wire)
    require(boot['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in raw and 'SERVICE_INIT_FAIL' not in raw,
            'original guest lifecycle and real init')
    require(raw.count('HTTPS_LIFECYCLE_SHELL_COMPLETE status=47') == 2, 'two original Shell instances')
    require(len(server.rows) == 2, 'two genuine TLS server exchanges')
    require('HTTPS_DHCP_CHANGED ' in raw and 'old_send=stale old_retirement=closed' in raw,
            'old DNS-bound channel revoked')
    require(('HTTPS_DHCP_WITHDRAWN ' in raw) == scenario.startswith(('nak', 'expiry')), 'actual typed loss when expected')
    old_tcp = ('send=bad-handle receive=bad-handle shutdown=bad-handle quiescence=bad-handle'
               if scenario.startswith(('nak','expiry')) else 'stable=preserved fin=acknowledged')
    require(raw.count('HTTPS_DHCP_OLD_TCP '+old_tcp+'\n') == 1, 'real original TCP lifetime')
    for index in (1, 2):
        part = raw.split('HTTPS_RECOVERY_'+str(index)+'_BEGIN\n', 1)[1].split('HTTPS_RECOVERY_'+str(index)+'_END\n', 1)[0]
        user = re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n', '', part)
        require(https.BODY.decode().strip() in user and re.search(r'^0$', user, re.M), 'verified HTTPS body and zero status')
        detail = re.findall(r'^net: https detail (.*)$', user, re.M)
        require(len(detail) == 1, 'one complete TLS result')
        words = {key:int(value) for key,value in re.findall(r'([a-z_]+)=(-?[0-9]+)', detail[0])}
        require(all(words.get(key) == 0 for key in ['result','transfer','tls','system','cleanup','verify_flags','live_bytes']), 'TLS verification and cleanup')
    require(recovery.public.dns_query_names(wire)==['fixture.elara','fixture.elara'], 'two actual DNS queries')
    require(recovery.public.tls_clienthello_sni(wire)=='fixture.elara', 'actual TLS SNI')
    return dict(scenario=scenario, https_connections=2, production_time=False, public_https=False)


def boot_case(out, scenario, kernel, disk, pem, key, epoch):
    app, args = recovery.command('fixture.elara',kernel,disk)
    with fixture.Fixture(scenario,pem,key) as server:
        args[args.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(server.port)
        prefix='boot-'+str(epoch)
        with (out/(prefix+'-serial.log')).open('x',encoding='utf-8',newline='') as serial:
            def observe(line):serial.write(line);serial.flush()
            try:
                boot=app.capture_vm(args,33,on_line=observe,timeout=600)
            except BaseException as error:
                provider.save(out/(prefix+'-failed.json'),dict(error=str(error),events=server.events,
                    errors=server.errors,rows=server.rows,command=list(map(str,args))))
                raise
    provider.save(out/(prefix+'.json'),boot)
    provider.save(out/(prefix+'-server.json'),dict(events=server.events,errors=server.errors,rows=server.rows))
    result=check(boot,scenario,server)
    require(raw_epoch(boot['stdout']) == epoch,'same-disk durable boot epoch')
    print('HTTPS_DHCP_RECOVERY_BOOT_OK scenario='+scenario+' epoch='+str(epoch)+' verified_https=2',flush=True)
    return result


def raw_epoch(raw):
    matches=re.findall(r'^SERVICE_BOOT_EPOCH (\d+)$',raw,re.M)
    require(len(matches)==1,'one exact persistent boot epoch')
    return int(matches[0])


def dns_authority_control(out, master, pem, key, frozen, epoch=1):
    """Keep the real app and gates; remove only permission for changed DNS."""
    out.mkdir(parents=True)
    tree=out/'source'
    for name in frozen:
        path=tree/name;path.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/name,path)
    name='src/user_runtime/baremetal/external/mod.rs';path=tree/name
    before=path.read_text(encoding='utf-8')
    prefix=('if cfg!(any(\n                feature = "network-dhcp-dns-probe",\n'
            '                feature = "network-https-lifecycle-probe"\n            )) {\n')
    after=before
    for branch in ('                Ipv4([10, 0, 2, 0])','                24'):
        old=prefix+branch
        require(after.count(old)==1,'one explicit DNS peer/prefix gate')
        after=after.replace(old,'if cfg!(feature = "network-dhcp-dns-probe") {\n'+branch,1)
    path.write_text(after,encoding='utf-8',newline='\n')
    app=lifecycle.shell.users(https.QEMU,provider.ZIG);app.snapshot=lifecycle.source
    lifecycle.build_cache.wrap_guest_capture(app,provider.CACHE)
    compiled=app.build_kernel(candidate=tree,output=tree/'target/controlled-build',features=['network-https-lifecycle-probe'])
    kernel=out/'kernel.bin';shutil.copyfile(compiled,kernel)
    shutil.copyfile(compiled.parent/'kernel-build.json',out/'kernel-build.json')
    disk=out/'unified-irq.raw';shutil.copyfile(master,disk)
    app,args=recovery.command('fixture.elara',kernel,disk)
    with fixture.Fixture('t2',pem,key) as server:
        args[args.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(server.port)
        with (out/'serial.log').open('x',encoding='utf-8',newline='') as serial:
            def observe(line):serial.write(line);serial.flush()
            boot=app.capture_vm(args,33,on_line=observe,timeout=600)
    provider.save(out/'boot.json',boot)
    provider.save(out/'server.json',dict(events=server.events,errors=server.errors,rows=server.rows))
    import https_dhcp_recovery_verify as independent
    independent.dns_control_check(boot,dict(events=server.events,errors=server.errors,rows=server.rows),epoch)
    require(lifecycle.source()==frozen,'candidate never changes production')
    provider.save(out/'necessity.json',dict(path=name,before=frozen[name],after=provider.digest(path),
        kernel_sha256=provider.digest(kernel),epoch=epoch,first_https=200,second_dns_permission_denied=True))
    print('HTTPS_DHCP_DNS_AUTHORITY_NECESSITY_OK first_https=200 second_dns=denied no_second_syn=true',flush=True)


def full(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh formal output')
    out.mkdir(parents=True)
    frozen=lifecycle.source();provider.save(out/'source.json',frozen)
    for name,digest in frozen.items():
        target=out/'frozen'/name;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/name,target);require(provider.digest(target)==digest,'freeze '+name)
    build=out/'build';build.mkdir()
    pem,key,roots,_=https.certificates(build)
    kernel,master,_=lifecycle.build(build,fixture_roots=roots)
    app,_=recovery.command('fixture.elara',kernel,master);volume(app,build,master)
    provider.save(build/'identity.json',dict(kernel=kernel.relative_to(ROOT).as_posix(),
        kernel_sha256=provider.digest(kernel),disk_sha256=provider.digest(master)))
    rows={}
    for scenario in fixture.SCENARIOS:
        folder=out/scenario;folder.mkdir();disk=folder/'unified-irq.raw';shutil.copyfile(master,disk)
        rows[scenario]=[]
        for epoch in (1,2):
            rows[scenario].append(boot_case(folder,scenario,kernel,disk,pem,key,epoch))
            require(lifecycle.source()==frozen,'unchanged formal source after each real boot')
    dns_authority_control(out/'dns-authority-control',master,pem,key,frozen)
    lifecycle.shared.native(out/'native',expected_tests=1386,extra_rust=[
        'src/service_manager/kernel.rs','src/user_runtime/baremetal/external/mod.rs',
        'src/user_runtime/baremetal/external/netd.rs','tests/service_manager/runtime.rs'])
    import https_client
    import https_helper
    https_client.native(out/'sdk')
    helper_out=out/'helper';helper_out.mkdir();provider.save(helper_out/'native.json',https_helper.native(helper_out))
    for control in lifecycle.CONTROLS:
        lifecycle.run(out/control,'www.baidu.com',1,control)
    for host,_ in recovery.public.CASES:
        recovery.run(out/host,host,2)
    import netd_supervision_acceptance as netd
    netd.regressions(out/'regressions')
    require(lifecycle.source()==frozen,'one immutable full formal input')
    files={p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=provider.digest(p))
           for p in sorted(out.rglob('*')) if p.is_file() and 'frozen' not in p.relative_to(out).parts
           and 'compiler-temp' not in p.parts}
    provider.save(out/'full.json',dict(schema='elara.https-dhcp-recovery.v1',
        status='formal_results_complete_pending_independent_verification',source=frozen,
        source_sha256=hashlib.sha256(json.dumps(frozen,sort_keys=True).encode()).hexdigest(),
        tools={name:provider.digest(ROOT/name) for name in recovery.public.TOOLS},files=files,cases=rows,
        private_boots=12,private_https_connections=24,public_boots=4,public_https_connections=8,
        authority_control_boots=3,regression_boots=6,total_boots=25,
        fixture_time=True,fixture_roots=True,production_time=False,complete_p3=False,
        lease_persistence_verified=False,link_recovery_verified=False,windows_network_configuration_changes=0))
    print('HTTPS_DHCP_RECOVERY_FORMAL_RESULTS_OK boots=25 private_https=24 public_https=8 dns_control_https=1 complete_p3=false',flush=True)


def run(out, scenario, reuse=None):
    require(out.is_relative_to(ROOT/'target') and not out.exists(), 'fresh owned target output')
    out.mkdir(parents=True)
    frozen = lifecycle.source(); provider.save(out/'source.json', frozen)
    if reuse is None:
        pem, key, roots, _ = https.certificates(out)
        kernel, disk, _ = lifecycle.build(out, fixture_roots=roots)
    else:
        import json
        import shutil
        prior = json.loads((reuse/'build-identity.json').read_text(encoding='utf-8'))
        differences = sorted(name for name in set(prior['source'])|set(frozen)
                             if prior['source'].get(name) != frozen.get(name))
        require(all(name.startswith('tools/') or name == 'src/service_manager/init.c'
                    for name in differences), 'development reuse exact kernel/helper sources; init relinked below')
        kernel, previous_disk = ROOT/prior['kernel'], ROOT/prior['disk']
        require(provider.digest(kernel) == prior['kernel_sha256'], 'unchanged compiled development kernel')
        disk = out/'unified-irq.raw'; shutil.copyfile(previous_disk,disk)
        for name in ['fixture.pem','fixture-key.pem','fixture-roots.bin']:
            shutil.copyfile(reuse/name,out/name)
        (out/'users').mkdir();shutil.copyfile(reuse/'users/netd',out/'users/netd')
        sdk=provider.SDK
        provider.save(out/'init-build.json',provider.run([
            *lifecycle.compiler_memory.flags(provider.ZIG),*lifecycle.init_flags(out),
            sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',ROOT/'src/service_manager/init.c',
            sdk/'net/dns_config/mod.c',sdk/'net/dns_config/binding.c','-o',out/'users/init']))
        provider.save(out/'reuse.json',dict(development_only=True,origin=str(reuse),tool_changes=differences))
        pem, key = out/'fixture.pem', out/'fixture-key.pem'
    provider.save(out/'build-identity.json', dict(source=frozen,kernel=kernel.relative_to(ROOT).as_posix(),
                  disk=disk.relative_to(ROOT).as_posix(),kernel_sha256=provider.digest(kernel)))
    app, args = recovery.command('fixture.elara', kernel, disk)
    volume(app, out, disk)
    with fixture.Fixture(scenario, pem, key) as server:
        args[args.index('-netdev')+1] = 'socket,id=external,connect=127.0.0.1:'+str(server.port)
        with (out/'serial.log').open('x', encoding='utf-8', newline='') as serial:
            def observe(line):
                serial.write(line); serial.flush()
            try:
                boot = app.capture_vm(args, 33, on_line=observe, timeout=600)
            except BaseException as error:
                provider.save(out/'failed.json', dict(error=str(error),events=server.events,
                    errors=server.errors,rows=server.rows,command=list(map(str,args))))
                raise
    provider.save(out/'boot.json', boot)
    provider.save(out/'server.json', dict(events=server.events,errors=server.errors,rows=server.rows))
    result = check(boot, scenario, server)
    require(lifecycle.source() == frozen, 'source unchanged throughout development boot')
    provider.save(out/'development.json', dict(result=result,formal_acceptance=False))
    print('HTTPS_DHCP_RECOVERY_DEV_OK scenario='+scenario+' verified_https=2 public_https=false', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--scenario', choices=fixture.SCENARIOS, default='t1')
    parser.add_argument('--reuse-build', type=Path)
    parser.add_argument('--formal',action='store_true')
    args = parser.parse_args()
    if args.formal:full(args.out_dir.resolve())
    else:run(args.out_dir.resolve(), args.scenario, args.reuse_build.resolve() if args.reuse_build else None)
