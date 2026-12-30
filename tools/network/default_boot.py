"""Build and exercise the default managed network console in QEMU.

Development evidence only until the separate formal matrix is delivered.
Reuses existing shared build cache, userspace ABI, boot volume and UART runner.
"""
from __future__ import annotations
import argparse
import codecs
import hashlib
import io
import re
import socket
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import threading
sys.dont_write_bytecode = True
import authenticated_time as authenticated
import compiler_memory
import https_public_acceptance as public
import tls_provider as provider

ROOT = provider.ROOT
require = provider.require

def https_command(host,edge):
    require(host in ('www.baidu.com','ping.chinaz.com') and edge in ('BEGIN','END'),'known HTTPS boundary')
    return 'echo "@@DEFAULT_HTTPS_'+edge+' '+host+'@@"'


def https_section(raw,host):
    framed='@@DEFAULT_HTTPS_' in raw
    begin=('@@' if framed else '')+'DEFAULT_HTTPS_BEGIN '+host+('@@' if framed else '\n')
    end=('@@' if framed else '')+'DEFAULT_HTTPS_END '+host+('@@' if framed else '\n')
    require(raw.count(begin)==raw.count(end)==1,'unique complete HTTPS window')
    first,last=raw.index(begin)+len(begin),raw.index(end)
    require(first<=last and 'DEFAULT_HTTPS_' not in raw[first:last],'ordered nonnested HTTPS window')
    return raw[first:last]


def build(out):
    kernel, disk = authenticated.build(out, default_boot=True)
    app = authenticated.shell.users(authenticated.https.QEMU, provider.ZIG)
    sdk = provider.SDK
    source = ROOT/'src/user_runtime/apps/diagnostics/main.c'
    require(source.is_file(), 'existing diagnostic command')
    result = app.capture([*compiler_memory.flags(provider.ZIG), sdk/'start.S',
        sdk/'runtime.c', sdk/'threads.c', sdk/'thread.S', source, '-o', out/'users/diag.full'])
    provider.save(out/'diag-build.json', result)
    image = bytearray((out/'users/diag.full').read_bytes())
    offset, count = struct.unpack_from('<Q', image, 32)[0], struct.unpack_from('<H', image, 56)[0]
    end = max([64,offset+56*count]+[row[2]+row[5] for row in
        [struct.unpack_from('<IIQQQQQQ',image,offset+56*i) for i in range(count)] if row[0]])
    struct.pack_into('<Q',image,40,0);struct.pack_into('<HHH',image,58,0,0,0)
    require(end <= 16384, 'original diagnostic executable bound')
    (out/'users/diag').write_bytes(image[:end])
    query_source=ROOT/'src/user_runtime/apps/net_config/mod.c'
    query_sdk=sdk/'net/config/mod.c'
    require(query_source.is_file() and query_sdk.is_file(),'existing read-only network query program')
    query=app.capture([*compiler_memory.flags(provider.ZIG),sdk/'start.S',sdk/'runtime.c',
        sdk/'threads.c',sdk/'thread.S',query_sdk,query_source,'-o',out/'users/ip'])
    provider.save(out/'ip-build.json',query)
    old = disk.read_bytes()[1048576:2097152];stream = io.BytesIO()
    files={'bin/shell','bin/init','bin/netd','bin/getent','bin/curl',
           'lib/net-https','lib/net-cli-fixed-https','lib/net-cli-dhcp-https',
           'lib/net-cli-result-https','home/input','etc/tls/server-auth-roots.bin',
           'etc/services','etc/init.commands','etc/nss-dns.conf','etc/nsswitch.conf','etc/hosts'}
    with tarfile.open(fileobj=io.BytesIO(old)) as before, tarfile.open(
            fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as after:
        require(files <= {m.name for m in before.getmembers() if m.isfile()}, 'complete release file list')
        for member in before.getmembers():
            require(member.name != 'bin/diag', 'one diagnostic image')
            if member.name in files or member.name in {'etc','etc/tls'}:
                after.addfile(member,before.extractfile(member) if member.isfile() else None)
        member=tarfile.TarInfo('bin/diag');member.mode=0o111;member.size=end
        after.addfile(member,io.BytesIO(image[:end]))
        for executable,name in [('netcfg.elf','bin/netcfg'),('net-manual.so','lib/net-manual.so'),('ip','bin/ip')]:
            require(name not in {m.name for m in before.getmembers()}, 'one manual release image '+name)
            payload=(out/'users'/executable).read_bytes()
            require(len(payload)<=16384,'unchanged manual executable/library bound')
            member=tarfile.TarInfo(name);member.mode=0o111;member.size=len(payload)
            after.addfile(member,io.BytesIO(payload));files.add(name)
        for executable,name in authenticated.shell.CLI_HELPERS.items():
            payload=(out/'users'/executable).read_bytes()
            require(len(payload)<=16384,'original CLI executable bound')
            member=tarfile.TarInfo(name);member.mode=0o111;member.size=len(payload)
            after.addfile(member,io.BytesIO(payload));files.add(name)
    volume=stream.getvalue();require(len(volume)<=1048576,'original boot volume bound')
    app.boot_trust.audit(volume)
    with disk.open('r+b') as handle:
        handle.seek(1048576);handle.write(volume+bytes(1048576-len(volume)))
    provider.save(out/'image.json',dict(schema='elara.default-network-image.v1',
        kernel=kernel.relative_to(out).as_posix(),kernel_sha256=provider.digest(kernel),
        disk=disk.relative_to(out).as_posix(),boot_volume_sha256=hashlib.sha256(
            volume+bytes(1048576-len(volume))).hexdigest(),files=sorted(files|{'bin/diag'}),
        entry='init',commands='network-console\nresources\nquit\n',time_policy='roughtime-pinned',
        qemu_sha256=provider.digest(authenticated.https.QEMU)))
    return kernel,disk

def exercise(out, kernel, disk, *, offline=False, public_https=False, refresh=False,
             commands=None, observer=None, link_initially_down=False, shell_exits=(7,0),
             ethernet_fixture_port=None, block_backend=None):
    require(not (offline and public_https), 'public HTTPS requires network access')
    require(not refresh or public_https, 'refresh includes public HTTPS validation')
    app,args=public.command('www.baidu.com',kernel,disk)
    if ethernet_fixture_port is not None:
        require(type(ethernet_fixture_port) is int and 0 < ethernet_fixture_port < 65536,
                'bounded loopback Ethernet fixture port')
        require(not any([offline,public_https,refresh,link_initially_down]),
                'private Ethernet fixture is distinct from public/usernet/link profiles')
        args[args.index('-netdev')+1]='socket,id=external,connect=127.0.0.1:'+str(ethernet_fixture_port)
    if offline: args[args.index('-netdev')+1]+=',restrict=on'
    app.UART_COMMANDS=['echo DEFAULT_CONSOLE_READY','/bin/diag status','status',
                       'cat /home/input']
    if public_https:
        app.UART_COMMANDS+=['sleep 10000']
        for host in ['www.baidu.com','ping.chinaz.com']:
            app.UART_COMMANDS+=[https_command(host,'BEGIN'),
                'run /bin/curl -i https://'+host+'/robots.txt','status',
                https_command(host,'END')]
        if refresh:
            app.UART_COMMANDS+=['sleep 31000', 'echo DEFAULT_REFRESH_BEGIN',
                'run /bin/curl -i https://www.baidu.com/robots.txt','status',
                'echo DEFAULT_REFRESH_END']
    app.UART_COMMANDS+=['exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']
    if commands is not None:app.UART_COMMANDS=list(commands)
    if link_initially_down:
        require(observer is not None,'link controller required')
        args=observer.configure(args)
    if block_backend is not None:
        require(not link_initially_down,'block fault and link recovery are separate profiles')
        args=block_backend.configure(args)
    try:
        with (out/'boot-serial.log').open('x',encoding='utf-8',newline='') as serial:
            def observe(line):
                serial.write(line);serial.flush()
                if observer is not None:observer(line)
                if block_backend is not None:block_backend(line)
            boot=app.capture_vm(args,33,on_line=observe,timeout=900,
                shell_responses=['DEFAULT_CONSOLE_READY','DEFAULT_CONSOLE_RESTARTED','disk-input!'])
    except Exception as error:
        provider.save(out/'boot-failure.json',dict(error=repr(error),command=list(map(str,args)),
            serial='boot-serial.log',formal_acceptance=False))
        raise
    provider.save(out/'boot.json',boot)
    raw=boot['stdout']
    for marker in ['NETWORK_BOOT_CONSOLE','NETWORK_BOOT_STOPPED',
                   'SERVICE_RESOURCES_BALANCED','USER_ACCEPTANCE_OK']:
        require(raw.count(marker)==1,'unique boot behavior '+marker)
    require([int(v) for v in re.findall(r'^NETWORK_BOOT_SHELL_EXIT status=([0-9]+)$',raw,re.M)]==list(shell_exits),
            'exact ordered console exits')
    require('SERVICE_INIT_FAIL' not in raw and 'diag error=' not in raw,'working console diagnostics')
    if public_https:
        import authenticated_time_verify as wire
        text=re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',raw)
        require(raw.count('NETWORK_BOOT_TIME_READY ') >= (2 if refresh else 1), 'automatic authenticated time')
        require(set(wire.tls_sni_names(raw))=={'www.baidu.com','ping.chinaz.com'}, 'both exact public TLS names')
        for host in ['www.baidu.com','ping.chinaz.com']:
            section=https_section(text,host)
            require(re.search(r'^HTTP/1[.]1 200(?: |$)',section,re.M) and
                    re.search(r'^0$',section,re.M),'public HTTPS status/body '+host)
            details=re.findall(r'^net: https detail (.*)$',section,re.M)
            require(len(details)==1,'one TLS completion '+host)
            values={key:int(value) for key,value in re.findall(r'([a-z_]+)=(-?[0-9]+)',details[0])}
            require(all(values.get(key)==0 for key in ['result','transfer','tls','system','cleanup',
                'entropy','verify_flags','live_bytes','slot_exhaustions','byte_limit_exhaustions',
                'allocator_failures']),'TLS verification/cleanup '+host)
        if refresh:
            section=text.split('DEFAULT_REFRESH_BEGIN\n',1)[1].split('DEFAULT_REFRESH_END\n',1)[0]
            require(re.search(r'^HTTP/1[.]1 200(?: |$)',section,re.M) and
                    re.search(r'^0$',section,re.M),'HTTPS after automatic refresh')
    return boot

def console(image):
    require(image.is_dir(),'existing image directory')
    import json
    manifest=json.loads((image/'image.json').read_text(encoding='utf-8'))
    require(manifest['schema']=='elara.default-network-image.v1','default image manifest')
    paths=[]
    for key in ['kernel','disk']:
        path=(image/manifest[key]).resolve()
        require(path.is_relative_to(image) and path.is_file(),'existing bounded image '+key)
        paths.append(path)
    kernel,disk=paths
    require(provider.digest(kernel)==manifest['kernel_sha256'],'built kernel identity')
    with disk.open('rb') as handle:
        handle.seek(1048576);volume=handle.read(1048576)
    require(hashlib.sha256(volume).hexdigest()==manifest['boot_volume_sha256'], 'immutable startup volume identity')
    require(provider.digest(authenticated.https.QEMU)==manifest['qemu_sha256'],'built emulator identity')
    _,args=public.command('www.baidu.com',kernel,disk)
    args=list(map(str,args))
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(30)
    args[args.index('-serial')+1]='chardev:console'
    args+=['-chardev','socket,id=console,host=127.0.0.1,port='+str(listener.getsockname()[1])]
    print('ElaraOS: DHCP and pinned authenticated time start automatically; shell> accepts commands.',flush=True)
    print('exit 0 shuts down; exit 1..255 restarts the console.',flush=True)
    child=subprocess.Popen(args,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    connection=None;input_errors=[];stopping=threading.Event()
    try:
        connection,_=listener.accept();connection.settimeout(.25)
        def send_input():
            try:
                for line in sys.stdin:connection.sendall(line.encode('utf-8'))
            except (OSError,ValueError) as error:
                if not stopping.is_set():input_errors.append(repr(error))
        sender=threading.Thread(target=send_input,name='console-input',daemon=True);sender.start()
        decoder=codecs.getincrementaldecoder('utf-8')('replace')
        while True:
            try:data=connection.recv(8192)
            except socket.timeout:
                if child.poll() is not None:break
                continue
            except ConnectionResetError:break
            if not data:break
            sys.stdout.write(decoder.decode(data));sys.stdout.flush()
        sys.stdout.write(decoder.decode(b'',final=True));sys.stdout.flush()
        code=child.wait(timeout=10)
        diagnostics=child.stdout.read().decode('utf-8',errors='replace')
        if diagnostics:print(diagnostics,end='',flush=True)
    finally:
        stopping.set();listener.close()
        if connection is not None:connection.close()
        if child.poll() is None:child.kill();child.wait()
        child.stdout.close()
    require(not input_errors,'console input transport '+repr(input_errors))
    require(code==33,'default console guest exit '+str(code))
    print('NETWORK_DEFAULT_CONSOLE_EXIT_OK',flush=True)

def run(out, build_only=False, offline=False, public_https=False, refresh=False):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh owned target directory')
    out.mkdir(parents=True)
    frozen=authenticated.lifecycle.source()
    provider.save(out/'source.json',frozen)
    kernel,disk=build(out)
    if build_only:
        require(authenticated.lifecycle.source()==frozen,'unchanged default image build inputs')
        provider.save(out/'build-only.json',dict(status='development_built',image='image.json',
            formal_acceptance=False,complete_p3=False,windows_configuration_changes=0))
        print('NETWORK_DEFAULT_BOOT_BUILD_OK ring3=false',flush=True);return
    exercise(out,kernel,disk,offline=offline,public_https=public_https,refresh=refresh)
    require(authenticated.lifecycle.source()==frozen,'unchanged default boot inputs')
    provider.save(out/'development.json',dict(status='development_passed',
        offline=offline,public_https=public_https,refresh=refresh,formal_acceptance=False,
        complete_p3=False,windows_configuration_changes=0))
    print('NETWORK_DEFAULT_BOOT_DEVELOPMENT_OK formal_acceptance=false complete_p3=false',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--out-dir',type=Path)
    choice.add_argument('--console',type=Path,metavar='IMAGE_DIRECTORY')
    parser.add_argument('--build-only',action='store_true')
    parser.add_argument('--offline',action='store_true')
    parser.add_argument('--public-https',action='store_true')
    parser.add_argument('--refresh',action='store_true')
    args=parser.parse_args()
    if args.console:
        require(not any([args.build_only,args.offline,args.public_https,args.refresh]),'console uses its existing image')
        console(args.console.resolve())
    else:run(args.out_dir.resolve(),args.build_only,args.offline,args.public_https,args.refresh)
