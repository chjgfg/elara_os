"""Exercise the real stdio console and guest-only QMP link recovery.

Development observations, independently promoted by the formal verifier later.
"""
from __future__ import annotations
import argparse
import json
import io
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time
import struct
import tarfile
sys.dont_write_bytecode=True
import default_boot as boot

ROOT=boot.ROOT
require=boot.require

def image_paths(image):
    manifest=json.loads((image/'image.json').read_text(encoding='utf-8'))
    require(manifest['schema']=='elara.default-network-image.v1','default image manifest')
    paths=[(image/manifest[key]).resolve() for key in ['kernel','disk']]
    require(all(p.is_relative_to(image) and p.is_file() for p in paths),'bounded actual image files')
    require(boot.provider.digest(paths[0])==manifest['kernel_sha256'],'built image kernel identity')
    with paths[1].open('rb') as handle:
        handle.seek(1048576);volume=handle.read(1048576)
    require(boot.hashlib.sha256(volume).hexdigest()==manifest['boot_volume_sha256'],'built startup volume identity')
    return paths

def stdio(out,image):
    image_paths(image)
    command=[sys.executable,'-X','utf8','-B','-u',ROOT/'tools/network/default_boot.py','--console',image]
    child=subprocess.Popen(list(map(str,command)),cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace',bufsize=1)
    commands=['echo DEFAULT_STDIO_READY','/bin/diag status','exit 7','echo DEFAULT_STDIO_RESTARTED','exit 0']
    expired=threading.Event();sent=[];lines=[];started=time.monotonic()
    def stop():
        expired.set()
        subprocess.run(['taskkill','/PID',str(child.pid),'/T','/F'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    timer=threading.Timer(90,stop);timer.start()
    try:
        with (out/'stdio.log').open('x',encoding='utf-8',newline='') as serial:
            for line in child.stdout:
                print(line,end='',flush=True);serial.write(line);serial.flush();lines.append(line)
                if line.strip()=='shell>' and len(sent)<len(commands):
                    value=commands[len(sent)];child.stdin.write(value+'\n');child.stdin.flush();sent.append(value)
        code=child.wait()
    finally:
        timer.cancel()
        if child.poll() is None:child.kill();child.wait()
        child.stdin.close();child.stdout.close()
    raw=''.join(lines)
    result=dict(command=list(map(str,command)),exit_code=code,seconds=round(time.monotonic()-started,3),
        stdout=raw,sent=sent,timeout=expired.is_set(),formal_acceptance=False)
    boot.provider.save(out/'stdio.json',result)
    require(not expired.is_set() and code==0 and sent==commands,'real console stdin/stdio exit')
    for marker in ['DEFAULT_STDIO_READY','DEFAULT_STDIO_RESTARTED','NETWORK_BOOT_SHELL_EXIT status=7',
        'NETWORK_BOOT_SHELL_EXIT status=0','NETWORK_DEFAULT_CONSOLE_EXIT_OK','SERVICE_RESOURCES_BALANCED']:
        require(marker in raw,'stdio behavior '+marker)
    require('diag error=' not in raw and 'FAIL' not in raw,'stdio diagnostic grant and original finish')
    print('DEFAULT_STDIO_DEVELOPMENT_OK actual_cli=true formal_acceptance=false',flush=True)

class LinkController:
    def __init__(self):
        self.ready=threading.Event();self.down=threading.Event();self.up=threading.Event()
        self.stop=threading.Event();self.events=dict(commands=[],errors=[],observations=[])
    def configure(self,args):
        args=list(args)
        at=next(i for i,v in enumerate(args) if str(v).startswith('virtio-net-pci,'))
        require('id=' not in args[at],'one unnamed guest NIC')
        args[at]=args[at].replace('virtio-net-pci,','virtio-net-pci,id=guestnic,',1)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));self.port=listener.getsockname()[1]
        args+=['-S','-qmp','tcp:127.0.0.1:'+str(self.port)+',server=on,wait=off']
        self.thread=threading.Thread(target=self.control,name='default-guest-link',daemon=True)
        self.thread.start();return args
    def __call__(self,line):
        for marker,event in [('EXTERNAL_LINK_STATE up=false initial=true',self.down),
                             ('DEFAULT_OFFLINE_READY',self.ready),
                             ('EXTERNAL_LINK_TRANSITION from=false to=true',self.up)]:
            if line.strip()==marker:
                self.events['observations'].append(marker);event.set()
    def control(self):
        try:
            deadline=time.monotonic()+30
            while True:
                try:connection=socket.create_connection(('127.0.0.1',self.port),timeout=1);break
                except OSError:
                    require(time.monotonic()<deadline and not self.stop.is_set(),'QMP startup deadline')
                    self.stop.wait(.05)
            with connection,connection.makefile('rwb',buffering=0) as stream:
                connection.settimeout(30)
                require('QMP' in json.loads(stream.readline()),'QMP greeting')
                def call(name,arguments=None):
                    identity=len(self.events['commands'])
                    row=dict(execute=name,arguments=arguments or {},id=identity)
                    stream.write(json.dumps(row).encode()+b'\n')
                    while True:
                        value=json.loads(stream.readline())
                        if value.get('id')==identity:
                            require('error' not in value,'QMP rejected '+repr(value))
                            row['result']=value['return'];self.events['commands'].append(row);return
                call('qmp_capabilities');call('set_link',dict(name='guestnic',up=False));call('cont')
                for event in [self.down,self.ready]:
                    deadline=time.monotonic()+60
                    while not event.wait(.1):
                        require(not self.stop.is_set() and time.monotonic()<deadline,'offline console observation')
                call('set_link',dict(name='guestnic',up=True))
                require(self.up.wait(30),'guest observed link recovery')
        except Exception as error:
            self.events['errors'].append(repr(error));print('DEFAULT_LINK_QMP_ERROR '+repr(error),flush=True)
    def finish(self,out):
        self.stop.set();self.thread.join(35)
        boot.provider.save(out/'qmp.json',self.events)
        require(not self.thread.is_alive() and not self.events['errors'],'QMP controller completed')

def descendants(out,image):
    kernel,disk=image_paths(image)
    commands=['echo DEFAULT_CONSOLE_READY','cat /home/input','sleep 60000 &','jobs',
        'exec /bin/diag invalid-command','echo DEFAULT_CONSOLE_RESTARTED','jobs','exit 0']
    result=boot.exercise(out,kernel,disk,commands=commands,shell_exits=(2,0))
    raw=re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',result['stdout'])
    require(re.search(r'^job=[0-9]+$',raw,re.M) and re.search(r'^running=[0-9]+$',raw,re.M),
        'actual background job existed before shell exec')
    require('running=' not in raw.split('DEFAULT_CONSOLE_RESTARTED\n',1)[1],
        'replacement console has no inherited job')
    boot.provider.save(out/'development.json',dict(status='development_passed',
        shell_exec_with_live_job=True,original_resources_balanced=True,formal_acceptance=False,complete_p3=False))
    print('DEFAULT_DESCENDANTS_DEVELOPMENT_OK actual_exec=true resources=balanced formal_acceptance=false',flush=True)

def permissions(out,image):
    kernel,original=image_paths(image)
    app=boot.authenticated.shell.users(boot.authenticated.https.QEMU,boot.provider.ZIG)
    source=ROOT/'src/service_manager/default_boot_probe.c';sdk=boot.provider.SDK
    require(source.is_file(),'acceptance-only boundary probe')
    additions={}
    for name,extra in [('bin/boot-probe',[]),('bin/netd',['-DEL_BOOT_NETD_PROBE=1',
            sdk/'net/dhcp/mod.c',ROOT/'src/user_runtime/apps/net_service/policy.c'])]:
        target=out/('probe.full' if name.endswith('probe') else 'netd.full')
        result=app.capture([*boot.compiler_memory.flags(boot.provider.ZIG),sdk/'start.S',
            sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',*extra,source,'-o',target])
        boot.provider.save(out/(target.stem+'-build.json'),result)
        payload=bytearray(target.read_bytes());offset=struct.unpack_from('<Q',payload,32)[0]
        count=struct.unpack_from('<H',payload,56)[0]
        end=max([64,offset+56*count]+[r[2]+r[5] for r in
            [struct.unpack_from('<IIQQQQQQ',payload,offset+56*i) for i in range(count)] if r[0]])
        require(end<=16384,'unchanged original executable bound')
        struct.pack_into('<Q',payload,40,0);struct.pack_into('<HHH',payload,58,0,0,0)
        additions[name]=bytes(payload[:end])
    stream=io.BytesIO();disk=out/'permission.raw'
    with (tarfile.open(fileobj=io.BytesIO(original.read_bytes()[1048576:2097152])) as before,
            tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as after):
        for member in before.getmembers():
            if member.name not in additions:after.addfile(member,before.extractfile(member) if member.isfile() else None)
        for name,payload in additions.items():
            member=tarfile.TarInfo(name);member.mode=0o111;member.size=len(payload)
            after.addfile(member,io.BytesIO(payload))
    volume=stream.getvalue();require(len(volume)<=1048576,'original boot archive bound')
    require(len(additions)==2,'exact two acceptance replacements');app.boot_trust.audit(volume)
    with original.open('rb') as before,disk.open('xb') as after:after.write(before.read())
    with disk.open('r+b') as handle:handle.seek(1048576);handle.write(volume+bytes(1048576-len(volume)))
    commands=['echo DEFAULT_CONSOLE_READY','cat /home/input','run /bin/boot-probe','status',
        'sleep 60000 &','jobs','exec /bin/boot-probe kill','echo DEFAULT_CONSOLE_RESTARTED','jobs',
        'sleep 500','exit 0']
    result=boot.exercise(out,kernel,disk,commands=commands,shell_exits=(0x300000009,0))
    require('DEFAULT_PROBE_DENIED time_control=true console_controller=true diagnostics=allowed' in result['stdout'],
        'actual shell capability denial')
    require('NETD_SUPERVISION phase=Ready' in result['stdout'] and 'failure=0' in result['stdout'],
        'restricted netd reached readiness after actual permission checks')
    boot.provider.save(out/'development.json',dict(status='development_passed',shell_time_denied=True,
        netd_diagnostics_denied=True,console_controller_denied=True,self_sigkill_with_background=True,
        formal_acceptance=False,complete_p3=False))
    print('DEFAULT_PERMISSION_DEVELOPMENT_OK ring3=true self_sigkill=true formal_acceptance=false',flush=True)

def link(out,image):
    kernel,disk=image_paths(image);controller=LinkController()
    commands=['echo DEFAULT_CONSOLE_READY','/bin/diag status','cat /home/input','echo DEFAULT_OFFLINE_READY','sleep 10000',
        'echo DEFAULT_GETENT_BEGIN','run /bin/getent hosts www.baidu.com','status','echo DEFAULT_GETENT_END',
        'echo DEFAULT_HTTP_BEGIN','run /bin/curl -i http://www.baidu.com/robots.txt','status','echo DEFAULT_HTTP_END']
    for host in ['www.baidu.com','ping.chinaz.com']:
        commands+=['echo DEFAULT_HTTPS_BEGIN '+host,'run /bin/curl -i https://'+host+'/robots.txt','status',
            'echo DEFAULT_HTTPS_END '+host]
    commands+=['exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']
    try:
        result=boot.exercise(out,kernel,disk,public_https=True,commands=commands,observer=controller,link_initially_down=True)
    finally:controller.finish(out)
    raw=result['stdout'];text=re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',raw)
    require(raw.index('DEFAULT_OFFLINE_READY')<raw.index('EXTERNAL_LINK_TRANSITION from=false to=true')<
        raw.index('NETWORK_BOOT_TIME_READY'),'offline console before automatic link/time recovery')
    for name in ['GETENT','HTTP']:
        section=text.split('DEFAULT_'+name+'_BEGIN\n',1)[1].split('DEFAULT_'+name+'_END\n',1)[0]
        require(re.search(r'^0$',section,re.M),'ordinary '+name+' exit zero')
        require(re.search(r'^HTTP/1[.][01] 200(?: |$)',section,re.M) if name=='HTTP' else
            re.search(r'^[0-9.]+ www[.]baidu[.]com$',section,re.M),'ordinary '+name+' result')
    boot.provider.save(out/'development.json',dict(status='development_passed',offline_console=True,
        actual_link_down_up=True,http=True,getent=True,public_https=2,formal_acceptance=False,complete_p3=False))
    print('DEFAULT_LINK_DEVELOPMENT_OK http=true getent=true public_https=2 formal_acceptance=false',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',type=Path,required=True);parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--mode',choices=['stdio','link','descendants','permissions'],required=True)
    args=parser.parse_args();out=args.out_dir.resolve();image=args.image.resolve()
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh owned checks evidence')
    require(image.is_dir(),'existing built image');out.mkdir(parents=True)
    frozen=boot.authenticated.lifecycle.source();boot.provider.save(out/'source.json',frozen)
    {'stdio':stdio,'link':link,'descendants':descendants,'permissions':permissions}[args.mode](out,image)
    require(boot.authenticated.lifecycle.source()==frozen,'unchanged check inputs')
