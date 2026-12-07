"""Streaming capture; persist complete results before validating exit codes."""
import socket
import subprocess
import threading
import time
import os

def capture(args, *, root, record, require, env=None, expected=0, timeout=1800, cwd=None):
    args=list(map(str,args));print('COMMAND',subprocess.list2cmdline(args),flush=True)
    begin=time.monotonic();lines=[];expired=threading.Event()
    child=subprocess.Popen(args,cwd=cwd or root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace')
    def stop():expired.set();child.kill()
    timer=threading.Timer(timeout,stop);timer.start()
    try:
        for line in child.stdout:print(line,end='',flush=True);lines.append(line)
        code=child.wait()
    finally:
        timer.cancel()
        if child.poll() is None:child.kill();child.wait()
    result=dict(command=args,exit_code=code,seconds=round(time.monotonic()-begin,3),stdout=''.join(lines),timeout=expired.is_set())
    effective=os.environ if env is None else env
    result['cwd']=str(cwd or root)
    result['environment']={k:effective[k]for k in ['CARGO_HOME','CARGO_TARGET_DIR','RUSTC_WRAPPER','ELARA_GUEST_MANIFEST','TEMP','TMP','TMPDIR','ZIG_LOCAL_CACHE_DIR','ZIG_GLOBAL_CACHE_DIR','RUST_MIN_STACK']if k in effective}
    record(result);print('COMMAND_EXIT',code,'seconds',result['seconds'],flush=True)
    require(not expired.is_set(),'command timeout');require(expected is None or code==expected,f'unexpected command exit {code}, expected {expected}')
    return result

def vm(args, *, root, record, require, commands, expected=33):
    args=list(map(str,args));listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(30)
    args[args.index('-serial')+1]='chardev:uart'
    args+=['-chardev',f'socket,id=uart,host=127.0.0.1,port={listener.getsockname()[1]}']
    print('COMMAND',subprocess.list2cmdline(args),flush=True)
    begin=time.monotonic();lines=[];sent=[];expired=threading.Event()
    child=subprocess.Popen(args,cwd=root,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',errors='replace')
    def stop():expired.set();child.kill()
    timer=threading.Timer(180,stop);timer.start()
    try:
        connection,_=listener.accept();connection.settimeout(180)
        with connection,connection.makefile('r',encoding='utf-8',errors='replace') as stream:
            while True:
                try:line=stream.readline()
                except ConnectionResetError:break
                if not line:break
                print(line,end='',flush=True);lines.append(line)
                if line.strip()=='shell>' and len(sent)<len(commands):
                    command=commands[len(sent)];connection.sendall((command+'\n').encode());sent.append(command)
        code=child.wait();diagnostics=child.stdout.read()
        if diagnostics:print(diagnostics,end='',flush=True);lines.append(diagnostics)
    finally:
        timer.cancel();listener.close()
        if child.poll() is None:child.kill();child.wait()
    result=dict(command=args,exit_code=code,seconds=round(time.monotonic()-begin,3),stdout=''.join(lines),uart_commands=sent,timeout=expired.is_set())
    record(result);print('COMMAND_EXIT',code,'seconds',result['seconds'],flush=True)
    require(not expired.is_set(),'VM timeout');require(code==expected,'unexpected VM exit');require(sent==commands,'UART commands not consumed')
    for value in ['hello shell','disk-input!','error=2','hello data\nagain','status=47']:
        require(value in result['stdout'],'missing original shell response '+value)
    return result
