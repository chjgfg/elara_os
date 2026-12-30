"""Owned QEMU blkdebug backend: real virtual block errors, not power loss."""
from pathlib import Path
import argparse
import hashlib
import json
import subprocess
import sys
import socket
import threading
import time
sys.dont_write_bytecode = True
from manual_config_io_acceptance import save
from manual_config_service_acceptance import ROOT

QEMU = ROOT/'target/platform-tools/qemu-20260811'


def node(disk, rules, states=()):
    assert disk.is_file() and disk.resolve().is_relative_to(ROOT/'target/network-manual-apply')
    value = {'driver':'blkdebug', 'image':{'driver':'file','filename':str(disk.resolve())}}
    if rules: value['inject-error'] = list(rules)
    if states: value['set-state'] = list(states)
    # Raw emits BLKDBG_WRITE_AIO on its file child. Putting blkdebug directly
    # at the root accepts the rule but never receives that event.
    return {'driver':'raw','file':value}


def rule(event, *, sector=None, state=None):
    value = {'event':event, 'errno':5, 'once':True, 'immediately':False}
    if sector is not None: value['sector'] = sector
    if state is not None: value['state'] = state
    return value


class Backend:
    """Opt-in owned disk replacement; QMP errors must reach actual device stats."""
    def __init__(self,disk,rules=(),states=()):
        self.disk=disk.resolve(); self.options=node(self.disk,rules,states)
        self.ready=threading.Event();self.records=[];self.errors=[];self.snapshots=[];self.events=[]
        self.stream=None;self.connection=None;self.thread=None

    def configure(self,args):
        args=list(map(str,args)); at=args.index('-drive')
        assert args.count('-drive')==1 and args[at+1]==(
            'file='+str(self.disk)+',format=raw,if=none,id=asyncblock,cache=writeback')
        assert any('virtio-blk-pci,' in x and 'drive=asyncblock' in x for x in args)
        options={**self.options,'node-name':'asyncblock'}
        args[at:at+2]=['-blockdev',json.dumps(options,separators=(',',':'))]
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));port=listener.getsockname()[1]
        args+=['-S','-qmp','tcp:127.0.0.1:'+str(port)+',server=on,wait=off']
        self.thread=threading.Thread(target=self.start,args=(port,),daemon=True,name='block-fault-qmp')
        self.thread.start();return args

    def call(self,name,arguments=None):
        row={'execute':name,'id':len(self.records)}
        if arguments is not None:row['arguments']=arguments
        self.stream.write(json.dumps(row).encode()+b'\n')
        while True:
            raw=self.stream.readline();assert raw,'QMP unexpectedly closed'
            result=json.loads(raw)
            if result.get('id')==row['id']:
                row['reply']=result;self.records.append(row)
                assert 'return' in result and 'error' not in result,result
                return result['return']
            assert 'event' in result,result
            self.events.append(result)

    def start(self,port):
        try:
            deadline=time.monotonic()+30
            while True:
                try:self.connection=socket.create_connection(('127.0.0.1',port),timeout=1);break
                except OSError:
                    assert time.monotonic()<deadline,'QMP startup deadline'
                    time.sleep(.05)
            self.connection.settimeout(30)
            self.stream=self.connection.makefile('rwb',buffering=0)
            assert 'QMP' in json.loads(self.stream.readline()),'QMP greeting'
            self.call('qmp_capabilities');self.call('cont')
        except Exception as error:self.errors.append(repr(error))
        finally:self.ready.set()

    def __call__(self,line):
        names=[name for name in ('BLOCK_TRY_BEGIN','BLOCK_DONE_END') if '@@MANUAL_'+name+'@@' in line]
        if not names:return
        assert self.ready.wait(35) and not self.errors,self.errors
        assert len(names)==1 and names[0] not in [s['marker'] for s in self.snapshots],'unique snapshot'
        self.snapshots.append(dict(marker=names[0],blocks=self.call('query-blockstats')))

    def finish(self,out,*,require_complete=True):
        if self.thread is not None:self.thread.join(35)
        if self.stream is not None:self.stream.close()
        if self.connection is not None:self.connection.close()
        save(out/'block-qmp.json',dict(options=self.options,commands=self.records,errors=self.errors,events=self.events,
                                     snapshots=self.snapshots))
        if require_complete:
            assert self.thread is not None and not self.thread.is_alive() and not self.errors
            assert [s['marker'] for s in self.snapshots]==['BLOCK_TRY_BEGIN','BLOCK_DONE_END']


def preflight(out):
    out = out.resolve()
    assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    out.mkdir(parents=True)
    executable = QEMU/'qemu-io.exe'
    assert executable.is_file()
    results = []
    for kind, rules, commands in [
        ('none', [], ['write -P 17 512 512','write -P 34 512 512']),
        ('write', [rule('write_aio',sector=1)], ['write -P 17 512 512','write -P 34 1024 512','write -P 51 512 512']),
        ('flush', [rule('flush_to_disk')], ['write -P 17 512 512','flush','write -P 34 1024 512','flush']),
    ]:
        disk = out/(kind+'.raw'); disk.write_bytes(bytes(4096))
        options = node(disk,rules)
        command = [str(executable),'-t','writeback']
        for item in commands: command += ['-c',item]
        command += ['json:'+json.dumps(options,separators=(',',':'))]
        completed = subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                                   text=True,encoding='utf-8',errors='strict',timeout=30)
        row = dict(kind=kind,command=command,exit_code=completed.returncode,stdout=completed.stdout,
                   disk_sha256=hashlib.sha256(disk.read_bytes()).hexdigest())
        save(out/(kind+'.json'),row); print(completed.stdout,end='',flush=True)
        assert completed.returncode == (0 if kind=='none' else 1), row
        # qemu-io flush reports failure only through process status; unlike
        # write, its command does not print strerror. Both successful writes
        # are independently checked below; the no-rule process must exit 0.
        assert completed.stdout.count('Input/output error') == (1 if kind=='write' else 0), row
        data = disk.read_bytes()
        assert data[512:1024] == bytes([51 if kind=='write' else 34 if kind=='none' else 17])*512
        if kind!='none': assert data[1024:1536] == bytes([34])*512
        results.append(row)
    save(out/'preflight.json',dict(status='backend_preflight_passed',qemu_io_sha256=
        hashlib.sha256(executable.read_bytes()).hexdigest(),cases=results,ring3=False,power_loss=False))
    # Collection before configure, or after a known startup failure, must not
    # replace the original exception with a missing-thread/snapshot assertion.
    lifecycle=[]
    for name,errors in [('unconfigured',[]),('startup-error',['designated original startup failure'])]:
        folder=out/name;folder.mkdir();backend=Backend(out/'none.raw');backend.errors=list(errors)
        backend.finish(folder,require_complete=False)
        value=json.loads((folder/'block-qmp.json').read_text(encoding='utf-8'))
        assert value['errors']==errors and value['snapshots']==[]
        positive=out/(name+'-incomplete-success');positive.mkdir()
        try:backend.finish(positive,require_complete=True)
        except AssertionError:lifecycle.append(dict(name=name,failure_collected=True,incomplete_success_refused=True))
        else:raise AssertionError('incomplete backend accepted as successful')
    save(out/'lifecycle.json',dict(cases=lifecycle,ring3=False,original_error_preserved=True))
    print('MANUAL_BLOCK_BACKEND_OK cases=3 real_virtual_io=true ring3=false power_loss=false',flush=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    preflight(parser.parse_args().out_dir)
