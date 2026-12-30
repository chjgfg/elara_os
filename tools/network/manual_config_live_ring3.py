"""Development live-handle Ring3 probe, reusing a verified unchanged kernel."""
from pathlib import Path
import argparse
import hashlib
import io
import json
import re
import shutil
import sys
import tarfile
sys.dont_write_bytecode = True
import default_boot as boot
import manual_config_live_fixture as peer
import manual_config_apply_nss_ring3 as nss
from manual_config_io_acceptance import save
from manual_config_apply_ring3 import phase_command,section
ROOT = boot.ROOT
JOURNAL_START, JOURNAL_SIZE = 4096*512, 146*512


def image(source,binary,out, *, app='src/user_runtime/apps/net_manual_live/mod.c',program='net-manual-live'):
    metadata = json.loads((source/'image/image.json').read_text(encoding='utf-8'))
    inventory = json.loads((source/'inventory.json').read_text(encoding='utf-8'))
    inputs = json.loads((source/'inputs.json').read_text(encoding='utf-8'))
    # Reuse only an exact owning-kernel source set; the new probe is userspace.
    build = json.loads((source/'image/kernel-build.json').read_text(encoding='utf-8'))
    line_endings=[]
    with tarfile.open(source/'frozen-inputs.tar.gz',mode='r|gz') as frozen:
        selected={}
        for member in frozen:
            if member.name in build['source']:
                assert member.isfile() and member.name not in selected
                selected[member.name]=frozen.extractfile(member).read()
        for name,digest in build['source'].items():
            assert inputs[name]['sha256'] == digest
            original=selected[name];current=(ROOT/name).read_bytes()
            assert hashlib.sha256(original).hexdigest() == digest,name
            assert current.replace(b'\r\n',b'\n') == original.replace(b'\r\n',b'\n'),name
            if current != original:line_endings.append(name)
    kernel = source/'image'/metadata['kernel']; disk = source/'image'/metadata['disk']
    for path in (kernel,disk):
        name = path.relative_to(source).as_posix()
        assert boot.provider.digest(path) == inventory[name]['sha256']
    out.mkdir(); shutil.copyfile(kernel,out/'kernel'); shutil.copyfile(disk,out/'disk.raw')
    old = disk.read_bytes()[1048576:2097152]; stream = io.BytesIO()
    payload = binary.read_bytes(); assert len(payload) <= 16384
    with tarfile.open(fileobj=io.BytesIO(old)) as before,tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as after:
        assert 'bin/'+program not in before.getnames()
        for member in before:
            after.addfile(member,before.extractfile(member) if member.isfile() else None)
        member = tarfile.TarInfo('bin/'+program);member.mode=0o111;member.size=len(payload)
        after.addfile(member,io.BytesIO(payload))
    volume = stream.getvalue();assert len(volume) <= 1048576
    boot.authenticated.shell.users(boot.authenticated.https.QEMU,boot.provider.ZIG).boot_trust.audit(volume)
    with (out/'disk.raw').open('r+b') as handle:
        handle.seek(1048576); handle.write(volume+bytes(1048576-len(volume)))
        handle.seek(4096*512); handle.write(bytes(146*512))
    save(out/'reuse.json',dict(kernel_sha256=boot.provider.digest(kernel),
        origin=source.relative_to(ROOT).as_posix(),kernel_source=build['source'],crlf_lf_equivalent=line_endings,
        original_disk_sha256=boot.provider.digest(disk),
        probe_sha256=boot.provider.digest(binary),probe_source_sha256=boot.provider.digest(ROOT/app),
        data_reset_on_copy_only=True,boot_volume_modified_on_copy_only=True))
    return out/'kernel',out/'disk.raw'


def run(source,binary,out, *, app='src/user_runtime/apps/net_manual_live/mod.c',program='net-manual-live',
        fixture=peer.Fixture,success='MANUAL_LIVE_ACCEPTANCE_OK',accepted=False):
    source,binary,out=source.resolve(),binary.resolve(),out.resolve()
    assert source.is_relative_to(ROOT/'target') and source.is_dir()
    assert binary.is_relative_to(ROOT/'target/network-manual-apply') and binary.is_file()
    assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    built=json.loads((binary.parent/'build.json').read_text(encoding='utf-8'))
    assert built['source_sha256'] == boot.provider.digest(ROOT/app)
    assert built['elf_sha256'] == boot.provider.digest(binary)
    out.mkdir(parents=True); kernel,disk=image(source,binary,out/'image',app=app,program=program)
    rows=[]
    for scenario in ('same','address','clear'):
        directory=out/scenario;directory.mkdir()
        with disk.open('rb') as handle:
            handle.seek(JOURNAL_START)
            (directory/'journal-before.bin').write_bytes(handle.read(JOURNAL_SIZE))
        commands=['echo DEFAULT_CONSOLE_READY','cat /home/input',
            phase_command('PREPARE','BEGIN'),
            'run /bin/netcfg manual apply 10.0.2.42/24 dns=10.0.2.3 route=7,0.0.0.0/0,10.0.2.2,321',
            'status','sleep 200','run /bin/ip addr','status','run /bin/ip route','status',
            phase_command('PREPARE','END'),phase_command('LIVE','BEGIN'),
            'run /bin/'+program+' '+scenario,'status','run /bin/ip addr','status','run /bin/ip route','status',
            phase_command('LIVE','END'),
            'exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']
        server=fixture()
        try:
            with server:
                result=boot.exercise(directory,kernel,disk,commands=commands,ethernet_fixture_port=server.port)
        finally:
            backend=dict(events=server.events,errors=server.errors,rows=server.rows,
                queries=server.queries,reset_rows=server.reset_rows)
            if hasattr(server,'accepted_rows'):backend['accepted_rows']=server.accepted_rows
            save(directory/'backend.json',backend)
            with disk.open('rb') as handle:
                handle.seek(JOURNAL_START)
                (directory/'journal-after.bin').write_bytes(handle.read(JOURNAL_SIZE))
        assert not server.errors,server.errors
        nss.check_traffic(result['stdout'],server.events)
        prepared=section(result['stdout'],'PREPARE');live=section(result['stdout'],'LIVE')
        assert '    inet 10.0.2.42/24\n' in prepared
        assert re.search(r'^default via 10[.]0[.]2[.]2 dev net1 metric 321$',prepared,re.M)
        metric=100 if scenario=='clear' else 322
        address={'same':'42','address':'43','clear':'15'}[scenario]
        assert '    inet 10.0.2.'+address+'/24\n' in live
        assert re.search(r'^default via 10[.]0[.]2[.]2 dev net1 metric '+str(metric)+'$',live,re.M)
        assert result['stdout'].count(success) == 1,result['stdout'][-6000:]
        assert 'MANUAL_LIVE_ERROR' not in result['stdout']
        assert [r['port'] for r in server.rows] == [54000,54002]
        assert [r['source'] for r in server.rows] == ['0a00022a',{'same':'0a00022a','address':'0a00022b','clear':'0a00020f'}[scenario]]
        count=3 if accepted else 2
        assert len([q for q in server.queries if q['name']=='fixture.elara']) == count
        if accepted:assert len(server.accepted_rows) == 2
        rows.append(dict(scenario=scenario,tcp_exchanges=count,dns_exchanges=count,ring3=True,formal=False))
        print('MANUAL_LIVE_RING3_BOOT_OK scenario='+scenario+' tcp='+str(count)+' dns='+str(count)+' formal=false',flush=True)
    save(out/'development.json',dict(status='development_observed',boots=rows,formal_acceptance=False,
        complete_category_3_4=False,complete_network_plan=False,windows_configuration_changes=0))
    print('MANUAL_LIVE_RING3_DEVELOPMENT_OK boots=3 formal=false',flush=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--binary',type=Path,required=True)
    parser.add_argument('--out-dir',type=Path,required=True)
    args=parser.parse_args();run(args.source,args.binary,args.out_dir)
