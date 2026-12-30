"""Default release manual desired-file cold/apply/reboot/clear smoke in QEMU.

Development only: not a substitute for formal freeze, independent semantic audit,
NSS/application evidence or the original regression matrix. No Windows changes.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import default_boot as boot
import manual_config_apply_acceptance as apply
from manual_config_io_acceptance import save
ROOT=boot.ROOT


def phase_command(name,edge):
    assert re.fullmatch(r'[A-Z][A-Z0-9_]*',name) and edge in ('BEGIN','END')
    # Echo writes its argument and newline separately. Frame the complete one-
    # argument write instead of assuming concurrent init cannot precede newline.
    return 'echo "@@MANUAL_'+name+'_'+edge+'@@"'


def phase_bounds(raw,name):
    tokens=list(re.finditer(r'@@MANUAL_([A-Z][A-Z0-9_]*?)_(BEGIN|END)@@',raw))
    assert len(tokens)%2==0,'unpaired phase token'
    spans={}
    for begin,end in zip(tokens[::2],tokens[1::2]):
        label,edge=begin.groups()
        assert edge=='BEGIN' and end.groups()==(label,'END'),'unordered/nested phase'
        assert label not in spans,'duplicate phase'
        spans[label]=(begin.end(),end.start(),begin.start())
    assert name in spans,'missing complete phase '+name
    return spans[name]


def before_section(raw,name):
    return raw[:phase_bounds(raw,name)[2]]


def section(raw,name,*,wire=False):
    start,end,_=phase_bounds(raw,name)
    text=raw[start:end]
    return text if wire else re.sub(r'EXTERNAL_NIC_(?:TX|RX) hex=[0-9a-f]+\n','',text)


def run(image,out):
    image,out=image.resolve(),out.resolve()
    assert out.is_relative_to(ROOT/'target') and not out.exists()
    assert image.is_relative_to(ROOT/'target')
    out.mkdir(parents=True);temporary=out/'compiler-temp';temporary.mkdir()
    os.environ.update(TMP=str(temporary),TEMP=str(temporary),TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-global'))
    before=boot.provider.source_identity();save(out/'sources.json',before)
    if not image.exists():
        image.mkdir(parents=True);save(image/'manual-inputs.json',before);kernel,disk=boot.build(image)
    else:
        assert json.loads((image/'manual-inputs.json').read_text(encoding='utf-8'))==before,'existing image exact input identity'
        manifest=json.loads((image/'image.json').read_text(encoding='utf-8'))
        kernel,disk=[(image/manifest[k]).resolve() for k in ['kernel','disk']]
        assert all(p.is_relative_to(image) and p.is_file() for p in [kernel,disk])
        assert boot.provider.digest(kernel)==manifest['kernel_sha256']
    save(out/'identity.json',dict(image=str(image),kernel_sha256=boot.provider.digest(kernel),disk_before_sha256=boot.provider.digest(disk),data_reset=False))
    base=['echo DEFAULT_CONSOLE_READY','cat /home/input']
    apply_commands=base+[
        phase_command('APPLY','BEGIN'),
        'run /bin/netcfg manual apply 10.0.2.42/24 dns=- route=7,0.0.0.0/0,10.0.2.2,321',
        'status','sleep 100','run /bin/netcfg manual status','status','run /bin/ip addr','status','run /bin/ip route','status',
        phase_command('APPLY','END'),'exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']
    directory=out/'apply';directory.mkdir()
    first=boot.exercise(directory,kernel,disk,offline=True,commands=apply_commands)
    raw=section(first['stdout'],'APPLY')
    assert 'desired saved (not Applied; netd reconciliation pending)' in raw
    assert 'desired apply (not an acknowledgement of Applied)' in raw
    assert '    inet 10.0.2.42/24\n' in raw
    assert re.search(r'^default via 10[.]0[.]2[.]2 dev net[0-9]+ metric 321$',raw,re.M)
    assert 'error=' not in raw
    assert 'NETD_MANUAL_GRANT ' in first['stdout']
    save(directory/'checked.json',dict(status='development_observed',ring3=True,manual_file_apply=True,formal_acceptance=False))
    commands=base+[phase_command('RESTORED','BEGIN'),'sleep 100','run /bin/netcfg manual status','status','run /bin/ip addr','status','run /bin/ip route','status',
        phase_command('RESTORED','END'),phase_command('CLEAR','BEGIN'),'run /bin/netcfg manual clear','status','sleep 200',
        'run /bin/netcfg manual status','status','run /bin/ip addr','status','run /bin/ip route','status',phase_command('CLEAR','END'),
        'exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']
    directory=out/'restore-clear';directory.mkdir()
    second=boot.exercise(directory,kernel,disk,offline=True,commands=commands)
    restored=section(second['stdout'],'RESTORED');cleared=section(second['stdout'],'CLEAR')
    assert 'desired apply (not an acknowledgement of Applied)' in restored and '    inet 10.0.2.42/24\n' in restored
    assert re.search(r'^default via 10[.]0[.]2[.]2 dev net[0-9]+ metric 321$',restored,re.M)
    assert 'EXTERNAL_NIC_TX hex=' not in before_section(second['stdout'],'CLEAR'),'no cold DHCP before persisted manual Clear'
    assert 'error=' not in restored+cleared
    assert '    inet 10.0.2.15/24\n' in cleared and '    inet 10.0.2.42/24\n' not in cleared
    assert 'desired clear (not an acknowledgement of DHCP)' in cleared and 'desired saved' in cleared
    commands=base+[phase_command('TOMBSTONE','BEGIN'),'sleep 100','run /bin/netcfg manual status','status','run /bin/ip addr','status','run /bin/ip route','status',
        phase_command('TOMBSTONE','END'),'exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']
    directory=out/'tombstone';directory.mkdir()
    third=boot.exercise(directory,kernel,disk,offline=True,commands=commands)
    tombstone=section(third['stdout'],'TOMBSTONE')
    assert 'desired clear (not an acknowledgement of DHCP)' in tombstone
    assert '    inet 10.0.2.15/24\n' in tombstone and '    inet 10.0.2.42/24\n' not in tombstone
    assert 'error=' not in tombstone
    assert boot.provider.source_identity()==before,'source drift during guest runs'
    save(out/'development.json',dict(status='development_observed',boots=3,ring3=True,formal_acceptance=False,
        complete_category_3_4=False,windows_configuration_changes=0,disk_after_sha256=boot.provider.digest(disk)))
    print('MANUAL_APPLY_RING3_DEVELOPMENT_OK boots=3 formal=false complete_category_3_4=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',type=Path,required=True);parser.add_argument('--out-dir',type=Path,required=True)
    args=parser.parse_args();run(args.image,args.out_dir)
