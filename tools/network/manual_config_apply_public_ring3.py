"""Default manual Apply and same-disk restore with existing public HTTPS gates.

Uses only the default release's existing TCP/443 permission, production roots
and pinned authenticated time. Never approves an RTC or changes host networking.
Development evidence; not the whole category or a formal acceptance receipt.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import default_boot as boot
from manual_config_apply_nss_ring3 import snapshot, traffic
from manual_config_apply_ring3 import section, phase_command
from manual_config_io_acceptance import save
ROOT = boot.ROOT


def run(image, out):
    image, out = image.resolve(), out.resolve()
    assert image.is_relative_to(ROOT/'target') and image.is_dir()
    assert out.is_relative_to(ROOT/'target') and not out.exists()
    out.mkdir(parents=True)
    before = boot.provider.source_identity(); save(out/'sources.json', before)
    assert json.loads((image/'manual-inputs.json').read_text(encoding='utf-8')) == before
    manifest = json.loads((image/'image.json').read_text(encoding='utf-8'))
    kernel, disk = [(image/manifest[k]).resolve() for k in ['kernel','disk']]
    assert all(p.is_relative_to(image) and p.is_file() for p in [kernel,disk])
    assert boot.provider.digest(kernel) == manifest['kernel_sha256']
    def immutable():
        with disk.open('rb') as handle:
            handle.seek(1048576); data=handle.read(1048576)
        assert len(data)==1048576 and hashlib.sha256(data).hexdigest()==manifest['boot_volume_sha256']
    immutable()
    save(out/'identity.json',dict(image=str(image),kernel_sha256=manifest['kernel_sha256'],
        disk_before_sha256=boot.provider.digest(disk),data_reset=False,
        boot_volume_sha256=manifest['boot_volume_sha256'],time_policy='roughtime-pinned'))
    summaries=[]
    for epoch in (1,2):
        directory=out/('apply' if epoch==1 else 'restore'); directory.mkdir()
        save(directory/'journal-before.json',snapshot(directory,'journal-before',disk))
        commands=['echo DEFAULT_CONSOLE_READY','cat /home/input',phase_command('PUBLIC','BEGIN')]
        if epoch==1:
            commands += ['run /bin/netcfg manual apply 10.0.2.42/24 dns=10.0.2.3 route=7,0.0.0.0/0,10.0.2.2,321','status']
        commands += ['sleep 10000','run /bin/netcfg manual status','status',
            'run /bin/ip addr','status','run /bin/ip route','status',phase_command('PUBLIC','END')]
        for host in ('www.baidu.com','ping.chinaz.com'):
            commands += [boot.https_command(host,'BEGIN'),
                'run /bin/curl -i https://'+host+'/robots.txt','status',boot.https_command(host,'END')]
        commands += ['exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']
        result=boot.exercise(directory,kernel,disk,commands=commands,public_https=True)
        save(directory/'journal-after.json',snapshot(directory,'journal-after',disk))
        raw=result['stdout']; actual=section(raw,'PUBLIC')
        assert '    inet 10.0.2.42/24\n' in actual and 'error=' not in actual
        assert 'desired apply (not an acknowledgement of Applied)' in actual
        assert re.search(r'^default via 10[.]0[.]2[.]2 dev net[0-9]+ metric 321$',actual,re.M)
        exits=list(map(int,re.findall(r'status=([0-9]+)\n',actual)))
        assert len(exits)==(4 if epoch==1 else 3) and not any(exits)
        if epoch==2:
            assert all(bytes.fromhex(f)[34:38] != bytes.fromhex('00440043') for f in traffic(raw,'TX')), 'persisted manual Apply never starts cold DHCP'
        rows=[]
        for host in ('www.baidu.com','ping.chinaz.com'):
            window=boot.https_section(raw,host)
            frames=[bytes.fromhex(f) for f in traffic(window,'TX')]
            tcp=[f for f in frames if f[12:14]==b'\x08\x00' and f[23]==6]
            assert tcp and all(f[26:30]==bytes((10,0,2,42)) and f[36:38]==b'\x01\xbb' for f in tcp), 'real HTTPS uses only applied manual source and original 443 grant'
            peers=sorted({f[30:34].hex() for f in tcp})
            rows.append(dict(host=host,path='/robots.txt',source='10.0.2.42',peers=peers,
                tcp_frames=len(tcp),status=200,certificate_validation=True,production_roots=True,production_time=True))
        immutable(); assert boot.provider.source_identity()==before
        summary=dict(boot=epoch,ring3=True,https=rows,manual_restore=epoch==2,
            formal_acceptance=False,complete_category_3_4=False)
        save(directory/'checked.json',summary); summaries.append(summary)
        print('MANUAL_APPLY_PUBLIC_BOOT_OK boot='+str(epoch)+' public_https=2 source=10.0.2.42 production_time=true formal=false',flush=True)
    save(out/'development.json',dict(status='development_observed',boots=summaries,ring3=True,
        public_https=4,production_time=True,formal_acceptance=False,complete_category_3_4=False,
        complete_network_plan=False,windows_configuration_changes=0,disk_after_sha256=boot.provider.digest(disk)))
    print('MANUAL_APPLY_PUBLIC_RING3_DEVELOPMENT_OK boots=2 public_https=4 formal=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',type=Path,required=True); parser.add_argument('--out-dir',type=Path,required=True)
    args=parser.parse_args(); run(args.image,args.out_dir)
