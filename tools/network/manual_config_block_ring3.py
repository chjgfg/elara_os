"""Real guest /data commit failures through QEMU blkdebug; development only."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import shutil
import sys
sys.dont_write_bytecode=True
import manual_config_apply_nss_ring3 as nss
import manual_config_block_backend as block
import manual_config_block_audit as audit
from manual_config_io_acceptance import save
from manual_config_apply_ring3 import phase_command as phase,section
ROOT=nss.ROOT
START,SIZE=4096*512,146*512
APPLY='run /bin/netcfg manual apply 10.0.2.{}/24 dns=10.0.2.3 route=7,0.0.0.0/0,10.0.2.2,{}'
BASE=['echo DEFAULT_CONSOLE_READY','cat /home/input','sleep 200']
END=['exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']


def identity(kernel,disk):
    data=disk.read_bytes()
    return dict(kernel_sha256=nss.boot.provider.digest(kernel),disk_bytes=len(data),
        disk_sha256=hashlib.sha256(data).hexdigest(),journal_sha256=hashlib.sha256(data[START:START+SIZE]).hexdigest(),
        immutable_sha256=hashlib.sha256(data[:START]+data[START+SIZE:]).hexdigest())


def snapshot(folder,name,disk):
    data=nss.lease.journal_bytes(disk);(folder/(name+'.bin')).write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def exercise(folder,kernel,disk,commands,rules=(),states=()):
    folder.mkdir();snapshot(folder,'journal-before',disk)
    before=identity(kernel,disk);save(folder/'identity-before.json',before)
    backend=block.Backend(disk,rules,states);server=nss.fixture.Fixture()
    succeeded=False
    try:
        with server:
            result=nss.boot.exercise(folder,kernel,disk,commands=commands,
                ethernet_fixture_port=server.port,block_backend=backend)
        succeeded=True
    finally:
        save(folder/'backend.json',dict(events=server.events,errors=server.errors,rows=server.rows,queries=server.queries))
        snapshot(folder,'journal-after',disk);backend.finish(folder,require_complete=succeeded)
        after=identity(kernel,disk);save(folder/'identity-after.json',after)
    assert before['immutable_sha256']==after['immutable_sha256'],'immutable disk regions unchanged'
    assert before['kernel_sha256']==after['kernel_sha256'],'executed kernel unchanged'
    assert not server.errors,server.errors
    nss.check_traffic(result['stdout'],server.events)
    return result,backend,server


def run(out,kinds):
    out=out.resolve()
    assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    out.mkdir(parents=True)
    before=nss.boot.provider.source_identity();save(out/'sources.json',before)
    image=out/'image';image.mkdir();temporary=out/'compiler-temp';temporary.mkdir()
    os.environ.update(TMP=str(temporary),TEMP=str(temporary),TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-global'))
    save(image/'manual-inputs.json',before);kernel,seed=nss.boot.build(image)
    commands=BASE+[phase('BLOCK_TRY','BEGIN'),phase('BLOCK_TRY','END')]+nss.phase(
        'SEED',APPLY.format(42,321).removeprefix('run /bin/netcfg manual '))+[
        phase('BLOCK_DONE','BEGIN'),phase('BLOCK_DONE','END')]+END
    result,backend,server=exercise(out/'seed',kernel,seed,commands)
    nss.check_phase(result['stdout'],'SEED','10.0.2.42','10.0.2.3',321)
    banks=nss.lease.journal(seed);active=banks[-1]
    assert active['records']['/data/netd.manual'][1][40:44]==bytes((10,0,2,42))
    # Before the shell, init increments service.epoch in one existing-file
    # Journal commit (73 writes, 3 guest flush requests including sync).
    # That toggles banks once: the later CLI writes to the seed's active bank.
    next_header=4096+active['bank']*73
    rows=[]
    for kind in kinds:
        case=out/kind;case.mkdir();disk=case/'disk.raw';shutil.copyfile(seed,disk)
        rules=[];states=[]
        if kind!='none':
            # Every transition observes the event's original state; never
            # chain 73 transitions on one write. The QMP start snapshot below
            # must independently prove exactly 73 pre-CLI writes and no error.
            states=[{'event':'write_aio','state':i,'new_state':i+1} for i in range(1,75)]
        if kind in ('payload','payload72','header'):
            rules=[block.rule('write_aio',sector=next_header+{'payload':1,'payload72':72,'header':0}[kind],
                              state=74 if kind=='payload' else 75)]
        elif kind in ('flush1','flush2'):
            rules=[block.rule('flush_to_disk',state=75 if kind=='flush1' else 76)]
            if kind=='flush2':states.append({'event':'flush_to_disk','state':75,'new_state':76})
        else:assert kind=='none'
        commands=BASE+[phase('BLOCK_TRY','BEGIN'),APPLY.format(43,322),'status','sleep 200',
            'run /bin/netcfg manual status','status','run /bin/ip addr','status','run /bin/ip route','status',
            phase('BLOCK_TRY','END')]
        if kind!='none':commands += [phase('BLOCK_RETRY','BEGIN'),APPLY.format(43,322),'status',phase('BLOCK_RETRY','END')]
        commands += [phase('BLOCK_NETWORK','BEGIN'),'run /bin/getent hosts fixture.elara','status',
            'run /bin/curl -i http://fixture.elara/robots.txt','status',phase('BLOCK_NETWORK','END'),
            phase('BLOCK_DONE','BEGIN'),phase('BLOCK_DONE','END')]+END
        result,backend,server=exercise(case/'failure',kernel,disk,commands,rules,states)
        text=section(result['stdout'],'BLOCK_TRY')
        statuses=list(map(int,re.findall(r'status=([0-9]+)\n',text)))
        save(case/'observed.json',dict(kind=kind,statuses=statuses,next_header=next_header,
            stdout=text,qmp_snapshots=backend.snapshots,formal_acceptance=False))
        print('MANUAL_BLOCK_RING3_OBSERVED kind='+kind+' statuses='+repr(statuses),flush=True)
        checked=audit.failure(case/'failure',kind,retry=kind!='none',network=True)
        save(case/'checked.json',checked)
        restored=checked['disk_selection']['address'];metric=322 if restored.endswith('.43') else 321
        # Same failed disk, no seed restoration. Start of recovery must see
        # precisely the previous guest's final bytes, including invalid bank.
        failed_bytes=nss.lease.journal_bytes(disk)
        commands=BASE+[phase('BLOCK_TRY','BEGIN'),phase('BLOCK_TRY','END')]+nss.phase('RESTORED')+nss.phase(
            'REWRITE',APPLY.format(43,322).removeprefix('run /bin/netcfg manual '))+[
            phase('BLOCK_DONE','BEGIN'),phase('BLOCK_DONE','END')]+END
        recovered,recovery_backend,recovery_peer=exercise(case/'recovery',kernel,disk,commands)
        assert (case/'recovery/journal-before.bin').read_bytes()==failed_bytes
        nss.check_phase(recovered['stdout'],'RESTORED',restored,'10.0.2.3',metric)
        nss.check_phase(recovered['stdout'],'REWRITE','10.0.2.43','10.0.2.3',322)
        before_stats,_=audit.stats(recovery_backend.snapshots[0]);after_stats,_=audit.stats(recovery_backend.snapshots[1])
        assert all(after_stats[k]==before_stats[k]==0 for k in ['failed_wr_operations','failed_flush_operations','failed_rd_operations'])
        assert audit.mounted(nss.lease.journal_bytes(disk))['address']=='10.0.2.43'
        rows.append(dict(kind=kind,statuses=statuses,fault=checked,recovery_address=restored,same_disk=True))
        print('MANUAL_BLOCK_RECOVERY_OK kind='+kind+' restored='+restored+' rewritten=10.0.2.43 formal=false',flush=True)
        assert nss.boot.provider.source_identity()==before,'source drift during development run'
    save(out/'development.json',dict(status='development_observed',cases=rows,ring3=True,
        formal_acceptance=False,complete_category_3_3=False,power_loss=False))
    print('MANUAL_BLOCK_RING3_DEVELOPMENT_OK cases='+str(len(rows))+' boots='+str(1+len(rows)*2)+' formal=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--kinds',nargs='+',choices=list(audit.COSTS),default=list(audit.COSTS))
    args=parser.parse_args();run(args.out_dir,args.kinds)
