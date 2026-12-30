"""Development: original DHCP policy CLI, genuine virtual block EIO and recovery."""
from pathlib import Path
import argparse
import json
import os
import re
import shutil
import sys
sys.dont_write_bytecode=True
import manual_config_block_ring3 as harness
import manual_config_block_audit as manual
import dhcp_policy_verify as policy
ROOT,save=harness.ROOT,harness.save
OLD=(0,4000,4,1000,10000,321)
NEW=(0,7000,3,2000,20000,322)


def command(values):return 'run /bin/netd --policy-set '+' '.join(map(str,values))


def mounted(data):
    assert len(data)==74752,'complete policy journal'
    clean=bytearray(data);kinds=[]
    for bank in range(2):
        at=bank*37376;header=data[at:at+512];payload=data[at+512:at+37376]
        valid=(header[:8]==b'ELARAD04' and policy.lease.word(header,8)>0 and not any(header[32:])
            and policy.lease.word(header,24)==policy.lease.fnv(header[:24])
            and policy.lease.word(header,16)==policy.lease.fnv(payload))
        kind='valid' if valid else 'empty' if not any(header+payload) else 'invalid';kinds.append(kind)
        if kind=='invalid':clean[at:at+37376]=bytes(37376)
    banks=policy.lease.journal(bytes(clean));assert banks,'one committed policy bank'
    sequence,records=banks[-1]
    assert records[policy.POLICY][0]==0
    record=records[policy.POLICY][1]
    expected=OLD if record==policy.record(OLD) else NEW if record==policy.record(NEW) else None
    assert expected is not None,'all 160 policy bytes, bounds, checksum and reserved fields'
    return dict(sequence=sequence,bank_kinds=kinds,values=expected,
        disposition='Previous' if 'invalid' in kinds else 'Committed',records=records)


def show(raw,name,expected):
    text=harness.section(raw,name)
    assert 'netd next-boot=saved '+policy.fields(expected)+'\n' in text,'actual next-boot policy show'
    return text


def run(out,kinds):
    out=out.resolve();assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    out.mkdir(parents=True);before=harness.nss.boot.provider.source_identity();save(out/'sources.json',before)
    image=out/'image';image.mkdir();temporary=out/'compiler-temp';temporary.mkdir()
    os.environ.update(TMP=str(temporary),TEMP=str(temporary),TMPDIR=str(temporary),
        ZIG_LOCAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-global'))
    save(image/'manual-inputs.json',before);kernel,seed=harness.nss.boot.build(image)
    phase=harness.phase
    commands=harness.BASE+[phase('BLOCK_TRY','BEGIN'),phase('BLOCK_TRY','END')]+harness.nss.phase(
        'SEED',harness.APPLY.format(42,321).removeprefix('run /bin/netcfg manual '))+[
        phase('POLICY_SEED','BEGIN'),command(OLD),'status','run /bin/netd --policy-show','status',
        phase('POLICY_SEED','END'),phase('BLOCK_DONE','BEGIN'),phase('BLOCK_DONE','END')]+harness.END
    result,_,_=harness.exercise(out/'seed',kernel,seed,commands)
    assert re.findall(r'status=(\d+)\n',show(result['stdout'],'POLICY_SEED',OLD))==['0','0']
    seed_bytes=harness.nss.lease.journal_bytes(seed);seed_policy=mounted(seed_bytes)
    assert seed_policy['values']==OLD
    active=max(range(2),key=lambda b:policy.lease.word(seed_bytes[b*37376:b*37376+512],8))
    next_header=4096+active*73;rows=[]
    for kind in kinds:
        folder=out/kind;folder.mkdir();disk=folder/'disk.raw';shutil.copyfile(seed,disk)
        rules=[];states=[]
        if kind!='none':states=[{'event':'write_aio','state':i,'new_state':i+1} for i in range(1,75)]
        if kind in ('payload','payload72','header'):
            rules=[harness.block.rule('write_aio',sector=next_header+{'payload':1,'payload72':72,'header':0}[kind],
                state=74 if kind=='payload' else 75)]
        elif kind in ('flush1','flush2'):
            rules=[harness.block.rule('flush_to_disk',state=75 if kind=='flush1' else 76)]
            if kind=='flush2':states.append({'event':'flush_to_disk','state':75,'new_state':76})
        else:assert kind=='none'
        commands=harness.BASE+[phase('BLOCK_TRY','BEGIN'),command(NEW),'status',
            'run /bin/netd --policy-show','status','sleep 200','run /bin/ip addr','status',
            'run /bin/ip route','status',phase('BLOCK_TRY','END')]
        if kind!='none':commands += [phase('POLICY_RETRY','BEGIN'),command(NEW),'status',phase('POLICY_RETRY','END')]
        commands += [phase('BLOCK_NETWORK','BEGIN'),'run /bin/getent hosts fixture.elara','status',
            'run /bin/curl -i http://fixture.elara/robots.txt','status',phase('BLOCK_NETWORK','END'),
            phase('BLOCK_DONE','BEGIN'),phase('BLOCK_DONE','END')]+harness.END
        result,backend,_=harness.exercise(folder/'failure',kernel,disk,commands,rules,states)
        raw=result['stdout'];text=harness.section(raw,'BLOCK_TRY')
        statuses=re.findall(r'status=(\d+)\n',text)
        assert statuses==(['0']*4 if kind=='none' else ['78','78','0','0']),('exact policy CLI outcomes',kind,statuses)
        if kind=='none':show(raw,'BLOCK_TRY',NEW)
        else:
            assert 'netd next-boot=' not in text,'failed policy read must not silently default'
            assert re.findall(r'status=(\d+)\n',harness.section(raw,'POLICY_RETRY'))==['78']
        assert '    inet 10.0.2.42/24\n' in text and 'default via 10.0.2.2 dev net1 metric 321\n' in text
        manual.qmp_cost(dict(errors=backend.errors,snapshots=backend.snapshots,events=backend.events),kind)
        failed_bytes=harness.nss.lease.journal_bytes(disk);selected=mounted(failed_bytes)
        expected=NEW if kind in ('none','flush2') else OLD
        assert selected['values']==expected and selected['sequence']==seed_policy['sequence']+(2 if kind in ('none','flush2') else 1)
        commands=harness.BASE+[phase('BLOCK_TRY','BEGIN'),phase('BLOCK_TRY','END'),
            phase('POLICY_RESTORED','BEGIN'),'run /bin/netd --policy-show','status',phase('POLICY_RESTORED','END'),
            phase('POLICY_REWRITE','BEGIN'),command(NEW),'status','run /bin/netd --policy-show','status',
            phase('POLICY_REWRITE','END'),phase('BLOCK_DONE','BEGIN'),phase('BLOCK_DONE','END')]+harness.nss.phase(
            'POLICY_ACTIVATED','clear')+harness.END
        recovered,recovery_backend,_=harness.exercise(folder/'recovery',kernel,disk,commands)
        raw=recovered['stdout'];show(raw,'POLICY_RESTORED',expected);show(raw,'POLICY_REWRITE',NEW)
        assert (folder/'recovery/journal-before.bin').read_bytes()==failed_bytes,'same failed policy disk into recovery'
        observed='DATA_RECOVERY Some('+selected['disposition']+' { sequence: '+str(selected['sequence'])
        assert raw.count('DATA_RECOVERY ')==1 and observed in raw,'actual policy recovery selection'
        harness.nss.check_phase(raw,'POLICY_ACTIVATED','10.0.2.15','10.0.2.3',322)
        manual.qmp_cost(dict(errors=recovery_backend.errors,snapshots=recovery_backend.snapshots,events=recovery_backend.events),'none')
        final=mounted(harness.nss.lease.journal_bytes(disk));assert final['values']==NEW
        policy.lease.saved_matches(final['records'][policy.LEASE][1],recovered,
            json.loads((folder/'recovery/backend.json').read_text(encoding='utf-8')))
        rows.append(dict(kind=kind,statuses=statuses,restored_values=list(expected),
            disposition=selected['disposition'],activated_metric=322,same_disk=True))
        assert harness.nss.boot.provider.source_identity()==before,'input drift in policy development'
        print('POLICY_BLOCK_RECOVERY_OK kind='+kind+' metric=322 same_disk=true formal=false',flush=True)
    save(out/'development.json',dict(status='development_observed',cases=rows,boots=1+2*len(rows),
        formal_acceptance=False,power_loss=False,complete_category_3_3=False,complete_network_plan=False))
    print('POLICY_BLOCK_DEVELOPMENT_OK boots='+str(1+2*len(rows))+' formal=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--kinds',nargs='+',choices=list(manual.COSTS),default=['none','payload72','flush2'])
    args=parser.parse_args();run(args.out_dir,args.kinds)
