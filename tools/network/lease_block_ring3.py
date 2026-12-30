"""Development: supervised lease persistence failure, live DHCP and same-disk recovery."""
from pathlib import Path
import argparse
import json
import os
import re
import shutil
import sys
sys.dont_write_bytecode=True
import manual_config_block_ring3 as h
import manual_config_apply_verify as wire
import lease_persistence_verify as lease
ROOT,save=h.ROOT,h.save
LEASE='/data/netd.lease'


def mounted(data):
    assert len(data)==h.SIZE,'complete lease journal'
    clean=bytearray(data);kinds=[]
    for bank in range(2):
        at=bank*37376;header=data[at:at+512];payload=data[at+512:at+37376]
        valid=(header[:8]==b'ELARAD04' and lease.word(header,8)>0 and not any(header[32:]) and
            lease.word(header,24)==lease.fnv(header[:24]) and lease.word(header,16)==lease.fnv(payload))
        kind='valid' if valid else 'empty' if not any(header+payload) else 'invalid';kinds.append(kind)
        if kind=='invalid':clean[at:at+37376]=bytes(37376)
    banks=lease.journal(bytes(clean));assert banks,'one complete committed lease bank'
    sequence,records=banks[-1];assert records[LEASE][0]==0
    return dict(sequence=sequence,records=records,lease=lease.saved(records[LEASE][1]),bank_kinds=kinds,
        disposition='Previous' if 'invalid' in kinds else 'Committed')


def cost(value,kind):
    before,qdev=h.audit.stats(value['snapshots'][0]);after,other=h.audit.stats(value['snapshots'][1])
    assert qdev==other and not value['errors']
    assert tuple(before[k] for k in h.audit.KEYS)==(73,3,0,0),'only epoch before Clear; no early lease fault'
    delta=tuple(after[k]-before[k] for k in h.audit.KEYS)
    desired=tuple(a+b for a,b in zip((73,3,0,0),h.audit.COSTS[kind]))
    assert delta==desired,('Clear plus automatic lease exact I/O',kind,delta,desired)
    assert before['wr_bytes']==73*512 and after['wr_bytes']-before['wr_bytes']==delta[0]*512
    for row in (before,after):
        assert all(row[k]==0 for k in ('failed_rd_operations','invalid_rd_operations','invalid_wr_operations','invalid_flush_operations'))
    errors=[r['data'] for r in value['events'] if r['event']=='BLOCK_IO_ERROR']
    assert len(errors)==(0 if kind=='none' else 1),'actual automatic lease device error'
    for row in errors:
        assert row['node-name']=='asyncblock' and row['qom-path']==qdev and row['reason']=='Input/output error'
        assert row['action']=='report' and not row['nospace']
    # This return value is part of the JSON evidence API, not an internal tuple.
    return list(delta)


def network(raw,name,*,failed=False):
    text=h.section(raw,name)
    expected=['0','78','0','0','0','0'] if failed else ['0']*(6 if 'desired saved' in text else 5)
    assert re.findall(r'status=(\d+)\n',text)==expected,('lease live exact CLI outcomes',name)
    assert '    inet 10.0.2.15/24\n' in text and 'default via 10.0.2.2 dev net1 metric 100\n' in text,'lease actual live DHCP address and route'
    assert '10.0.2.80 fixture.elara\n' in text and h.nss.fixture.BODY.decode() in text,'lease actual NSS and HTTP'


def run(out,kinds):
    out=out.resolve();assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    out.mkdir(parents=True);before=h.nss.boot.provider.source_identity();save(out/'sources.json',before)
    image=out/'image';image.mkdir();temp=out/'compiler-temp';temp.mkdir()
    os.environ.update(TMP=str(temp),TEMP=str(temp),TMPDIR=str(temp),
        ZIG_LOCAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-local'),
        ZIG_GLOBAL_CACHE_DIR=str(ROOT/'target/network-guest-build-cache/zig-global'))
    save(image/'manual-inputs.json',before);kernel,seed=h.nss.boot.build(image)
    p=h.phase
    commands=h.BASE+[p('BLOCK_TRY','BEGIN'),p('BLOCK_TRY','END')]+h.nss.phase(
        'SEED',h.APPLY.format(42,321).removeprefix('run /bin/netcfg manual '))+[
        p('BLOCK_DONE','BEGIN'),p('BLOCK_DONE','END')]+h.END
    initial,_,_=h.exercise(out/'seed',kernel,seed,commands)
    h.nss.check_phase(initial['stdout'],'SEED','10.0.2.42','10.0.2.3',321)
    seed_bytes=h.nss.lease.journal_bytes(seed);selected=mounted(seed_bytes)
    old=selected['records'][LEASE][1];lease.saved_matches(old,initial,json.loads((out/'seed/backend.json').read_bytes()))
    active=max(range(2),key=lambda b:lease.word(seed_bytes[b*37376:b*37376+512],8))
    # Epoch then CLI Clear each toggle a bank. The third commit is the
    # automatic daemon lease, to the bank opposite the seed's active bank.
    next_header=4096+(1-active)*73;rows=[]
    for kind in kinds:
        folder=out/kind;folder.mkdir();disk=folder/'disk.raw';shutil.copyfile(seed,disk)
        rules=[];states=[]
        if kind!='none':states=[dict(event='write_aio',state=i,new_state=i+1) for i in range(1,148)]
        if kind in ('payload','payload72','header'):
            rules=[h.block.rule('write_aio',sector=next_header+dict(payload=1,payload72=72,header=0)[kind],
                state=147 if kind=='payload' else 148)]
        elif kind in ('flush1','flush2'):
            rules=[h.block.rule('flush_to_disk',state=148 if kind=='flush1' else 149)]
            if kind=='flush2':states.append(dict(event='flush_to_disk',state=148,new_state=149))
        else:assert kind=='none'
        commands=h.BASE+h.nss.phase('BLOCK_TRY','clear')+[p('BLOCK_DONE','BEGIN'),p('BLOCK_DONE','END')]+h.END
        boot,_,_=h.exercise(folder/'failure',kernel,disk,commands,rules,states)
        raw=boot['stdout'];network(raw,'BLOCK_TRY',failed=kind!='none')
        qmp=json.loads((folder/'failure/block-qmp.json').read_bytes());actual=cost(qmp,kind)
        peer=json.loads((folder/'failure/backend.json').read_bytes());wire.fresh_dhcp(peer['events'])
        after=h.nss.lease.journal_bytes(disk);chosen=mounted(after);wire.manual(chosen['records']['/data/netd.manual'][1],2)
        assert chosen['sequence']==selected['sequence']+(3 if kind in ('none','flush2') else 2)
        if kind in ('none','flush2'):
            assert chosen['records'][LEASE][1]!=old
            lease.saved_matches(chosen['records'][LEASE][1],boot,peer)
        else:assert chosen['records'][LEASE][1]==old,'unconfirmed daemon must not replace old lease'
        if kind!='none':
            states_found=re.findall(r'NETD_SUPERVISION phase=(\w+) generation=(\d+) tick=(\d+) deadline=(\d+) restarts=(\d+) failure=(\d+)\n',raw)
            assert [s[0] for s in states_found].count('Backoff')==1,'one original daemon backoff'
        commands=h.BASE+[p('BLOCK_TRY','BEGIN'),p('BLOCK_TRY','END')]+h.nss.phase('LEASE_RECOVERED')+[
            p('BLOCK_DONE','BEGIN'),p('BLOCK_DONE','END')]+h.END
        recovered,_,_=h.exercise(folder/'recovery',kernel,disk,commands)
        assert (folder/'recovery/journal-before.bin').read_bytes()==after,'same failed lease disk'
        network(recovered['stdout'],'LEASE_RECOVERED')
        label='DATA_RECOVERY Some('+chosen['disposition']+' { sequence: '+str(chosen['sequence'])
        assert label in recovered['stdout'],'actual lease recovery disposition'
        final=mounted(h.nss.lease.journal_bytes(disk));peer=json.loads((folder/'recovery/backend.json').read_bytes())
        wire.fresh_dhcp(peer['events']);lease.saved_matches(final['records'][LEASE][1],recovered,peer)
        assert final['lease']['sequence']>=chosen['lease']['sequence'],'lease sequence never reverses'
        rows.append(dict(kind=kind,cost=actual,disposition=chosen['disposition'],
            restored_lease_sequence=chosen['lease']['sequence'],final_lease_sequence=final['lease']['sequence']))
        assert h.nss.boot.provider.source_identity()==before,'lease development source drift'
        print('LEASE_BLOCK_CASE_OK kind='+kind+' live_dhcp=true same_disk=true formal=false',flush=True)
    save(out/'development.json',dict(status='development_observed',boots=1+2*len(rows),cases=rows,
        power_loss=False,formal_acceptance=False,complete_category_3_3=False,complete_network_plan=False))
    print('LEASE_BLOCK_DEVELOPMENT_OK boots='+str(1+2*len(rows))+' formal=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--kinds',nargs='+',choices=list(h.audit.COSTS),default=['none','payload72','flush2'])
    args=parser.parse_args();run(args.out_dir,args.kinds)
