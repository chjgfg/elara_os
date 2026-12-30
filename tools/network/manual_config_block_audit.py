"""Read raw guest/QMP/journal evidence; never trusts development summaries."""
from pathlib import Path
import argparse
import json
import re
import sys
sys.dont_write_bytecode=True
import lease_persistence_verify as journal
import manual_config_apply_nss_ring3 as nss
import manual_config_apply_verify as original
from manual_config_apply_ring3 import section
from manual_config_io_acceptance import save

COSTS={'none':(73,3,0,0),'payload':(0,0,1,0),'payload72':(71,0,1,0),
       'header':(72,1,1,0),'flush1':(72,0,0,1),'flush2':(73,1,0,1)}
KEYS=('wr_operations','flush_operations','failed_wr_operations','failed_flush_operations')


def mounted(data):
    assert len(data)==74752,'complete journal'
    clean=bytearray(data);kinds=[]
    for bank in range(2):
        offset=bank*37376;header=data[offset:offset+512];payload=data[offset+512:offset+37376]
        valid=(header[:8]==b'ELARAD04' and journal.word(header,8)>0 and not any(header[32:])
            and journal.word(header,24)==journal.fnv(header[:24]) and journal.word(header,16)==journal.fnv(payload))
        kind='valid' if valid else 'empty' if not any(header+payload) else 'invalid'
        kinds.append(kind)
        if kind=='invalid':clean[offset:offset+37376]=bytes(37376)
    banks=journal.journal(bytes(clean));assert banks,'at least one complete committed bank'
    sequence,records=banks[-1];directory,record=records['/data/netd.manual']
    assert directory==0 and len(record)==192 and record[:8]==b'EMAN0001'
    assert journal.word(record,16)==1 and journal.word(record,184)==journal.fnv(record[:184])
    address=record[40:44];assert address in (bytes((10,0,2,42)),bytes((10,0,2,43)))
    original.manual(record,1,'.'.join(map(str,address)),'10.0.2.3',322 if address[-1]==43 else 321)
    return dict(bank_kinds=kinds,sequence=sequence,address='.'.join(map(str,address)),
        disposition='previous' if 'invalid' in kinds else 'committed',record_hex=record.hex())


def stats(snapshot):
    rows=[b for b in snapshot['blocks'] if b.get('qdev','').endswith('/virtio-backend')]
    assert len(rows)==1,'one actual VirtIO block backend'
    return rows[0]['stats'],rows[0]['qdev']


def qmp_cost(value,kind):
    assert not value['errors'] and [s['marker'] for s in value['snapshots']]==['BLOCK_TRY_BEGIN','BLOCK_DONE_END']
    before,qdev=stats(value['snapshots'][0]);after,final_qdev=stats(value['snapshots'][1])
    assert qdev==final_qdev
    assert tuple(before[k] for k in KEYS)==(73,3,0,0),'exact pre-CLI epoch cost; no early fault'
    delta=tuple(after[k]-before[k] for k in KEYS)
    assert delta==COSTS[kind],('exact successful/failed I/O cost',kind,delta)
    assert before['wr_bytes']==73*512 and after['wr_bytes']-before['wr_bytes']==delta[0]*512
    for snapshot in (before,after):
        assert all(snapshot[k]==0 for k in ['failed_rd_operations','invalid_rd_operations',
            'invalid_wr_operations','invalid_flush_operations']),'no unrelated block errors'
    failures=[e['data'] for e in value['events'] if e['event']=='BLOCK_IO_ERROR']
    assert len(failures)==(0 if kind=='none' else 1),'one genuine device error event'
    for event in failures:
        assert event['node-name']=='asyncblock' and event['qom-path']==qdev
        assert event['reason']=='Input/output error' and event['action']=='report' and not event['nospace']
    return dict(successful_writes=delta[0],successful_flushes=delta[1],
        failed_writes=delta[2],failed_flushes=delta[3])


def failure(folder,kind,*,retry=False,network=False):
    boot=json.loads((folder/'boot.json').read_text(encoding='utf-8'))
    raw=(folder/'boot-serial.log').read_text(encoding='utf-8')
    assert raw==boot['stdout'] and boot['exit_code']==33,'original successful full guest exit'
    for marker in ['NETWORK_BOOT_CONSOLE','NETWORK_BOOT_STOPPED','SERVICE_RESOURCES_BALANCED','USER_ACCEPTANCE_OK']:
        assert raw.count(marker)==1,'unique full boot marker '+marker
    assert 'FAIL panic' not in raw and 'SERVICE_INIT_FAIL' not in raw
    peer=json.loads((folder/'backend.json').read_text(encoding='utf-8'))
    assert not peer['errors'];nss.check_traffic(raw,peer['events'])
    qmp=json.loads((folder/'block-qmp.json').read_text(encoding='utf-8'))
    args=boot['command'];actual=json.loads(args[args.index('-blockdev')+1])
    assert actual=={**qmp['options'],'node-name':'asyncblock'},'actual configured block graph'
    cost=qmp_cost(qmp,kind)
    text=section(raw,'BLOCK_TRY');statuses=list(map(int,re.findall(r'status=(\d+)\n',text)))
    expected=[0,0,0,0] if kind=='none' else [78,78,0,0]
    assert statuses==expected,('complete exact CLI outcomes',kind,statuses)
    address,metric=('43',322) if kind=='none' else ('42',321)
    assert '    inet 10.0.2.'+address+'/24\n' in text,'actual fault live address'
    assert 'default via 10.0.2.2 dev net1 metric '+str(metric)+'\n' in text
    if kind=='none':assert text.count('desired saved (not Applied; netd reconciliation pending)')==1
    else:
        assert 'desired saved' not in text and 'inet 10.0.2.43/' not in text
        assert text.count('manual desired not confirmed; may already be visible; error=5')==2
        states=re.findall(r'NETD_SUPERVISION phase=(\w+) generation=(\d+) tick=(\d+) deadline=(\d+) restarts=(\d+) failure=(\d+)\n',raw)
        starts=[s for s in states if s[0]=='Starting'];ready=[s for s in states if s[0]=='Ready']
        backoff=[s for s in states if s[0]=='Backoff'];failed=[s for s in states if s[0]=='Failed']
        assert len(starts)==2 and len(ready)==len(backoff)==len(failed)==1,'bounded original supervision'
        assert ready[0][1]==starts[0][1] and failed[0][1]==starts[1][1]!=starts[0][1]
        assert int(backoff[0][3])-int(backoff[0][2])==20 and int(starts[1][2])>=int(backoff[0][3])
        assert backoff[0][4]=='1' and failed[0][4:]==('1','105')
        if retry:
            window=section(raw,'BLOCK_RETRY')
            assert re.findall(r'status=(\d+)\n',window)==['78'] and 'error=5' in window
            assert 'desired saved' not in window,'poisoned journal cannot silently retry'
    before=mounted((folder/'journal-before.bin').read_bytes())
    after=mounted((folder/'journal-after.bin').read_bytes())
    assert before['address']=='10.0.2.42'
    assert after['sequence']==before['sequence']+(2 if kind in ('none','flush2') else 1)
    assert after['address']==('10.0.2.43' if kind in ('none','flush2') else '10.0.2.42')
    assert after['disposition']==('previous' if kind in ('payload72','header','flush1') else 'committed')
    if network:
        window=section(raw,'BLOCK_NETWORK')
        assert re.findall(r'status=(\d+)\n',window)==['0','0']
        assert '10.0.2.80 fixture.elara\n' in window and nss.fixture.BODY.decode() in window
        assert len(peer['rows'])==1 and peer['rows'][0]['source']==bytes((10,0,2,int(address))).hex()
        original.peer_http(peer['events'],peer)
    return dict(kind=kind,cost=cost,disk_selection=after,formal_acceptance=False)


def recovery(folder,selected):
    boot=json.loads((folder/'boot.json').read_text(encoding='utf-8'))
    raw=(folder/'boot-serial.log').read_text(encoding='utf-8')
    assert raw==boot['stdout'] and boot['exit_code']==33,'original recovery boot'
    label='Previous' if selected['disposition']=='previous' else 'Committed'
    expected='DATA_RECOVERY Some('+label+' { sequence: '+str(selected['sequence'])
    assert raw.count('DATA_RECOVERY ')==1 and expected in raw,'actual mounted recovery selection'
    if label=='Previous':
        invalid=selected['bank_kinds'].index('invalid')
        assert expected+', discarded_bank: '+str(invalid)+' })' in raw,'actual discarded invalid bank'
    metric=322 if selected['address'].endswith('.43') else 321
    nss.check_phase(raw,'RESTORED',selected['address'],'10.0.2.3',metric)
    nss.check_phase(raw,'REWRITE','10.0.2.43','10.0.2.3',322)
    for marker in ['NETWORK_BOOT_STOPPED','SERVICE_RESOURCES_BALANCED','USER_ACCEPTANCE_OK']:
        assert raw.count(marker)==1,'unique recovery lifecycle '+marker
    qmp=json.loads((folder/'block-qmp.json').read_text(encoding='utf-8'))
    qmp_cost(qmp,'none')
    assert not [e for e in qmp['events'] if e['event']=='BLOCK_IO_ERROR']
    after=mounted((folder/'journal-after.bin').read_bytes())
    assert after['address']=='10.0.2.43','remounted journal allows new commit'
    assert after['sequence']==selected['sequence']+2,'epoch and rewrite after remount'
    return dict(recovered=selected['address'],actual_recovery=label,rewrite=after['address'])


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True);parser.add_argument('--receipt',type=Path,required=True)
    args=parser.parse_args();rows=[]
    for kind in COSTS:
        folder=args.out_dir/kind/'failure'
        if folder.is_dir():rows.append(failure(folder,kind))
    assert len(rows)>=5
    save(args.receipt,dict(status='development_evidence_checked',cases=rows,formal_acceptance=False))
    print('MANUAL_BLOCK_RAW_AUDIT_OK cases='+str(len(rows))+' formal=false',flush=True)
