"""Nonvacuous peer and independent wire controls; pure in-memory replay."""
from pathlib import Path
import argparse
import copy
import json
import sys
sys.dont_write_bytecode=True
import manual_config_live_fixture as peer
import manual_config_live_wire as wire
from manual_config_io_acceptance import save
from manual_config_foundation_acceptance import ROOT,digest


def memory():
    value=peer.Fixture.__new__(peer.Fixture)
    value.streams={};value.rows=[];value.reset_rows=[];value.queries=[];value.sent=[]
    value._send=value.sent.append
    return value


def peer_controls(events):
    sent=[]
    for event in events:
        p=wire.packet(bytes.fromhex(event['hex']))
        if p and p['protocol'] == 6 and event['direction'] == 'TX':sent.append(p)
    assert sent
    positive=memory()
    for p in sent:positive._tcp(p)
    assert [r['port'] for r in positive.rows] == [54000,54002]
    assert positive.streams[(wire.INITIAL,54000)]['responded'] and not positive.streams[(wire.INITIAL,54000)]['closed']
    assert positive.streams[(wire.INITIAL,54002)]['closed']
    syn=next(p for p in sent if p['first'] == 54000 and p['flags'] == 2)
    data=next(p for p in sent if p['first'] == 54000 and p['payload'])
    cases=[]
    def add(name,sequence):cases.append((name,sequence))
    add('missing-handshake',[data])
    for name,changes in [('wrong-source',dict(source=bytes((10,0,2,43)))),('wrong-port',dict(first=54001)),
            ('wrong-peer',dict(target=bytes((10,0,2,81)))),('sequence-gap',dict(seq=data['seq']+1)),
            ('bad-ack',dict(ack=0)),('stale-payload',dict(payload=b'stale-must-not-send')),
            ('old-fin',dict(flags=0x11,payload=b''))]:
        add(name,[syn,dict(data,**changes)])
    add('changed-retransmission',[syn,data,dict(data,payload=b'X'+data['payload'][1:])])
    add('late-syn',[syn,data,syn])
    refused=[]
    for name,sequence in cases:
        fixture=memory()
        try:
            for p in sequence:fixture._tcp(p)
        except AssertionError as error:refused.append(dict(name=name,rejected=True,reason=str(error)))
        else:raise AssertionError('peer control accepted '+name)
    # Legal identical retransmission must not grow or alter the logical stream.
    fixture=memory()
    for p in [syn,data,data]:fixture._tcp(p)
    assert len(fixture.rows) == 1 and fixture.rows[0] == positive.rows[0]
    return refused


def wire_cases(raw,backend):
    cases=[]
    for name,old,new in [
        ('missing-held','@@MANUAL_LIVE_HELD@@','HELD_REMOVED'),
        ('missing-revoked','@@MANUAL_LIVE_REVOKED@@','REVOKED_REMOVED'),
        ('bad-success','MANUAL_LIVE_ACCEPTANCE_OK','MANUAL_LIVE_ERROR'),
        ('bad-address','    inet 10.0.2.42/24','    inet 10.0.2.99/24'),
        ('bad-route','net1 metric 322','net1 metric 999'),
        ('bad-exit','status=0\n','status=1\n'),
        ('bad-binding','MANUAL_LIVE_UDP_REASON unavailable_disabled','MANUAL_LIVE_UDP_REASON stale')]:
        assert old in raw;cases.append((name,raw.replace(old,new,1),backend))
    backend_changed=copy.deepcopy(backend)
    # Shutdown/time-service timing does not determine a control's target.
    # Select an actual TX witness, not whichever direction happened last.
    backend_changed['events'].remove(next(e for e in reversed(backend_changed['events']) if e['direction']=='TX'))
    cases.append(('missing-peer-frame',raw,backend_changed))
    for name,choose,mutate in [
        ('tcp-checksum',lambda d,p:p['protocol']==6 and bool(p['payload']),lambda b:b.__setitem__(-1,b[-1]^1)),
        ('tcp-gap',lambda d,p:p['protocol']==6 and d=='TX' and bool(p['payload']),lambda b:b.__setitem__(slice(38,42),(int.from_bytes(b[38:42],'big')+1).to_bytes(4,'big'))),
        ('stale-dns-source',lambda d,p:p['protocol']==17 and d=='TX' and p['first']==53000 and p['payload'][:2]==b'\x5e\x02',lambda b:b.__setitem__(slice(26,30),bytes((10,0,2,43)))),
        ('dns-id',lambda d,p:p['protocol']==17 and d=='RX' and p['second']==53000 and p['payload'][:2]==b'\x5e\x02',lambda b:b.__setitem__(43,3))]:
        value=copy.deepcopy(backend)
        event=next(e for e in value['events'] if (p:=wire.packet(bytes.fromhex(e['hex']))) and choose(e['direction'],p))
        original=event['hex'];b=bytearray.fromhex(original);mutate(b)
        if name != 'tcp-checksum':
            length=int.from_bytes(b[16:18],'big');body=bytearray(b[34:14+length]);at=16 if b[23]==6 else 6
            body[at:at+2]=bytes(2);pseudo=bytes(b[26:34])+bytes((0,b[23]))+len(body).to_bytes(2,'big')
            body[at:at+2]=wire.checksum(pseudo+body).to_bytes(2,'big');b[34:14+length]=body
            b[24:26]=bytes(2);b[24:26]=wire.checksum(bytes(b[14:34])).to_bytes(2,'big')
        event['hex']=b.hex()
        cases.append((name,raw.replace('hex='+original+'\n','hex='+b.hex()+'\n',1),value))
    # Delete the real old SYN from BOTH witnesses, not just an index summary.
    value=copy.deepcopy(backend)
    removed=[e for e in value['events'] if (p:=wire.packet(bytes.fromhex(e['hex']))) and
        p['protocol']==6 and e['direction']=='TX' and p['first']==54000 and p['flags']==2]
    assert removed
    changed=raw
    for event in removed:
        value['events'].remove(event)
        changed=changed.replace('EXTERNAL_NIC_TX hex='+event['hex']+'\n','',1)
    for i,e in enumerate(value['events']):e['ordinal']=i
    cases.append(('missing-wire-handshake',changed,value))
    return cases


def retransmitted_syn(raw,backend):
    value=copy.deepcopy(backend)
    index=next(i for i,e in enumerate(value['events']) if (p:=wire.packet(bytes.fromhex(e['hex']))) and
        p['protocol']==6 and e['direction']=='TX' and p['first']==54000 and p['flags']==2)
    event=copy.deepcopy(value['events'][index]);value['events'].insert(index+1,event)
    for i,e in enumerate(value['events']):e['ordinal']=i
    line='EXTERNAL_NIC_TX hex='+event['hex']+'\n'
    assert line in raw
    return raw.replace(line,line+line,1),value


def wire_controls(raw,backend):
    wire.audit(raw,backend,'same')
    refused=[]
    for name,changed,value in wire_cases(raw,backend):
        assert changed != raw or value != backend,'nonvacuous mutation'
        try:wire.audit(changed,value,'same')
        except (AssertionError,KeyError,ValueError) as error:refused.append(dict(name=name,rejected=True,reason=str(error)))
        else:raise AssertionError('wire control accepted '+name)
    return refused


def run(source,out):
    source,out=source.resolve(),out.resolve()
    assert source.is_relative_to(ROOT/'target') and out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    raw=(source/'boot-serial.log').read_text(encoding='utf-8');backend=json.loads((source/'backend.json').read_text(encoding='utf-8'))
    peers=peer_controls(backend['events']);wires=wire_controls(raw,backend)
    repeated,repeat_peer=retransmitted_syn(raw,backend)
    assert wire_controls(repeated,repeat_peer)==wires,'controls retain meaning with legitimate SYN retry'
    out.mkdir(parents=True)
    save(out/'controls.json',dict(status='controls_passed',peer_positive=True,identical_retransmission_positive=True,
        wire_positive=True,peer_refusals=peers,wire_refusals=wires,ring3=False,original_boot_reclassified=False,
        identical_syn_positive=True,repeated_syn_controls=wires,
        source={p.name:digest(p) for p in [source/'boot-serial.log',source/'backend.json']}))
    print('MANUAL_LIVE_CONTROLS_OK peer_positive=2 peer_rejected='+str(len(peers))+' wire_positive=1 wire_rejected='+str(len(wires))+' ring3=false',flush=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True);parser.add_argument('--out-dir',type=Path,required=True)
    args=parser.parse_args();run(args.source,args.out_dir)
