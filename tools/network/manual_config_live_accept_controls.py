"""Passive peer and independent raw-wire controls, not additional Ring3 boots."""
from pathlib import Path
import argparse
import copy
import json
import sys
sys.dont_write_bytecode=True
import manual_config_live_accept_fixture as peer
import manual_config_live_controls as old
import manual_config_live_wire as wire
from manual_config_foundation_acceptance import ROOT,digest,save
WIRE_GATES={
    **{n:'unique complete live phase/held/revoked/success markers' for n in ['missing-held','missing-revoked','bad-success']},
    'bad-address':'actual unique address readback','bad-route':'actual unique route readback',
    'bad-exit':'exact CLI exit roster','bad-binding':'typed original binding retirement',
    'missing-peer-frame':'exact ordered UART/peer TX','tcp-checksum':'TCP header and checksum',
    'tcp-gap':'no TCP input gap','stale-dns-source':'exact live DNS tuple/window',
    'dns-id':'one complete live DNS query/answer','missing-wire-handshake':'real ordered SYN/SYN-ACK',
    'accepted-marker':'accepted peer/dup before HELD','accepted-stages':'exact independent accepted stage roster',
    'accepted-source':'exact TCP tuple/source','accepted-sequence':'no TCP input gap',
    'accepted-ack':'ack only real peer sequence','accepted-payload':'exact gap-free independent TCP payload TX',
    'accepted-fin':'bounded ordinary TCP flags','accepted-handshake':'real ordered SYN/SYN-ACK'}


def memory():
    value=peer.Fixture.__new__(peer.Fixture)
    value.streams={};value.rows=[];value.reset_rows=[];value.queries=[];value.sent=[]
    value.passive=None;value.accepted_rows=[];value._send=value.sent.append
    return value


def trigger(value):
    query=bytes.fromhex('5e0301000001000000000000')+b'\x07fixture\x05elara\x00\x00\x01\x00\x01'
    value._dns(wire.INITIAL,wire.DNS,53000,query)


def peer_controls(events):
    sent=[p for event in events if event['direction']=='TX' and
        (p:=wire.packet(bytes.fromhex(event['hex']))) and p['protocol']==6 and p['first']==54001]
    assert sent
    positive=memory();trigger(positive)
    for p in sent:positive._tcp(p)
    assert len(positive.accepted_rows)==2 and positive.passive['responded']==2
    syn=next(p for p in sent if p['flags']==0x12)
    data=next(p for p in sent if p['payload'])
    fixture=memory();trigger(fixture)
    for p in [syn,data,data]:fixture._tcp(p)
    assert len(fixture.accepted_rows)==1
    cases=[('missing-trigger',False,[syn]),('missing-synack',True,[data]),
        ('changed-retransmission',True,[syn,data,dict(data,payload=b'X'+data['payload'][1:])]),
        ('late-synack',True,[syn,data,syn])]
    for name,changes in [('wrong-source',dict(source=bytes((10,0,2,43)))),
            ('wrong-peer',dict(target=bytes((10,0,2,81)))),('wrong-port',dict(second=81)),
            ('sequence-gap',dict(seq=data['seq']+1)),('bad-ack',dict(ack=0)),
            ('stale-payload',dict(payload=b'stale-must-not-send')),('early-fin',dict(flags=0x11,payload=b''))]:
        cases.append((name,True,[syn,dict(data,**changes)]))
    refused=[]
    for name,initiated,sequence in cases:
        fixture=memory()
        if initiated:trigger(fixture)
        try:
            for p in sequence:fixture._tcp(p)
        except AssertionError as error:refused.append(dict(name=name,rejected=True,reason=str(error)))
        else:raise AssertionError('passive peer accepted '+name)
    fixture=memory();trigger(fixture)
    try:trigger(fixture)
    except AssertionError as error:refused.append(dict(name='duplicate-trigger',rejected=True,reason=str(error)))
    else:raise AssertionError('repeated incoming trigger accepted')
    return refused


def replace_packet(raw,backend,choose,mutate):
    value=copy.deepcopy(backend)
    event=next(e for e in value['events'] if (p:=wire.packet(bytes.fromhex(e['hex']))) and choose(e['direction'],p))
    original=event['hex'];b=bytearray.fromhex(original);mutate(b)
    length=int.from_bytes(b[16:18],'big');body=bytearray(b[34:14+length]);at=16 if b[23]==6 else 6
    body[at:at+2]=bytes(2);pseudo=bytes(b[26:34])+bytes((0,b[23]))+len(body).to_bytes(2,'big')
    body[at:at+2]=wire.checksum(pseudo+body).to_bytes(2,'big');b[34:14+length]=body
    b[24:26]=bytes(2);b[24:26]=wire.checksum(bytes(b[14:34])).to_bytes(2,'big')
    event['hex']=b.hex()
    changed=raw.replace('hex='+original+'\n','hex='+b.hex()+'\n',1)
    assert changed!=raw and wire.packet(bytes(b))
    return changed,value


def wire_cases(raw,backend):
    # All legacy checks are also mandatory for the accepted profile.
    normalized=raw.replace('MANUAL_ACCEPTED_ACCEPTANCE_OK','MANUAL_LIVE_ACCEPTANCE_OK')
    cases=[(name,changed.replace('MANUAL_LIVE_ACCEPTANCE_OK','MANUAL_ACCEPTED_ACCEPTANCE_OK'),value)
        for name,changed,value in old.wire_cases(normalized,backend)]
    cases.append(('accepted-marker',raw.replace('MANUAL_ACCEPTED_PEER_AND_DUP_OK','REMOVED'),backend))
    value=copy.deepcopy(backend);value['accepted_rows'].pop()
    cases.append(('accepted-stages',raw,value))
    def choose(d,p):return p['protocol']==6 and d=='TX' and p['first']==54001 and bool(p['payload'])
    for name,mutate in [
        ('accepted-source',lambda b:b.__setitem__(29,43)),
        ('accepted-sequence',lambda b:b.__setitem__(slice(38,42),(int.from_bytes(b[38:42],'big')+1).to_bytes(4,'big'))),
        ('accepted-ack',lambda b:b.__setitem__(slice(42,46),bytes(4))),
        ('accepted-payload',lambda b:b.__setitem__(-1,b[-1]^1)),
        ('accepted-fin',lambda b:b.__setitem__(47,0x19))]:
        changed,value=replace_packet(raw,backend,choose,mutate);cases.append((name,changed,value))
    value=copy.deepcopy(backend)
    event=next(e for e in value['events'] if (p:=wire.packet(bytes.fromhex(e['hex']))) and
        p['protocol']==6 and e['direction']=='RX' and p['second']==54001 and p['flags']==2)
    value['events'].remove(event)
    for i,e in enumerate(value['events']):e['ordinal']=i
    cases.append(('accepted-handshake',raw.replace('EXTERNAL_NIC_RX hex='+event['hex']+'\n','',1),value))
    return cases


def wire_controls(raw,backend):
    wire.audit(raw,backend,'same',accepted=True);refused=[]
    for name,changed,value in wire_cases(raw,backend):
        assert changed!=raw or value!=backend,'nonvacuous mutation'
        try:wire.audit(changed,value,'same',accepted=True)
        except AssertionError as error:
            assert str(error)==WIRE_GATES[name],'wire mutation reached wrong gate '+name+': '+str(error)
            refused.append(dict(name=name,rejected=True,reason=str(error)))
        else:raise AssertionError('accepted wire accepted '+name)
    return refused


def run(source,out):
    source,out=source.resolve(),out.resolve()
    assert source.is_relative_to(ROOT/'target') and out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    raw=(source/'boot-serial.log').read_text(encoding='utf-8');backend=json.loads((source/'backend.json').read_text(encoding='utf-8'))
    peers=peer_controls(backend['events']);wires=wire_controls(raw,backend)
    repeated,repeat_peer=old.retransmitted_syn(raw,backend)
    assert wire_controls(repeated,repeat_peer)==wires,'accepted controls retain meaning with legitimate SYN retry'
    out.mkdir(parents=True)
    save(out/'controls.json',dict(status='controls_passed',peer_positive=True,identical_retransmission_positive=True,
        wire_positive=True,peer_refusals=peers,wire_refusals=wires,ring3=False,original_boot_reclassified=False,
        identical_syn_positive=True,repeated_syn_controls=wires,
        source={p.name:digest(p) for p in [source/'boot-serial.log',source/'backend.json']}))
    print('MANUAL_ACCEPT_CONTROLS_OK peer_positive=2 peer_rejected='+str(len(peers))+' wire_positive=1 wire_rejected='+str(len(wires)),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ['source','out-dir']:parser.add_argument('--'+n,type=Path,required=True)
    args=parser.parse_args();run(args.source,args.out_dir)
