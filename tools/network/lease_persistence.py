"""Real /data lease record and same-disk Ring3 DHCP/DNS/HTTPS reboot probe.

The stored address is only a DISCOVER preference. Both boots perform full DORA
and ARP probing. Loopback Ethernet/TLS fixtures never alter host configuration.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import dhcp_shell_nss_control as disk_wire
import https_dhcp_fixture as fixture
import https_lifecycle as lifecycle
import https_link_recovery as link
import https_shell as https
import tls_provider as provider

ROOT = provider.ROOT
require = provider.require


def journal(disk):
    """Read and checksum both actual bounded /data snapshots independently."""
    banks = []
    with disk.open('rb') as handle:
        for bank in range(2):
            handle.seek((4096+bank*73)*512)
            header, payload = handle.read(512), handle.read(72*512)
            require(len(header) == 512 and len(payload) == 36864, 'complete journal bank')
            if not any(header) and not any(payload):
                continue
            require(header[:8] == b'ELARAD04' and disk_wire.word(header,8) > 0 and
                    not any(header[32:]) and disk_wire.word(header,16) == disk_wire.fnv(payload) and
                    disk_wire.word(header,24) == disk_wire.fnv(header[:24]), 'actual journal checksums')
            records = disk_wire.journal_state(payload, provider)
            banks.append(dict(bank=bank, sequence=disk_wire.word(header,8), records=records))
    require(len({b['sequence'] for b in banks}) == len(banks), 'unique journal sequences')
    return sorted(banks, key=lambda b:b['sequence'])


def journal_bytes(disk):
    with disk.open('rb') as handle:
        handle.seek(4096*512)
        data=handle.read(146*512)
    require(len(data) == 146*512, 'complete on-disk two-bank journal image')
    return data


def record(data):
    require(len(data) == 160 and data[:8] == b'ENDL0001', 'complete versioned lease record')
    words = [disk_wire.word(data,at) for at in range(0,160,8)]
    require(words[1] == 160 and words[2] > 0 and words[3] == 1 and words[4] == 1 and
            words[5] in (0,1) and not any(data[128:152]) and words[19] == disk_wire.fnv(data[:152]),
            'lease length/interface/reconfirm-policy/reserved/checksum')
    if not words[5]:
        require(not any(data[48:128]), 'loss tombstone carries no former lease')
    else:
        require(words[6] == 1 and data[60] <= 32 and data[61] <= 7 and not any(data[62:64]) and
                not any(data[112:128]) and 0 < data[56] < 224 and data[56] != 127 and
                words[10] < words[11] < words[12] < words[13], 'historical lease fields and deadline ordering')
    return dict(sequence=words[2], present=words[5], address=data[56:60].hex(),
                obtained_at=words[10], renew_at=words[11], rebind_at=words[12], expires_at=words[13],
                sha256=hashlib.sha256(data).hexdigest(), hex=data.hex())


def check(boot, backend, epoch, previous):
    raw = boot['stdout']
    def boot_dhcp(window):
        events=[dict(direction=direction,hex=encoded) for direction,encoded in
                re.findall(r'^EXTERNAL_NIC_(TX|RX) hex=([0-9a-f]+)$',window,re.M)]
        messages=link.dhcp_messages(events)
        require([row['kind'] for row in messages] == [1,2,3,5], 'complete DORA before ready')
        return dict(messages=4,xid=messages[0]['xid'])
    lifecycle.check(boot, 'fixture.elara', epoch, dhcp_check=boot_dhcp)
    for direction in ('TX','RX'):
        uart = re.findall(r'^EXTERNAL_NIC_'+direction+r' hex=([0-9a-f]+)$',raw,re.M)
        require(uart == [event['hex'] for event in backend['events'] if event['direction'] == direction],
                'UART/backend exact '+direction+' frame agreement')
    require(not backend['errors'] and len(backend['rows']) == 1, 'one actual private TLS exchange')
    messages = link.dhcp_messages(backend['events'])
    require([row['kind'] for row in messages] == [1,2,3,5], 'each boot requires complete fresh DORA')
    require(len({row['xid'] for row in messages}) == 1, 'one DORA xid per boot')
    discover, offer, request, ack = messages
    expected = bytes.fromhex(previous['address']) if previous and previous['present'] else None
    require(discover['ciaddr'] == bytes(4) and discover['options'].get(50) == expected and
            54 not in discover['options'], 'saved address only in DISCOVER option50, never ciaddr/server-id')
    require(request['options'][50] == offer['yiaddr'] == ack['yiaddr'], 'REQUEST follows fresh OFFER/ACK')
    events = backend['events']
    ack_at = next(i for i,event in enumerate(events) if event['direction'] == 'RX' and
                  bytes.fromhex(event['hex'])[12:14] == bytes.fromhex('0800') and
                  bytes.fromhex(event['hex'])[34:38] == bytes.fromhex('00430044') and
                  any(row['kind'] == 5 for row in link.dhcp_messages([event])))
    probes = [i for i,event in enumerate(events) if event['direction'] == 'TX' and
              (frame:=bytes.fromhex(event['hex']))[12:14] == bytes.fromhex('0806') and
              frame[28:32] == bytes(4) and frame[38:42] == ack['yiaddr']]
    require(probes and min(probes) > ack_at, 'new ACK precedes original zero-source ARP conflict probe')
    for event in events[:ack_at+1]:
        frame=bytes.fromhex(event['hex'])
        if event['direction'] == 'TX' and frame[12:14] == bytes.fromhex('0800'):
            require(frame[26:30] == bytes(4), 'cached lease cannot configure IPv4 before fresh ACK')
    return dict(epoch=epoch, private_https=1, dora=4, xid=discover['xid'],
                requested_hint=expected.hex() if expected else None, address=ack['yiaddr'].hex(), arp_probes=len(probes))


def damage(disk, kind):
    """Corrupt only the test disk's lease, keeping the enclosing VFS valid."""
    journal(disk)
    changed=[]
    with disk.open('r+b') as handle:
        for bank in range(2):
            start=(4096+bank*73)*512
            handle.seek(start);header=bytearray(handle.read(512));payload=bytearray(handle.read(36864))
            for slot in range(8):
                at=slot*4608;n=disk_wire.word(payload,at)
                if payload[at+16:at+16+n] != b'/data/netd.lease':
                    continue
                data=bytearray(payload[at+512:at+672]);before=data.hex()
                if kind == 'checksum': data[56] ^= 1
                elif kind == 'policy':
                    data[32:40]=(2).to_bytes(8,'little')
                    data[152:160]=disk_wire.fnv(data[:152]).to_bytes(8,'little')
                elif kind == 'length':
                    payload[at+8:at+16]=(17).to_bytes(8,'little');data[17:]=bytes(143)
                else: raise AssertionError('unknown owned disk damage')
                payload[at+512:at+672]=data
                changed.append(dict(bank=bank,slot=slot,before=before,after=data.hex(),kind=kind))
            header[16:24]=disk_wire.fnv(payload).to_bytes(8,'little')
            header[24:32]=disk_wire.fnv(header[:24]).to_bytes(8,'little')
            handle.seek(start);handle.write(header);handle.write(payload)
    require(changed, 'owned disk contains lease records to damage')
    journal(disk)
    return changed


def run(out, boots=2):
    require(out.is_relative_to(ROOT/'target') and not out.exists(), 'fresh owned target output')
    out.mkdir(parents=True)
    frozen = lifecycle.source(); provider.save(out/'source.json', frozen)
    pem,key,roots,_ = https.certificates(out)
    kernel,disk,_ = lifecycle.build(out, fixture_roots=roots)
    # The established lifecycle command owns the original UART regression.
    import https_public_acceptance as public
    app,args = public.command('fixture.elara',kernel,disk)
    volume=lifecycle.lifecycle_volume(app,out,disk,fixture_bundle=(out/'fixture-roots.bin').read_bytes())
    provider.save(out/'boot-volume.json',volume)
    rows=[]; previous=None
    for epoch in range(1,boots+1):
        case={1:'fresh',2:'retained',3:'checksum',4:'policy',5:'length'}.get(epoch)
        if epoch >= 3:
            provider.save(out/('damage-'+str(epoch)+'.json'),dict(changes=damage(disk,case)))
            previous=None
        before=journal(disk)
        (out/('journal-before-'+str(epoch)+'.bin')).write_bytes(journal_bytes(disk))
        require((epoch >= 3 and previous is None) or (not before and previous is None) or
                record(before[-1]['records']['/data/netd.lease'][1]) == previous, 'exact prior persistent record')
        with fixture.Fixture('t1',pem,key) as server:
            args[args.index('-netdev')+1] = 'socket,id=external,connect=127.0.0.1:'+str(server.port)
            with (out/('boot-'+str(epoch)+'-serial.log')).open('x',encoding='utf-8',newline='') as serial:
                def observe(line):
                    serial.write(line);serial.flush()
                boot=app.capture_vm(args,33,on_line=observe,timeout=600)
            backend=dict(events=server.events,errors=server.errors,rows=server.rows)
        provider.save(out/('boot-'+str(epoch)+'.json'),boot)
        provider.save(out/('backend-'+str(epoch)+'.json'),backend)
        result=check(boot,backend,epoch,previous)
        banks=journal(disk)
        (out/('journal-after-'+str(epoch)+'.bin')).write_bytes(journal_bytes(disk))
        current=record(banks[-1]['records']['/data/netd.lease'][1])
        require(current['present'] == 1 and current['address'] == result['address'] and
                current['sequence'] == (previous['sequence']+1 if previous else 1),
                'newly confirmed lease saved once per boot, without poll wear')
        result.update(case=case,saved=current,journal_sequences=[bank['sequence'] for bank in banks])
        provider.save(out/('disk-'+str(epoch)+'.json'),dict(sha256=provider.digest(disk),
            banks=[dict(bank=b['bank'],sequence=b['sequence'],records={k:dict(directory=v[0],hex=v[1].hex())
                for k,v in b['records'].items()}) for b in banks]))
        rows.append(result);previous=current
        require(lifecycle.source() == frozen, 'unchanged source during real reboot probe')
        print('LEASE_PERSISTENCE_BOOT_OK epoch='+str(epoch)+' sequence='+str(current['sequence'])+
              ' hint='+str(result['requested_hint'])+' private_https=1 production_time=false',flush=True)
    result=dict(boots=rows,source=frozen,formal_acceptance=False,lease_persistence_verified=True,
                public_https=False,production_time=False,windows_network_configuration_changes=0)
    provider.save(out/'development.json',result)
    return result


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--boots',type=int,default=5,choices=(1,2,5))
    args=parser.parse_args()
    run((ROOT/args.out_dir).resolve(),args.boots)
