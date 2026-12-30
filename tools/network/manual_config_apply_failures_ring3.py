"""Owned-disk corrupt records and valid-codec topology rejection in Ring3.

Only journal bytes in copied QEMU disks are changed. Enclosing checksums remain
valid; no Windows network state or production permission is modified.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
sys.dont_write_bytecode = True
import manual_config_apply_nss_ring3 as nss
import dhcp_shell_nss_control as wire
ROOT = nss.ROOT
PATH = '/data/netd.manual'


def damage(disk, kind):
    nss.lease.journal(disk)
    changes = []
    with disk.open('r+b') as handle:
        for bank in range(2):
            offset = (4096+bank*73)*512
            handle.seek(offset)
            header, payload = bytearray(handle.read(512)), bytearray(handle.read(36864))
            assert header[:8] == b'ELARAD04'
            for slot in range(8):
                at = slot*4608
                size = wire.word(payload, at)
                if payload[at+16:at+16+size] != PATH.encode('ascii'): continue
                record = bytearray(payload[at+512:at+704])
                assert wire.word(payload, at+8) == 192 and record[:8] == b'EMAN0001'
                assert wire.fnv(record[:184]) == wire.word(record,184) and wire.word(record,16) == 1
                before = record.hex()
                if kind == 'checksum': record[40] ^= 1
                elif kind == 'version': record[:8] = b'EMAN0002'
                elif kind == 'length':
                    payload[at+8:at+16] = (191).to_bytes(8,'little')
                    record[-1] = 0
                elif kind == 'topology': record[40:44] = bytes((127,0,0,1))
                else: raise AssertionError('known manual damage kind')
                if kind in ('version', 'topology'):
                    record[184:192] = wire.fnv(record[:184]).to_bytes(8,'little')
                payload[at+512:at+704] = record
                changes.append(dict(bank=bank,slot=slot,kind=kind,before=before,after=record.hex(),
                    stored_length=wire.word(payload,at+8)))
            header[16:24] = wire.fnv(payload).to_bytes(8,'little')
            header[24:32] = wire.fnv(header[:24]).to_bytes(8,'little')
            handle.seek(offset); handle.write(header); handle.write(payload)
    assert len(changes) == 2, 'both retained banks contain exact Apply seed'
    nss.lease.journal(disk)
    return changes


def check(raw, backend, kind):
    nss.check_traffic(raw, backend['events'])
    assert not backend['errors']
    text = nss.section(raw, 'FAILURE')
    statuses = list(map(int,re.findall(r'status=([0-9]+)\n',text)))
    assert len(statuses) == 5
    assert 'inet 10.0.2.43/' not in text and 'inet 127.' not in text
    states = re.findall(r'NETD_SUPERVISION phase=(\w+) generation=(\d+) tick=(\d+) deadline=(\d+) restarts=(\d+) failure=(\d+)\n',raw)
    assert states and states[-1][0] == 'Stopped'
    if kind == 'topology':
        assert statuses == [0,0,0,1,1] and 'desired apply (not an acknowledgement of Applied)' in text
        assert '    inet ' not in text and 'default via ' not in text
        assert len(backend['events']) == len(backend['rows']) == len(backend['queries']) == 0
        assert all(s[0] != 'Ready' for s in states)
        starts = [s for s in states if s[0] == 'Starting']
        backoffs = [s for s in states if s[0] == 'Backoff']
        failed = [s for s in states if s[0] == 'Failed']
        # Manager::released fails a pre-Ready launch transaction once;
        # runtime Ready-service restart/backoff policy does not apply here.
        assert len(starts) == len({s[1] for s in starts}) == 1
        assert not backoffs
        assert len(failed) == 1 and failed[0][4:] == ('0','105')
        assert failed[0][1] == starts[0][1]
        assert 'EXTERNAL_NETWORK_LIFECYCLE actors=0 sockets=0 references=0 tx=0 rx=0 dropped=0' in raw
        return dict(kind=kind,manual_applied=False,dhcp=False,starts=1,backoff_ticks=[],
            supervisor_storm_suppressed=True,statuses=statuses,http=0)
    assert statuses == [65,0,0,0,0]
    assert 'netcfg: manual desired corrupt (live state not queried)\n' in text
    assert '    inet 10.0.2.15/24\n' in text and 'default via 10.0.2.2' in text
    assert nss.fixture.BODY.decode() in text and 'HTTP/1.1 200 OK\n' in text
    import https_link_recovery as dhcp
    messages = dhcp.dhcp_messages(backend['events'])
    assert [r['kind'] for r in messages] == [1,2,3,5]
    assert len(backend['rows']) == 1 and backend['rows'][0]['source'] == '0a00020f'
    assert any(s[0] == 'Ready' for s in states)
    return dict(kind=kind,manual_applied=False,dhcp=True,dora=4,statuses=statuses,http=1)


def run(image, seed, out):
    image, seed, out = image.resolve(), seed.resolve(), out.resolve()
    assert image.is_relative_to(ROOT/'target') and image.is_dir()
    assert seed.is_relative_to(ROOT/'target') and seed.is_file()
    assert out.is_relative_to(ROOT/'target') and not out.exists()
    before = nss.boot.provider.source_identity()
    assert json.loads((image/'manual-inputs.json').read_text(encoding='utf-8')) == before
    manifest = json.loads((image/'image.json').read_text(encoding='utf-8'))
    kernel, original = [(image/manifest[k]).resolve() for k in ('kernel','disk')]
    assert all(p.is_relative_to(image) and p.is_file() for p in (kernel,original))
    assert nss.boot.provider.digest(kernel) == manifest['kernel_sha256']
    original_hash = nss.boot.provider.digest(original)
    seed_bytes = seed.read_bytes(); assert len(seed_bytes) == 74752
    out.mkdir(parents=True); nss.save(out/'sources.json',before)
    nss.save(out/'identity.json',dict(image=str(image),seed=str(seed),seed_sha256=hashlib.sha256(seed_bytes).hexdigest(),
        kernel_sha256=manifest['kernel_sha256'],original_disk_sha256=original_hash))
    results = []
    for kind in ('checksum','version','length','topology'):
        folder = out/kind; folder.mkdir(); disk = folder/'owned.raw'
        shutil.copyfile(original,disk)
        with disk.open('r+b') as handle:
            handle.seek(4096*512); handle.write(seed_bytes)
        nss.save(folder/'damage.json',dict(kind=kind,changes=damage(disk,kind)))
        nss.save(folder/'journal-before.json',nss.snapshot(folder,'journal-before',disk))
        commands = ['echo DEFAULT_CONSOLE_READY','cat /home/input','sleep 1000',
            nss.phase_command('FAILURE','BEGIN'),'run /bin/netcfg manual status','status','run /bin/ip addr','status',
            'run /bin/ip route','status','run /bin/getent hosts fixture.elara','status',
            'run /bin/curl -i http://fixture.elara/robots.txt','status',nss.phase_command('FAILURE','END'),
            'exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']
        server = nss.fixture.Fixture()
        try:
            with server:
                result = nss.boot.exercise(folder,kernel,disk,commands=commands,ethernet_fixture_port=server.port)
        finally:
            nss.save(folder/'backend.json',dict(events=server.events,errors=server.errors,rows=server.rows,queries=server.queries))
        nss.save(folder/'journal-after.json',nss.snapshot(folder,'journal-after',disk))
        summary = check(result['stdout'],json.loads((folder/'backend.json').read_text(encoding='utf-8')),kind)
        nss.save(folder/'checked.json',summary); results.append(summary)
        assert nss.boot.provider.source_identity() == before
        print('MANUAL_APPLY_FAILURE_BOOT_OK kind='+kind+' http='+str(summary['http'])+' formal=false',flush=True)
    assert nss.boot.provider.digest(original) == original_hash, 'all mutations confined to owned copies'
    nss.save(out/'development.json',dict(status='development_observed',boots=results,ring3=True,
        formal_acceptance=False,complete_category_3_4=False,windows_configuration_changes=0))
    print('MANUAL_APPLY_FAILURE_RING3_DEVELOPMENT_OK boots=4 http=3 bounded_storm=true formal=false',flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',type=Path,required=True)
    parser.add_argument('--seed-journal',type=Path,required=True)
    parser.add_argument('--out-dir',type=Path,required=True)
    args = parser.parse_args(); run(args.image,args.seed_journal,args.out_dir)
