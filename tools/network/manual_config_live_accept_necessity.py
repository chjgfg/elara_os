"""Six exact userspace-observer mutations, strictly built and run in Ring3.

These prove observer/lifetime requirements, not kernel authorization removal.
Production kernel, SDK, budgets and capacities remain unchanged.
"""
from pathlib import Path
import json
import os
import sys
sys.dont_write_bytecode=True
import manual_config_live_accept_fixture as peer
import manual_config_live_accept_controls as peer_controls
import manual_config_live_ring3 as live
import manual_config_service_acceptance as compiler
import user_dns_pipeline_ring3_acceptance as loader
from manual_config_foundation_acceptance import ROOT,digest,save
APP='src/user_runtime/apps/net_manual_accept/mod.c'
CASES=[
    ('peer-identity','peer.port!=80','peer.port!=81',234),
    ('outgoing-reference-release','if(el_close((el_u64)tcp)||!retired_tcp((el_u64)tcp))',
        'if(!retired_tcp((el_u64)tcp))',242),
    ('accepted-original-close','if(el_close((el_u64)accepted))return fail(239);',
        '/* deliberately omitted accepted original close */',240),
    ('closed-original-not-dup','transfer((el_u64)accepted_dup,"manual-accepted-dup"',
        'transfer((el_u64)accepted,"manual-accepted-dup"',237),
    ('old-buffer-release','if(el_close((el_u64)duplicate)||!retired_tcp((el_u64)accepted_dup))',
        'if(!retired_tcp((el_u64)accepted_dup))',231),
    ('buffer-capacity-errno','if(connect_wait(54002)!=-24)',
        'if(connect_wait(54002)!=-EL_INVALID)',243)]


def payload_refusal(name):
    return {'outgoing-reference-release':('no stale or unexpected payload',54000),
        'accepted-original-close':('no stale accepted payload',54001)}.get(name)


class RefusalFixture(peer.Fixture):
    """Keep the witness alive after a designated parser rejection, never ACK it."""
    def __init__(self,name):
        super().__init__();self.expected_refusal=payload_refusal(name);self.payload_refusals=[]

    def _tcp(self,p):
        try:super()._tcp(p)
        except AssertionError as error:
            expected=self.expected_refusal
            if not (expected and str(error)==expected[0] and p['first']==expected[1] and
                    p['source']==peer.INITIAL and p['target']==peer.HTTP and p['second']==80 and
                    p['payload']==b'stale-must-not-send'):raise
            assert not self.payload_refusals,'one deliberate stale-send operation'
            self.payload_refusals.append(dict(reason=str(error),event=len(self.events)-1))


def capture_controls():
    value=RefusalFixture.__new__(RefusalFixture);value.__dict__.update(peer_controls.memory().__dict__)
    value.expected_refusal=payload_refusal('accepted-original-close');value.payload_refusals=[];value.events=[]
    peer_controls.trigger(value)
    syn=dict(source=peer.INITIAL,target=peer.HTTP,first=54001,second=80,seq=1000,ack=700001,flags=0x12,payload=b'')
    value._tcp(syn)
    data=dict(syn,seq=1001,flags=0x18,payload=peer.REQUESTS[0]);value._tcp(data)
    bad=dict(data,seq=value.passive['client'],ack=value.passive['server'],payload=b'stale-must-not-send')
    value.events.append(dict(direction='TX'))
    value._tcp(bad)
    assert value.payload_refusals==[dict(reason='no stale accepted payload',event=0)]
    # A following valid pure ACK remains observable after the designated
    # rejection. No response/accepted stage is generated for rejected data.
    before=len(value.sent);value._tcp(dict(bad,seq=value.passive['client'],payload=b'',flags=0x10))
    assert len(value.sent)==before and len(value.accepted_rows)==1
    try:value._tcp(dict(bad,target=bytes((10,0,2,81))))
    except AssertionError as error:assert str(error)=='exact initiated accepted tuple'
    else:raise AssertionError('unexpected parser error swallowed')
    return dict(designated_refusal_recorded=True,capture_continues=True,rejection_not_acknowledged=True,
        unexpected_error_propagates=True,ring3=False)


def mutation(raw,case):
    name,old,new,code=case
    assert raw.count(old)==1,name
    return raw.replace(old,new,1)


def run(source,build,out):
    source,build,out=source.resolve(),build.resolve(),out.resolve()
    assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    out.mkdir(parents=True);original=(ROOT/APP).read_text(encoding='utf-8')
    baseline=json.loads((build/'build-command.json').read_text(encoding='utf-8'))['command'];rows=[]
    for case in CASES:
        name,old,new,code=case;directory=out/name;directory.mkdir()
        temporary=directory/'compiler-temp';temporary.mkdir()
        os.environ.update(TEMP=str(temporary),TMP=str(temporary),TMPDIR=str(temporary))
        app=directory/'mod.c';app.write_text(mutation(original,case),encoding='utf-8')
        binary=directory/'net-manual-accept'
        command=baseline[:-3]+['-I',str((ROOT/APP).parent),str(app),'-o',str(binary)]
        built=compiler.execute(command);save(directory/'build-command.json',built)
        assert built['exit_code']==0,'strict mutation compilation '+name
        elf=loader.elf_audit(binary.read_bytes())
        assert binary.stat().st_size<=16384 and not elf['wx'] and not elf['needed'] and not elf['undefined']
        kernel,disk=live.image(source,binary,directory/'image',app=app.relative_to(ROOT).as_posix(),program='net-manual-accept')
        commands=['echo DEFAULT_CONSOLE_READY','cat /home/input',
            live.phase_command('PREPARE','BEGIN'),
            'run /bin/netcfg manual apply 10.0.2.42/24 dns=10.0.2.3 route=7,0.0.0.0/0,10.0.2.2,321',
            'status','sleep 200','run /bin/ip addr','status','run /bin/ip route','status',
            live.phase_command('PREPARE','END'),live.phase_command('LIVE','BEGIN'),
            'run /bin/net-manual-accept same','status',live.phase_command('LIVE','END'),
            'exit 7','echo DEFAULT_CONSOLE_RESTARTED','exit 0']
        server=RefusalFixture(name)
        try:
            with server:result=live.boot.exercise(directory,kernel,disk,commands=commands,ethernet_fixture_port=server.port)
        finally:
            save(directory/'backend.json',dict(events=server.events,errors=server.errors,rows=server.rows,
                accepted_rows=server.accepted_rows,queries=server.queries,reset_rows=server.reset_rows,
                payload_refusals=server.payload_refusals))
        assert not server.errors,server.errors
        raw=result['stdout'];live.nss.check_traffic(raw,server.events)
        marker='MANUAL_LIVE_ERROR code='+str(code)
        assert raw.count(marker)==1 and 'MANUAL_ACCEPTED_ACCEPTANCE_OK' not in raw,'designated Ring3 assertion '+name
        assert live.section(raw,'LIVE').count('status='+str(code)+'\n')==1,'actual failing app status '+name
        rows.append(dict(name=name,expected_code=code,source_sha256=digest(app),elf_sha256=digest(binary),elf=elf,
            kernel_sha256=digest(kernel),accepted_stages=len(server.accepted_rows),peer_errors=server.errors,
            payload_refusals=server.payload_refusals,ring3=True))
        print('MANUAL_ACCEPT_NECESSITY_REJECTED name='+name+' code='+str(code)+' ring3=true',flush=True)
    save(out/'necessity.json',dict(status='designated_failures_observed',cases=rows,boots=len(rows),capture_controls=capture_controls(),
        production_gates_removed=False,observer_mutations=True,original_boot_reclassified=False))
