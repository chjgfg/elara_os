"""Run bounded NSS integration or independently verify its complete receipt.

This version executes the preserved 42 NSS/nine record cases and their eight/one
controls, four production-entry cases/one necessity control, and four Ring3 boots.
Earlier shared-test receipts remain immutable history and are not new executions.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import user_nss_acceptance as ns

ROOT, OUT = ns.ROOT, ns.OUT
PRIOR = 'docs/network-user-dns-acceptance-2026-12-02.json'
HISTORICAL_NSS = 'docs/network-user-nss-acceptance-2026-12-02.json'
SCHEMA = 'elara.network-user-nss-integration.v3'
PRIMARY_HISTORY = {
    PRIOR: '1baf84b62bb41eb875ba9082d29271b34d004a6e41370d5f194789456fc424f2',
    HISTORICAL_NSS: '0adb5ef738a2ff6fb003986ea2ab4b492b3da8ce710695014255586c6bf23160',
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def historical_file_identity(raw,expected,*,allow_checkout):
    actual=hashlib.sha256(raw).hexdigest()
    normalization='identity'
    if actual!=expected:
        ns.n.require(allow_checkout,'[historical-primary] primary DNS/NSS receipt requires exact original raw bytes')
        crlf,lf,cr=bytes([13,10]),bytes([10]),bytes([13])
        remainder=raw.replace(crlf,b'');candidate=raw.replace(crlf,lf)
        ns.n.require(crlf in raw and cr not in remainder and lf not in remainder
                     and cr not in candidate and raw==candidate.replace(lf,crlf)
                     and hashlib.sha256(candidate).hexdigest()==expected,
                     '[historical-content] exact original LF bytes and reversible complete CRLF checkout only')
        normalization='git_checkout_lf_to_crlf'
    return dict(recorded_sha256=expected,worktree_sha256=actual,worktree_bytes=len(raw),
                normalization=normalization)


def historical_contract():
    for name,expected in PRIMARY_HISTORY.items():
        ns.n.require(sha(ROOT/name)==expected,'[historical-primary] immutable exact raw primary receipt '+name)
    inherited=json.loads((ROOT/PRIOR).read_text(encoding='utf-8'))['preserved']['historical_receipts']
    ns.n.require(not set(inherited)&set(PRIMARY_HISTORY),'[historical-map] inherited and primary history are distinct')
    expected=dict(inherited);expected.update(PRIMARY_HISTORY)
    identity={name:historical_file_identity((ROOT/name).read_bytes(),digest,
                                          allow_checkout=name not in PRIMARY_HISTORY)
              for name,digest in expected.items()}
    return expected,identity


def execution_command(context):
    return [context['python'],'-X','utf8','-B','-u',str(ROOT/'tools/network/user_nss_acceptance.py'),
            '--mode',context['mode'],'--output-dir',context['output_dir'],
            '--cache-root',context['cache_root'],'--zig',context['zig'],'--qemu',context['qemu']]


def guest_command(command):
    """Normalize only capture_vm's independently allocated loopback UART port."""
    n=ns.n
    n.require(isinstance(command,list) and all(isinstance(arg,str) for arg in command),
              '[guest-uart-command] actual string command arguments')
    positions=[i for i,arg in enumerate(command) if arg=='-chardev']
    n.require(len(positions)==1 and positions[0]+1<len(command),
              '[guest-uart-command] exactly one designated UART chardev')
    index=positions[0]+1
    match=re.fullmatch(r'socket,id=uart,host=127\.0\.0\.1,port=([1-9][0-9]{0,4})',command[index])
    n.require(match is not None and int(match.group(1))<=65535,
              '[guest-uart-command] exact loopback UART and real allocated port')
    serial=[i for i,arg in enumerate(command) if arg=='-serial']
    n.require(len(serial)==1 and serial[0]+1<len(command) and command[serial[0]+1]=='chardev:uart',
              '[guest-uart-command] sole serial bound to designated UART')
    result=list(command);result[index]='socket,id=uart,host=127.0.0.1,port=<ephemeral>'
    return result


def verifier_controls(value):
    """Pure receipt-contract mutations; never compiler, VM or network executions."""
    specs=[('entry-nonproduction-source','source','[source-input]'),
           ('native-remove-Werror','native-flags','[build-command]'),
           ('control-remove-Werror','control-flags','[build-command]'),
           ('entry-unrelated-executable','executable','[test-command]'),
           ('record-echo-build','record-build','[build-command]'),
           ('aggregate-echo-command','aggregate','[aggregate-command]'),
           ('empty-record-runs','record-runs','[record-runs]'),
           ('empty-entry-runs','entry-runs','[record-runs]'),
           ('entry-marker-substring','marker','[exact-marker]'),
           ('entry-duplicate-marker','duplicate-marker','[exact-marker]'),
           ('uart-nonloopback-host','uart-host','[guest-uart-command]'),
           ('uart-missing-port','uart-missing-port','[guest-uart-command]'),
           ('uart-duplicate-chardev','uart-duplicate','[guest-uart-command]'),
           ('uart-zero-port','uart-zero','[guest-uart-command]'),
           ('uart-out-of-range-port','uart-range','[guest-uart-command]'),
           ('reboot-unrelated-kernel','guest-kernel','[guest-command]'),
           ('historical-missing-key','history-key','[historical-map]'),
           ('historical-forged-raw-digest','history-raw','[historical-identity]'),
           ('primary-forced-checkout-identity','history-primary','[historical-identity]'),
           ('historical-body-change','history-body-bytes','[historical-content]')]
    results=[]
    for name,change,guard in specs:
        candidate=json.loads(json.dumps(value));e=candidate['executed']['evidence']
        entry=e['records']['entry_runs'][0]
        if change=='source':
            identity=ns.records.source_identity('int main(void){return 0;}')
            entry['source_sha256']=identity['sha256'];entry['build']['stdin']=identity
        elif change=='native-flags':e['native']['build']['command'].remove('-Werror')
        elif change=='control-flags':e['controls'][0]['build']['command'].remove('-Werror')
        elif change=='executable':entry['tests']['command']=[str(Path(candidate['executed']['execution']['output_dir'])/'unrelated.exe')]
        elif change=='record-build':e['records']['runs'][0]['build']['command']=['echo','pretend-build']
        elif change=='aggregate':candidate['command']['command']=['echo','pretend-integration']
        elif change=='record-runs':e['records']['runs']=[]
        elif change=='entry-runs':e['records']['entry_runs']=[]
        elif change=='marker':entry['tests']['output']=entry['expected_marker']+' not-a-complete-marker\n'
        elif change=='duplicate-marker':entry['tests']['output']+='\n'+entry['expected_marker']+'\n'
        elif change.startswith('uart-') or change=='guest-kernel':
            command=e['guests'][0]['boots']['runs'][1]['command']
            index=command.index('-chardev')+1
            if change=='uart-host':command[index]=command[index].replace('host=127.0.0.1','host=192.0.2.1')
            elif change=='uart-missing-port':command[index]=command[index].split(',port=')[0]
            elif change=='uart-duplicate':command.extend(['-chardev',command[index]])
            elif change=='uart-zero':command[index]=command[index].split(',port=')[0]+',port=0'
            elif change=='uart-range':command[index]=command[index].split(',port=')[0]+',port=65536'
            else:command[command.index('-kernel')+1]+='.unrelated'
        elif change.startswith('history-') and not change.endswith('-bytes'):
            history_name=next(path for path in candidate['historical_receipts'] if path not in PRIMARY_HISTORY)
            if change=='history-key':del candidate['historical_receipts'][history_name]
            elif change=='history-raw':candidate['historical_identity'][history_name]['worktree_sha256']='0'*64
            elif change=='history-primary':candidate['historical_identity'][PRIOR]['normalization']='git_checkout_lf_to_crlf'
        try:
            if change.endswith('-bytes'):
                history_name=next(path for path,item in value['historical_identity'].items()
                          if item['normalization']=='git_checkout_lf_to_crlf')
                raw=(ROOT/history_name).read_bytes().replace(b'{',b'[',1)
                historical_file_identity(raw,value['historical_receipts'][history_name],allow_checkout=True)
            else:validate(candidate,check_controls=False)
        except AssertionError as error:
            ns.n.require(guard in str(error),'designated verifier guard for '+name+': '+str(error))
        else:raise AssertionError('accepted receipt tamper: '+name)
        results.append(dict(name=name,guard=guard,outcome='rejected',scope='in_memory_receipt_contract_only'))
    return results


def validate(value,*,check_controls=True):
    n, u = ns.n, ns.u
    n.require(value['schema'] == SCHEMA and value['status'] == 'milestone_passed', 'strict completed new NSS integration')
    n.require(value['shared_tests_rerun'] == 0 and value['new_public_connections'] == 0, 'no historical test reuse or new public traffic')
    run = value['executed']
    ns.validate(run, require_guests=True)
    context=run['execution']
    n.require(context['mode']=='intx' and value['command']['command']==execution_command(context),
              '[aggregate-command] exact actual NSS runner arguments from execution root')
    n.require(value['command']['exit']==0,'actual complete new execution command')
    ns.records.exact_marker(value['command']['output'],
                            'USER_NSS_ACCEPTANCE_OK native=42 controls=8 records=9 record_controls=1 entry=4 entry_controls=1 boots=4')
    history,identity=historical_contract()
    n.require(value['historical_receipts']==history,'[historical-map] complete unchanged inherited map and two exact raw primaries')
    n.require(value['historical_identity']==identity,'[historical-identity] exact independently rebuilt worktree byte identity')
    n.require(run['source'] == value['source'] == u.snapshot(), 'same complete execution and verification source')
    e = run['evidence']
    guests = e['guests']
    n.require([g['denied'] for g in guests] == [False, True], 'actual config allowed and VFS denied images')
    scenarios = ns.scenarios()
    extra = [*u.EXTRA, 'ring3_dns_udp_tc_tcp_explicit_permission_and_reclaim']
    boots = 0
    for g in guests:
        build, batch = g['build'], g['boots']
        n.require(g['mode'] == 'intx' and build['features'] == ['network-user-dns-probe'], 'exact compiled NSS transport')
        n.require(build['source'] == value['source']
                  and build['build']['exit_code'] == build['clippy']['exit_code'] == 0, 'same-source strict guest build')
        n.require(batch['scenarios'] == scenarios and batch['extra'] == extra and len(batch['runs']) == 2,
                  'complete original scenario list and persistent reboot')
        first_command = guest_command(batch['runs'][0]['command'])
        for index, boot in enumerate(batch['runs']):
            text = boot['stdout']; passes = re.findall(r'^PASS (\S+)', text, re.M)
            n.require(boot['exit_code'] == 33 and 'USER_ACCEPTANCE_OK' in text
                      and not re.search(r'^FAIL ', text, re.M), 'full original kernel exit')
            n.require([p for p in passes if p not in extra] == scenarios
                      and all(passes.count(p) == 1 for p in extra), 'all original and added scenario passes')
            expected = dict(raw_irq=u.wire(text, g['mode']), nss=ns.nss_wire(text, g['denied']))
            n.require(boot['independent_wire'] == expected, 'independent exact operation boundary and actual wire')
            cmd = boot['command']
            n.require(guest_command(cmd)==first_command,
                      '[guest-command] identical cold/reboot kernel, disk and NIC command except allocated loopback UART port')
            n.require(('DATA_CREATED' if index == 0 else 'DATA_RETAINED') in text,
                      'actual original cold boot and persistent reboot')
            netdevs = [cmd[i+1] for i, arg in enumerate(cmd) if arg == '-netdev']
            n.require(netdevs == ['hubport,id=n0,hubid=0', 'hubport,id=n1,hubid=0'], 'exact two private in-process hub backends')
            n.require([cmd[i+1] for i, arg in enumerate(cmd) if arg in ['-nic', '-net']] == ['none'],
                      'explicitly disabled default host networking')
            boots += 1
    n.require(boots == value['full_guest_boots'] == 4, 'four complete fresh boots')
    n.require(value['host_network_configuration_changes'] is False, 'reviewed closed command set changes no host configuration')
    if check_controls:
        n.require(value['verifier_controls']==verifier_controls(value),'twenty actual designated in-memory verifier rejection controls')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    p.add_argument('--full', action='store_true')
    p.add_argument('--receipt', type=Path, required=True)
    p.add_argument('--output-dir', type=Path, default=OUT)
    p.add_argument('--cache-root', type=Path, default=ns.build_cache.CACHE_ROOT)
    p.add_argument('--zig', type=Path, default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    p.add_argument('--qemu', type=Path, default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    args = p.parse_args()
    if args.full:
        ns.n.require(not args.receipt.exists(), 'never overwrite a formal receipt')
        history,history_identity=historical_contract()
        output = args.output_dir.resolve()
        ns.n.require(not output.exists() or not any(output.iterdir()), 'fresh explicit execution output, never reuse an old receipt')
        actual = ns.environment(args.cache_root)
        ns.n.require(args.zig.is_file() and args.qemu.is_file(), 'existing verified compiler and QEMU tools')
        context=ns.execution_context(output,args.zig,args.qemu,'intx',args.cache_root)
        before = ns.u.snapshot()
        command=ns.n.run_chain(execution_command(context),silence_timeout=300,env=actual)
        execution = json.loads((output/'intx.json').read_text(encoding='utf-8'))
        ns.n.require(execution['execution']==context,'actual child execution root and arguments match orchestrator')
        value = dict(schema=SCHEMA, status='milestone_passed', source=before,
                     command=command, executed=execution, historical_receipts=history, historical_identity=history_identity, full_guest_boots=4,
                     host_network_configuration_changes=False, new_public_connections=0, shared_tests_rerun=0,
                     scope='actual DNS entry status242 necessity with original fixed caller-loaded NSS and four complete Ring3 boots',
                     not_verified=['Ring3 injection of diagnostic write failures', 'complete network subsystem'])
        validate(value,check_controls=False)
        value['verifier_controls']=verifier_controls(value)
        validate(value)
        with args.receipt.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(value, f, ensure_ascii=False, indent=2); f.write('\n')
        ns.n.require(json.loads(args.receipt.read_text(encoding='utf-8')) == value, 'complete JSON roundtrip')
        print('USER_NSS_INTEGRATION_MILESTONE_OK native=42 records=9 entry=4 controls=8+1+1 boots=4 shared_rerun=0', flush=True)
    else:
        validate(json.loads(args.receipt.read_text(encoding='utf-8')))
        print('USER_NSS_INTEGRATION_RECEIPT_OK native=42 records=9 entry=4 controls=8+1+1 recorded_boots=4 fresh_boots=0', flush=True)


if __name__ == '__main__':
    main()
