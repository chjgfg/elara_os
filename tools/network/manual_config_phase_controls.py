"""Framed one-write phase controls; never reclassifies historical boot results."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import inspect
import io
from pathlib import Path
import sys
from unittest.mock import Mock, patch
sys.dont_write_bytecode=True
from manual_config_apply_ring3 import ROOT, section, before_section, phase_command
from manual_config_apply_verify import window
import default_boot
import default_boot_verify
from manual_config_io_acceptance import save


def fixtures():
    first='@@MANUAL_A_BEGIN@@';last='@@MANUAL_A_END@@'
    body='actual op7 address and peer bytes\n'
    good=first+body+last
    rows=[('normal',good,body),
        ('delayed-newline','init reason=dns'+first+' trust_valid=0\n'+body+last+'init next=635\n',
            ' trust_valid=0\n'+body),
        ('adjacent-phases',good+'@@MANUAL_B_BEGIN@@other@@MANUAL_B_END@@',body),
        ('missing-begin',body+last,None),('missing-end',first+body,None),
        ('duplicate',good+good,None),('reversed',last+body+first,None),
        ('nested',first+'@@MANUAL_B_BEGIN@@'+body+'@@MANUAL_B_END@@'+last,None),
        ('mismatched-end',first+body+'@@MANUAL_B_END@@',None),
        ('truncated-frame',first[:-1]+body+last,None),
        ('split-token',first[:10]+'KERNEL\n'+first[10:]+body+last,None),
        ('legacy-unframed','MANUAL_A_BEGIN\n'+body+'MANUAL_A_END\n',None)]
    return [dict(name=name,raw=raw,expected=expected) for name,raw,expected in rows]


def uart_controls():
    path=ROOT/'tools/user_runtime/acceptance.py'
    spec=importlib.util.spec_from_file_location('manual_uart_control',path)
    app=importlib.util.module_from_spec(spec);spec.loader.exec_module(app)
    original=inspect.getsource(app.capture_vm)
    old=original.replace('uart_shell_prompt(line)','line.strip()=="shell>"')
    assert original!=old and original.count('uart_shell_prompt(line)')==1
    scope=dict(app.__dict__);exec(compile(old,'<old-uart-gate>','exec'),scope)
    commands=['first','second','third']
    raw='shell>\nNETWORK_BOOT_TIME_RETRY reason=shell>\ndns trust_valid=0 next=610\nshell>\n'
    def attempt(function,trace):
        connection=Mock();connection.makefile.return_value=io.StringIO(trace)
        listener=Mock();listener.accept.return_value=(connection,('127.0.0.1',1))
        listener.getsockname.return_value=('127.0.0.1',1)
        child=Mock();child.wait.return_value=33;child.poll.return_value=33;child.stdout=io.StringIO('')
        with (patch.object(app.socket,'socket',return_value=listener),patch.object(app.subprocess,'Popen',return_value=child),
                patch.object(app.threading,'Timer',return_value=Mock()),patch.object(app,'UART_COMMANDS',commands),
                patch.object(app,'UART_EVENTS',[])):
            # The mutated function has its own globals, including the command
            # list, but uses the same mocked transport modules.
            scope.update(UART_COMMANDS=commands,UART_EVENTS=[])
            try: result=function(['mock-vm','-serial','stdio'],33,shell_responses=[])
            except RuntimeError as error: result=dict(error=str(error))
        sent=[call.args[0].decode('utf-8').removesuffix('\n') for call in connection.sendall.call_args_list]
        return dict(sent=sent,**result)
    positive=attempt(app.capture_vm,raw);assert positive['sent']==commands and positive['uart_commands']==commands
    removed=attempt(scope['capture_vm'],raw)
    assert removed['sent']==['first','second'] and removed['error']=='interactive commands not consumed'
    negatives=[]
    for name,ending in [('missing',''),('truncated','shell>'),('duplicate','shell>shell>\n'),('suffix','shell>not-a-prompt\n')]:
        result=attempt(app.capture_vm,'shell>\nshell>\n'+ending)
        assert result['sent']==['first','second'] and result['error']=='interactive commands not consumed'
        negatives.append(dict(name=name,**result))
    return dict(raw=raw,commands=commands,positive=positive,removed=removed,negatives=negatives,
        source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),model_only=True)


def https_controls():
    host='www.baidu.com';begin='@@DEFAULT_HTTPS_BEGIN '+host+'@@';end='@@DEFAULT_HTTPS_END '+host+'@@'
    body='HTTP evidence\n';good=begin+body+end
    legacy='DEFAULT_HTTPS_BEGIN '+host+'\n'+body+'DEFAULT_HTTPS_END '+host+'\n'
    cases=[('normal',good,body),('delayed-newline','init'+begin+' next=1\n'+body+end+'suffix',' next=1\n'+body),
        ('legacy',legacy,body),('missing-begin',body+end,None),('duplicate',good+good,None),
        ('reversed',end+body+begin,None),
        ('nested',begin+'@@DEFAULT_HTTPS_BEGIN ping.chinaz.com@@'+body+'@@DEFAULT_HTTPS_END ping.chinaz.com@@'+end,None),
        ('truncated',begin[:-1]+body+end,None),('mixed',begin+body+'DEFAULT_HTTPS_END '+host+'\n',None)]
    rows=[]
    for name,raw,expected in cases:
        for reader in (default_boot.https_section,default_boot_verify.public_window):
            try: actual=reader(raw,host)
            except (AssertionError,RuntimeError): assert expected is None,name
            else: assert expected is not None and actual==expected,name
        rows.append(dict(name=name,raw=raw,expected=expected))
    return rows


def run(out):
    out=out.resolve()
    assert out.is_relative_to(ROOT/'target') and not out.exists(),'fresh target controls'
    rows=fixtures()
    for row in rows:
        for reader in (lambda raw:section(raw,'A',wire=True),lambda raw:window(raw,'A')):
            try: result=reader(row['raw'])
            except AssertionError: assert row['expected'] is None,row['name']
            else: assert row['expected'] is not None and result==row['expected'],row['name']
    assert phase_command('A','BEGIN')=='echo "@@MANUAL_A_BEGIN@@"'
    assert before_section('prefix'+rows[0]['raw'],'A')=='prefix'
    uart=uart_controls();https=https_controls()
    out.mkdir(parents=True)
    save(out/'controls.json',dict(status='phase_controls_passed',cases=rows,
        positive=3,rejected=9,independent_readers=2,original_boot_reclassified=False,uart=uart,https=https,
        sources={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in
            [Path(__file__).resolve(),ROOT/'tools/network/manual_config_apply_ring3.py',
             ROOT/'tools/network/manual_config_apply_verify.py',ROOT/'tools/network/default_boot.py',
             ROOT/'tools/network/default_boot_verify.py',ROOT/'tools/user_runtime/acceptance.py']}))
    print('MANUAL_PHASE_CONTROLS_OK positive=3 rejected=9 independent_readers=2 uart_dispatch=1 uart_removed=1 uart_refusals=4 https_positive=3 https_refusals=6 original_boot_reclassified=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    run(parser.parse_args().out_dir)
