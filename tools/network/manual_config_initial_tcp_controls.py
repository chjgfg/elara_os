"""Cold manual first-attach readiness: strict positive and designated removal.

Reuses the original expanded Rust harness and pinned protocol dependency.
No production file mutation, second Runtime or host networking.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
sys.dont_write_bytecode = True
import tcp_retirement_acceptance as retirement
from manual_config_service_acceptance import execute
from manual_config_io_acceptance import save
ROOT = retirement.ROOT
FILE = 'src/network_runtime/sockets/tcp_lifecycle/mod.rs'
GUARD = 'initial_tcp_configuration_manual_without_dns_attaches_original_deferred_pool'


def run(out, dependency_receipt, clear=False):
    out = out.resolve()
    assert out.is_relative_to(ROOT/'target') and not out.exists()
    dependency = json.loads(dependency_receipt.read_text(encoding='utf-8'))['dependency']
    library = ROOT/dependency['path']
    assert hashlib.sha256(library.read_bytes()).hexdigest() == dependency['sha256']
    tree = retirement.sources()
    tree.update({p.relative_to(ROOT).as_posix():p.read_text(encoding='utf-8')
        for p in (ROOT/'tests').rglob('*.rs')})
    file = 'src/network/engine/manual_config/mod.rs' if clear else FILE
    guard = 'manual_config_clear_retains_original_retirement_through_fresh_dora_and_tcp' if clear else GUARD
    old = 'if interface.tcp_active && requested.is_some() {' if clear else 'return Ok(TcpInitialConfiguration::Manual);'
    replacement = 'if interface.tcp_active {' if clear else 'return Ok(TcpInitialConfiguration::Waiting);'
    assertion = ('Clear must retain original IPv4 retirement proof until DHCP commits' if clear
        else 'cold manual Apply without DNS or DHCP must enable first attach')
    assert tree[file].count(old) == 1
    out.mkdir(parents=True); os.environ['RUST_MIN_STACK']='16777216'
    rows=[]
    for name, mutation, expected in [('positive',False,0),('without-clear-retirement' if clear else 'without-manual-readiness',True,101)]:
        selected=dict(tree)
        if mutation: selected[file]=selected[file].replace(old,replacement,1)
        encoded=retirement.inline(selected,focused=False).encode('utf-8')
        (out/(name+'.rs')).write_bytes(encoded); binary=out/(name+'.exe')
        compiled=execute(['rustc','--edition=2021','-D','warnings','--cfg','feature="large-exec"',
            '--extern','smoltcp='+str(library),'-L','dependency='+str(library.parent),
            '--test','--crate-name','manual_initial_tcp_control','-','-o',binary],encoded)
        save(out/(name+'-compile.json'),compiled); assert compiled['exit_code']==0
        listed=subprocess.run([str(binary),'--list','--format','terse'],cwd=ROOT,
            capture_output=True,text=True,encoding='utf-8',check=False,timeout=60)
        listing=dict(exit_code=listed.returncode,stdout=listed.stdout,stderr=listed.stderr)
        save(out/(name+'-listing.json'),listing); assert listing['exit_code']==0
        identities=[s[:-6] for s in listing['stdout'].splitlines() if s.endswith('::'+guard+': test')]
        assert len(identities)==1; identity=identities[0]
        print('INITIAL_TCP_CONTROL_IDENTITY',identity,'ascii_hex='+identity.encode('ascii').hex(),flush=True)
        tested=execute([binary,identity,'--exact','--nocapture','--test-threads=1'])
        row=dict(name=name,compile=compiled,test=tested,identity=identity,
            source_sha256=hashlib.sha256(encoded).hexdigest(),binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        save(out/(name+'.json'),row); rows.append(row)
        assert tested['exit_code']==expected
        if mutation:
            assert '0 passed; 1 failed;' in tested['stdout']
            assert assertion in tested['stderr']
            if not clear: assert 'left: Ok(Waiting)' in tested['stderr'] and 'right: Ok(Manual)' in tested['stderr']
    assert retirement.sources()=={k:v for k,v in tree.items() if not k.startswith('tests/')}
    save(out/'controls.json',dict(status='development_passed',controls=rows,
        file=file,old=old,replacement=replacement,expected_assertion=assertion,
        dependency=dependency,formal_acceptance=False,ring3=False,windows_configuration_changes=0))
    print(('MANUAL_CLEAR_TCP_CONTROL_OK' if clear else 'MANUAL_INITIAL_TCP_CONTROL_OK')+' positive=0 strict_compile=0 designated_test=101 ring3=false',flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--dependency-receipt',type=Path,required=True)
    parser.add_argument('--clear',action='store_true')
    args=parser.parse_args(); run(args.out_dir,args.dependency_receipt,args.clear)
