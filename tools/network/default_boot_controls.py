"""Compile actual console lifecycle gates with designated assertion controls."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
sys.dont_write_bytecode=True
import config_acceptance as base
import tls_provider as provider

ROOT=provider.ROOT
require=provider.require
TEST='user_runtime::tests::service_manager_runtime::controller_console_domain_cleans_orphaned_jobs_before_collecting_and_rejects_foreign_calls'

def run(out):
    require(out.is_relative_to(ROOT/'target') and not out.exists(),'fresh owned console controls')
    out.mkdir(parents=True);base.OUT=out
    dependency=provider.CACHE/'native/trusted-entropy/dependencies/debug/deps'
    libraries=list(dependency.glob('libsmoltcp-*.rlib'));require(len(libraries)==1,'one existing no-host dependency')
    common=['rustc','--edition=2021','-D','warnings','--extern','smoltcp='+str(libraries[0]),
        '-L','dependency='+str(dependency),'--test','-']
    path=ROOT/'src/service_manager/protocol.rs';source=path.read_text(encoding='utf-8')
    cases=[('descendant-stop','backend.signal(owner, instance, true)?;',
        'let _ = owner;', 'assertion failed: matches!'),
        ('collection','Collection::Live | Collection::Exiting(_) => Err(Errno::Again),',
        'Collection::Live => Err(Errno::Again), Collection::Exiting(exit) => Ok(exit.status()),','assertion `left == right` failed'),
        ('controller','if raw != control.pid || r.task(pid) != Ok(control.task) {',
        'if false && (raw != control.pid || r.task(pid) != Ok(control.task)) {','assertion `left == right` failed'),
        ('owner-loss','if backend.identity(self.pid) != Ok(self.task) {',
        'if false && backend.identity(self.pid) != Ok(self.task) {','assertion failed: matches!')]
    rows=[]
    for name,old,new,assertion in cases:
        require(source.count(old)==(3 if name=='controller' else 1),'exact owning gate '+name)
        changed=source.replace(old,new)
        binary=out/(name+'.exe')
        built=base.run([*common,'-o',binary],source=base.harness(path,changed))
        failed=base.run([binary,TEST,'--exact','--nocapture'],expected=101)
        require('0 passed; 1 failed;' in failed['output'] and assertion in failed['output'],
            'designated console assertion '+name)
        rows.append(dict(name=name,test=TEST,build=built,failed=failed,binary_sha256=provider.digest(binary)))
    provider.save(out/'controls.json',dict(cases=rows,formal_acceptance=False))
    print('DEFAULT_CONSOLE_NECESSITY_OK controls='+str(len(rows)),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    run(parser.parse_args().out_dir.resolve())
