"""Frozen live-handle userspace observer, shared matrix and six original boots."""
from pathlib import Path
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import shutil
import subprocess
import sys
import tarfile
sys.dont_write_bytecode=True
import manual_config_foundation_acceptance as base
ROOT,save,digest,execute,script=base.ROOT,base.save,base.digest,base.execute,base.script
BASELINE='c0d61bd552345441885fa65dbf48a218f9028ef5'
CONTRACT='docs/network-manual-live-contract.md'
ORIGIN='target/network-manual-apply/formal-r4'
SELECTED=['inputs.json','frozen-inputs.tar.gz','inventory.json','image/image.json',
    'image/kernel-build.json','image/kernel.bin','image/unified-irq.raw']


def inputs():
    result=base.inputs()
    result[CONTRACT]=dict(bytes=(ROOT/CONTRACT).stat().st_size,sha256=digest(ROOT/CONTRACT))
    return dict(sorted(result.items()))


def ownership():
    previous=json.loads((ROOT/ORIGIN/'ownership.json').read_text(encoding='utf-8'))['protected']
    assert len(previous) == 47
    for n,h in previous.items():assert digest(ROOT/n) == h,'protected drift '+n
    changes=set(subprocess.check_output(['git','ls-files','-m','-o','--exclude-standard'],cwd=ROOT,text=True).splitlines())
    owned=[]
    for n in sorted(changes):
        if n in previous:continue
        assert n in base.META or n == CONTRACT or n.startswith(('src/user_runtime/apps/net_manual_live/',
            'tools/network/manual_config_live_')),'unclassified change '+n
        assert (ROOT/n).is_file();owned.append(n)
    return dict(files=owned,protected=previous)


def select(out):
    original=ROOT/ORIGIN;selected=out/'selected-origin';selected.mkdir()
    inventory=json.loads((original/'inventory.json').read_text(encoding='utf-8'));rows={}
    for n in SELECTED:
        source=original/n;destination=selected/n;destination.parent.mkdir(parents=True,exist_ok=True)
        h=digest(source)
        if n != 'inventory.json':assert inventory[n]['sha256'] == h and inventory[n]['bytes'] == source.stat().st_size
        shutil.copyfile(source,destination);assert digest(destination) == h
        rows[n]=dict(bytes=source.stat().st_size,sha256=h)
    save(out/'selection.json',dict(origin=ORIGIN,selected_only=True,complete_original_package=False,files=rows))


def worker(kind,out):
    if kind == 'shared':
        import tls_provider_acceptance as native
        native.native(out/'native',expected_tests=1434)
        dependency=json.loads((out/'native/native.json').read_text(encoding='utf-8'))['dependency']
        shutil.copyfile(ROOT/dependency['path'],out/'native/smoltcp.rlib')
        assert digest(out/'native/smoltcp.rlib') == dependency['sha256']
    elif kind == 'guest':
        import manual_config_live_build as build
        import manual_config_live_ring3 as ring3
        import manual_config_live_controls as controls
        build.run(out/'probe');ring3.run(out/'selected-origin',out/'probe/net-manual-live',out/'live')
        controls.run(out/'live/same',out/'controls')
    elif kind == 'regressions':
        import netd_supervision_acceptance as original
        original.regressions(out/'regressions')
    else:raise ValueError('unknown worker')


def run(out):
    out=out.resolve();assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip();assert head == BASELINE
    scope=ownership();frozen=inputs();out.mkdir(parents=True)
    save(out/'ownership.json',scope);save(out/'inputs.json',frozen)
    with tarfile.open(out/'frozen-inputs.tar.gz','w:gz') as archive:
        for n in frozen:archive.add(ROOT/n,arcname=n,recursive=False)
    state=dict(schema='elara.manual-live-results.v1',status='running',baseline=head,guest_boots=3,
        regression_boots=6,rust_tests=1434,focused_tests=30,public_https=0,private_tcp=6,private_dns=6,
        accepted_stream=False,ipv6_sibling=False,complete_category_3_4=False,complete_network_plan=False,
        windows_configuration_changes=0)
    save(out/'formal.json',state)
    try:
        select(out)
        py=[sys.executable,'-X','utf8','-B','-u',Path(__file__).resolve(),'--out-dir',out,'--worker']
        execute(out,'shared',py+['shared'])
        execute(out,'focused',['cargo','test','--offline','--locked','--lib','manual_config','--','--nocapture'])
        execute(out,'initial-focused',['cargo','test','--offline','--locked','--lib','initial_tcp_configuration','--','--nocapture'])
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(execute,out,name,py+[name]) for name in ['guest','regressions']]
            for job in jobs:job.result()
        assert inputs() == frozen,'input drift during formal matrix'
        for n,h in scope['protected'].items():assert digest(ROOT/n) == h,'protected input drift '+n
        state['status']='results_passed';save(out/'formal.json',state)
        save(out/'inventory.json',{p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=digest(p))
            for p in sorted(out.rglob('*')) if p.is_file()})
        print('MANUAL_LIVE_RESULTS_OK rust_tests=1434 boots=9 private_tcp=6 private_dns=6 complete_category_3_4=false',flush=True)
    except BaseException as error:
        state.update(status='failed',error=repr(error));save(out/'formal.json',state);raise


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--worker',choices=['shared','guest','regressions']);args=parser.parse_args()
    worker(args.worker,args.out_dir.resolve()) if args.worker else run(args.out_dir)
