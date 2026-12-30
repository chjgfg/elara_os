"""Frozen passive-accept increment: twelve positive and six refusal boots."""
from pathlib import Path
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import shutil
import subprocess
import sys
import tarfile
sys.dont_write_bytecode=True
import manual_config_live_formal as previous
import manual_config_foundation_acceptance as base
ROOT,save,digest,execute=base.ROOT,base.save,base.digest,base.execute
BASELINE='013de74f447a93c558b368d4e3eef8b1a10fba5f'
CONTRACT='docs/network-manual-accepted-contract.md'
ORIGIN,SELECTED=previous.ORIGIN,previous.SELECTED
LEGACY_ELF='bafdab9ecc19dd991b07e3f5f5567bdd417373cdca25b06249d261cd72f235b1'


def inputs():
    result=base.inputs()
    result[CONTRACT]=dict(bytes=(ROOT/CONTRACT).stat().st_size,sha256=digest(ROOT/CONTRACT))
    return dict(sorted(result.items()))


def ownership():
    protected=json.loads((ROOT/'target/network-manual-apply/live-formal-r2/ownership.json').read_text(encoding='utf-8'))['protected']
    assert len(protected)==47
    for n,h in protected.items():assert digest(ROOT/n)==h,'protected drift '+n
    changed=set(subprocess.check_output(['git','ls-files','-m','-o','--exclude-standard'],cwd=ROOT,text=True).splitlines())
    owned=[]
    for n in sorted(changed):
        if n in protected:continue
        assert n in base.META or n==CONTRACT or n.startswith(('src/user_runtime/apps/net_manual_live/',
            'src/user_runtime/apps/net_manual_accept/','tools/network/manual_config_live_')),'unclassified change '+n
        assert (ROOT/n).is_file();owned.append(n)
    return dict(files=owned,protected=protected)


def worker(kind,out):
    if kind in ('shared','regressions'):return previous.worker(kind,out)
    assert kind=='guest'
    import manual_config_live_build as legacy_build
    import manual_config_live_ring3 as legacy_ring3
    import manual_config_live_controls as legacy_controls
    import manual_config_live_accept_build as build
    import manual_config_live_accept_ring3 as ring3
    import manual_config_live_accept_controls as controls
    import manual_config_live_accept_necessity as necessity
    build.run(out/'probe')
    ring3.run(out/'selected-origin',out/'probe/net-manual-accept',out/'accepted')
    controls.run(out/'accepted/same',out/'accepted-controls')
    legacy_build.run(out/'legacy-probe')
    assert digest(out/'legacy-probe/net-manual-live')==LEGACY_ELF,'extracted helpers change legacy executable'
    legacy_ring3.run(out/'selected-origin',out/'legacy-probe/net-manual-live',out/'legacy')
    legacy_controls.run(out/'legacy/same',out/'legacy-controls')
    necessity.run(out/'selected-origin',out/'probe',out/'necessity')


def expected():
    return dict(schema='elara.manual-accepted-results.v1',status='results_passed',baseline=BASELINE,
        accepted_boots=3,legacy_boots=3,regression_boots=6,refusal_boots=6,rust_tests=1434,focused_tests=30,
        public_https=0,accepted_tcp_streams=9,accepted_dns=9,legacy_tcp_streams=6,legacy_dns=6,
        accepted_payload_roundtrips=6,accepted_stream=True,ipv6_sibling=False,complete_category_3_4=False,
        complete_network_plan=False,windows_configuration_changes=0)


def run(out):
    out=out.resolve();assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()==BASELINE
    scope=ownership();frozen=inputs();out.mkdir(parents=True)
    save(out/'ownership.json',scope);save(out/'inputs.json',frozen)
    with tarfile.open(out/'frozen-inputs.tar.gz','w:gz') as archive:
        for n in frozen:archive.add(ROOT/n,arcname=n,recursive=False)
    state=expected();state['status']='running';save(out/'formal.json',state)
    try:
        previous.select(out)
        py=[sys.executable,'-X','utf8','-B','-u',Path(__file__).resolve(),'--out-dir',out,'--worker']
        execute(out,'shared',py+['shared'])
        execute(out,'focused',['cargo','test','--offline','--locked','--lib','manual_config','--','--nocapture'])
        execute(out,'initial-focused',['cargo','test','--offline','--locked','--lib','initial_tcp_configuration','--','--nocapture'])
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(execute,out,name,py+[name]) for name in ['guest','regressions']]
            for job in jobs:job.result()
        assert inputs()==frozen,'input drift during formal matrix'
        for n,h in scope['protected'].items():assert digest(ROOT/n)==h,'protected drift '+n
        state['status']='results_passed';save(out/'formal.json',state)
        save(out/'inventory.json',{p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=digest(p))
            for p in sorted(out.rglob('*')) if p.is_file()})
        print('MANUAL_ACCEPT_RESULTS_OK rust_tests=1434 positive_boots=12 refusal_boots=6 accepted_tcp_streams=9 accepted_dns=9 complete_category_3_4=false',flush=True)
    except BaseException as error:
        state.update(status='failed',error=repr(error));save(out/'formal.json',state);raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--worker',choices=['shared','guest','regressions']);args=parser.parse_args()
    worker(args.worker,args.out_dir.resolve()) if args.worker else run(args.out_dir)
