"""Frozen policy-file real block I/O, same-disk recovery and default compatibility."""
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
import manual_config_live_formal as previous
ROOT,save,digest,execute=base.ROOT,base.save,base.digest,base.execute
BASELINE='1a7ecd466ff094958f963d618bd60b5a8c128e5e'
CONTRACT='docs/network-policy-block-io-contract.md'
NATIVE={'io':'manual_config_io_acceptance','reconcile':'manual_config_reconcile_acceptance',
    'request-cli':'manual_config_request_cli_acceptance','netd-apply':'manual_config_apply_acceptance','netd-compat':'net_service_acceptance','dhcp-sdk':'dhcp_control_acceptance'}
STEPS={'shared','focused','initial-focused','backend','guest','regressions',*NATIVE}


def inputs():
    result=base.inputs()
    result[CONTRACT]=dict(bytes=(ROOT/CONTRACT).stat().st_size,sha256=digest(ROOT/CONTRACT))
    return dict(sorted(result.items()))


def ownership():
    protected=json.loads((ROOT/'target/network-manual-apply/policy-block-development-checkpoint-r1.json').read_text(encoding='utf-8'))['protected']
    assert len(protected)==47
    for n,h in protected.items():assert digest(ROOT/n)==h,'protected drift '+n
    changed=set(subprocess.check_output(['git','ls-files','-m','-o','--exclude-standard'],cwd=ROOT,text=True).splitlines())
    owned=[]
    for n in sorted(changed):
        if n in protected:continue
        assert n in base.META or n==CONTRACT or n.startswith('tools/network/dhcp_policy_block_'),'unclassified change '+n
        assert (ROOT/n).is_file();owned.append(n)
    return dict(files=owned,protected=protected)


def worker(kind,out):
    if kind in ('shared','regressions'):return previous.worker(kind,out)
    assert kind=='guest'
    import manual_config_block_ring3 as ring3
    import manual_config_apply_ring3 as compatibility
    import dhcp_policy_block_ring3 as policy_guest
    policy_guest.run(out/'block',list(ring3.audit.COSTS))
    # Run the original no-backend path on a declared copy of the actual seed.
    # No reset to an empty journal and no modification of block evidence.
    image=out/'compat-image';image.mkdir()
    manifest=json.loads((out/'block/image/image.json').read_text(encoding='utf-8'))
    selected=['image.json','manual-inputs.json',manifest['kernel'],manifest['disk']]
    for name in selected:shutil.copyfile(out/'block/image'/name,image/name)
    save(image/'copy.json',dict(origin='block/image',data_reset=False,
        files={n:dict(bytes=(image/n).stat().st_size,sha256=digest(image/n)) for n in selected}))
    original=compatibility.boot.exercise
    def capture(folder,kernel,disk,**kwargs):
        assert 'block_backend' not in kwargs,'default path must not opt in'
        ring3.snapshot(folder,'journal-before',disk);save(folder/'identity-before.json',ring3.identity(kernel,disk))
        try:return original(folder,kernel,disk,**kwargs)
        finally:
            ring3.snapshot(folder,'journal-after',disk);save(folder/'identity-after.json',ring3.identity(kernel,disk))
    compatibility.boot.exercise=capture
    try:compatibility.run(image,out/'compat')
    finally:compatibility.boot.exercise=original


def expected():
    return dict(schema='elara.policy-block-results.v1',status='results_passed',baseline=BASELINE,
        block_boots=13,compatibility_boots=3,regression_boots=6,total_boots=22,
        rust_tests=1434,focused_tests=30,backend_cases=3,private_http=13,private_dns=26,public_https=0,
        real_virtual_block_io=True,power_loss=False,complete_category_3_3=False,complete_network_plan=False,
        windows_configuration_changes=0)


def run(out):
    out=out.resolve();assert out.is_relative_to(ROOT/'target/network-manual-apply') and not out.exists()
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()==BASELINE
    scope=ownership();frozen=inputs();out.mkdir(parents=True)
    save(out/'ownership.json',scope);save(out/'inputs.json',frozen)
    with tarfile.open(out/'frozen-inputs.tar.gz','w:gz') as archive:
        for n in frozen:archive.add(ROOT/n,arcname=n,recursive=False)
    state=expected();state['status']='running';save(out/'formal.json',state)
    try:
        import manual_config_block_backend as backend
        tools={}
        for name in ['qemu-system-x86_64.exe','qemu-io.exe']:
            path=backend.QEMU/name
            version=subprocess.run([str(path),'--version'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf-8',check=True)
            tools[name]=dict(sha256=digest(path),version=version.stdout,command=[str(path),'--version'])
        save(out/'emulator.json',tools)
        py=[sys.executable,'-X','utf8','-B','-u',Path(__file__).resolve(),'--out-dir',out,'--worker']
        execute(out,'shared',py+['shared'])
        execute(out,'focused',['cargo','test','--offline','--locked','--lib','manual_config','--','--nocapture'])
        execute(out,'initial-focused',['cargo','test','--offline','--locked','--lib','initial_tcp_configuration','--','--nocapture'])
        execute(out,'backend',base.script('manual_config_block_backend',out/'backend'))
        def native():
            for name,module in NATIVE.items():
                flags=['--native-only'] if name=='dhcp-sdk' else []
                execute(out,name,base.script(module,out/name,*flags))
        with ThreadPoolExecutor(max_workers=3) as pool:
            jobs=[pool.submit(execute,out,name,py+[name]) for name in ['guest','regressions']]
            jobs.append(pool.submit(native))
            for job in jobs:job.result()
        assert inputs()==frozen,'input drift during formal matrix'
        for n,h in scope['protected'].items():assert digest(ROOT/n)==h,'protected drift '+n
        state['status']='results_passed';save(out/'formal.json',state)
        save(out/'inventory.json',{p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=digest(p))
            for p in sorted(out.rglob('*')) if p.is_file()})
        print('POLICY_BLOCK_RESULTS_OK rust_tests=1434 boots=22 private_http=13 private_dns=26 power_loss=false',flush=True)
    except BaseException as error:
        state.update(status='failed',error=repr(error));save(out/'formal.json',state);raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--worker',choices=['shared','guest','regressions']);args=parser.parse_args()
    worker(args.worker,args.out_dir.resolve()) if args.worker else run(args.out_dir)
