"""One frozen CLI/file/netd/manual-IP increment; not all category 3.4.

Reuses existing native and guest gates. Does not mutate Git, Windows settings,
or historical receipts; every batch requires a fresh target directory.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
sys.dont_write_bytecode = True
import manual_config_foundation_acceptance as foundation
ROOT = foundation.ROOT
BASELINE = 'b1d4463d830585b9ec88ff5507fb60c697e18e0f'
CONTRACT = 'docs/network-manual-apply-contract.md'
save, digest, execute, script = foundation.save, foundation.digest, foundation.execute, foundation.script


def inputs():
    result = foundation.inputs()
    path = ROOT/CONTRACT
    result[CONTRACT] = dict(bytes=path.stat().st_size,sha256=digest(path))
    return dict(sorted(result.items()))


def ownership():
    changes = subprocess.check_output(['git','ls-files','-m','-o','--exclude-standard'],
        cwd=ROOT,text=True).splitlines()
    owned, protected = [], {'AGENTS.md':digest(ROOT/'AGENTS.md')}
    for name in sorted(set(changes)):
        path = ROOT/name
        if (name in foundation.EXCLUDE_FILES or name.startswith('docs/examples/shell-lab/')
                or '__pycache__' in path.parts):
            if path.is_file(): protected[name] = digest(path)
        elif (name in foundation.META or name in (CONTRACT,'tools/user_runtime/acceptance.py') or name.startswith((
                'src/network/engine/manual_config/',
                'src/network/tcp/channels/lifecycle/ipv4_retirement/manual_config/',
                'src/network_runtime/sockets/', 'src/user_runtime/apps/net_dhcp/',
                'src/user_runtime/apps/net_service/', 'src/user_runtime/sdk/net/manual_config/request/',
                'src/user_runtime/baremetal/external/','tools/network/'))):
            assert path.is_file(), 'review deleted input '+name
            owned.append(name)
        else: raise AssertionError('unclassified workspace change '+name)
    return dict(files=owned,protected=protected)


def worker(kind,out):
    if kind == 'shared':
        import tls_provider_acceptance as native
        files = json.loads((out/'ownership.json').read_text(encoding='utf-8'))['files']
        native.native(out/'native',expected_tests=1434,extra_rust=[n for n in files if n.endswith('.rs')])
        dependency = json.loads((out/'native/native.json').read_text(encoding='utf-8'))['dependency']
        shutil.copyfile(ROOT/dependency['path'],out/'native/smoltcp.rlib')
        assert digest(out/'native/smoltcp.rlib') == dependency['sha256'], 'immutable actual native dependency'
    elif kind == 'guest':
        import manual_config_apply_nss_ring3 as nss
        import manual_config_apply_public_ring3 as public
        import manual_config_apply_failures_ring3 as failures
        import manual_config_traffic_controls as traffic
        nss.run(out/'image',out/'nss')
        public.run(out/'image',out/'public')
        failures.run(out/'image',out/'nss/apply-replace/journal-after.bin',out/'failures')
        traffic.run(out/'nss/apply-replace',out/'traffic-controls')
    elif kind == 'regressions':
        import netd_supervision_acceptance as original
        original.regressions(out/'regressions')
    else: raise ValueError('known worker')


def matrix(out):
    py = [sys.executable,'-X','utf8','-B','-u',Path(__file__).resolve()]
    execute(out,'phase-controls',script('manual_config_phase_controls',out/'phase-controls'))
    execute(out,'shared',[*py,'--out-dir',out,'--worker','shared'])
    execute(out,'focused',['cargo','test','--offline','--locked','--lib','manual_config','--','--nocapture'])
    execute(out,'initial-focused',['cargo','test','--offline','--locked','--lib',
        'initial_tcp_configuration','--','--nocapture'])
    dependency = ['--dependency-receipt',out/'native/native.json']
    lanes = [
        [('initial-controls',script('manual_config_initial_tcp_controls',out/'initial-controls',*dependency)),
         ('clear-controls',script('manual_config_initial_tcp_controls',out/'clear-controls',*dependency,'--clear')),
         ('wire-controls',script('manual_config_wire_controls',out/'wire-controls'))],
        [('io',script('manual_config_io_acceptance',out/'io')),
         ('reconcile',script('manual_config_reconcile_acceptance',out/'reconcile')),
         ('request-cli',script('manual_config_request_cli_acceptance',out/'request-cli')),
         ('netd-apply',script('manual_config_apply_acceptance',out/'netd-apply')),
         ('cli-compat',script('manual_config_cli_controls',out/'cli-compat')),
         ('netd-read-compat',script('manual_config_netd_acceptance',out/'netd-read-compat')),
         ('netd-compat',script('net_service_acceptance',out/'netd-compat')),
         ('regressions',[*py,'--out-dir',out,'--worker','regressions'])],
        [('guest',[*py,'--out-dir',out,'--worker','guest'])]]
    def lane(steps): return [execute(out,name,command) for name,command in steps]
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(lane,steps) for steps in lanes]
        return [job.result() for job in jobs]


def run(out):
    out = out.resolve()
    assert out.is_relative_to(ROOT/'target') and not out.exists(), 'fresh target batch'
    head = subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    assert head == BASELINE, 'explicit increment baseline'
    out.mkdir(parents=True)
    scope = ownership(); save(out/'ownership.json',scope)
    frozen = inputs(); save(out/'inputs.json',frozen)
    with tarfile.open(out/'frozen-inputs.tar.gz','w:gz') as archive:
        for name in frozen: archive.add(ROOT/name,arcname=name,recursive=False)
    state = dict(schema='elara.manual-apply-results.v1',status='running',baseline=head,
        guest_boots=9,regression_boots=6,public_https=4,private_http=8,native_tests=1434,
        manual_apply_ring3=True,complete_category_3_4=False,complete_network_plan=False,
        windows_configuration_changes=0)
    save(out/'formal.json',state)
    try:
        state['lanes'] = matrix(out)
        assert inputs() == frozen, 'formal input drift'
        for name,value in scope['protected'].items():
            assert digest(ROOT/name) == value, 'protected input drift '+name
        state['status'] = 'results_passed'; save(out/'formal.json',state)
        census = {p.relative_to(out).as_posix():dict(bytes=p.stat().st_size,sha256=digest(p))
            for p in sorted(out.rglob('*')) if p.is_file()}
        save(out/'inventory.json',census)
        print('MANUAL_APPLY_RESULTS_OK rust_tests=1434 boots=15 public_https=4 complete_category_3_4=false',flush=True)
    except BaseException as error:
        state.update(status='failed',error=repr(error)); save(out/'formal.json',state); raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--worker',choices=['shared','guest','regressions'])
    args = parser.parse_args()
    worker(args.worker,args.out_dir.resolve()) if args.worker else run(args.out_dir)
