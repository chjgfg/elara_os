"""Run unchanged host CLI guards against committed baseline and current source."""
import io
import os
import re
import subprocess
import tarfile
import hashlib
import sys
import isolation


def run(root,out,baseline,capture,snapshot,save,require,record):
    before=snapshot();folder=out/'compatibility'/baseline
    folder.mkdir(parents=True,exist_ok=True)
    archive=subprocess.run(['git','archive','--format=tar',baseline],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True).stdout
    record(dict(command=['git','archive','--format=tar',baseline],exit_code=0,stdout='archive bytes='+str(len(archive))+' sha256='+hashlib.sha256(archive).hexdigest(),source_sha256=before['sha256']))
    with tarfile.open(fileobj=io.BytesIO(archive))as tar:
        for item in tar:
            path=folder/item.name
            require(path.resolve().is_relative_to(folder.resolve()),'archive path')
            if item.isfile() and (item.name.startswith(('src/','tests/','.cargo/'))or item.name in ['Cargo.toml','Cargo.lock']):
                path.parent.mkdir(parents=True,exist_ok=True)
                data=tar.extractfile(item).read()
                if path.exists():require(path.read_bytes()==data,'baseline copy changed')
                else:path.write_bytes(data)
    # These are the original guards, including their original failing assertions.
    test_paths=['tests/fd_cli.rs','tests/execution_cli.rs','tests/task_runtime.rs']
    test_paths += [p.relative_to(folder).as_posix() for p in (folder/'tests/task_runtime').rglob('*.rs')]
    test_identity={}
    for name in test_paths:
        original=(folder/name).read_text(encoding='utf-8')
        require((root/name).read_text(encoding='utf-8')==original,'changed original CLI guard: '+name)
        test_identity[name]=hashlib.sha256(original.encode()).hexdigest()
    reports={}
    workspace = isolation.source_workspace(root, out, before, require)
    for label,cwd in [('baseline',folder),('current',workspace)]:
        target_dir = (out / 'compatibility-cargo') if label == 'baseline' else (out / 'workspace-cargo' / before['sha256'])
        target_dir.mkdir(parents=True, exist_ok=True)
        env=os.environ.copy();env['CARGO_TARGET_DIR']=str(target_dir)
        reports[label]=[]
        for suite in ['fd_cli','execution_cli','task_runtime']:
            result=capture(['cargo','test','--offline','--locked','--test',suite,'--','--test-threads=1','--nocapture'],env=env,cwd=cwd,expected=None)
            text=result['stdout'];require('test result:'in text and result['exit_code']in [0,101],'incomplete compatibility test')
            names=sorted(set(re.findall(r'^    (\S+)\s*$',text.split('failures:')[-1],re.M)))if result['exit_code']else[]
            reports[label].append(dict(suite=suite,result=result,failures=names))
            save(out/'compatibility.json',dict(source=before,baseline=baseline,reports=reports,status='running'))
    instabilities=[]
    flaky='proc_jobs_real_process_reports_stopped_worker_and_reaps_view'
    for a,b in zip(reports['baseline'],reports['current']):
        known=set()
        if a['suite']=='execution_cli' and set(a['failures']) != set(b['failures']):
            # Cancellation can race with the old empty-stderr assertion. Never
            # label it passing: require both outcomes on the committed baseline
            # and preserve every exact replay. Other differences still reject.
            exe = next((out / 'compatibility-cargo' / 'debug' / 'deps').glob('execution_cli-*.exe'), None)
            require(exe is not None, 'baseline execution_cli binary missing')
            probe_code = (
                'import concurrent.futures,json,subprocess,sys\n'
                'exe=sys.argv[1]; cwd=sys.argv[2]\n'
                'args=[exe,\'' + flaky + '\',\'--exact\',\'--test-threads=1\',\'--nocapture\']\n'
                'def run(i):\n'
                ' p=subprocess.run(args,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding=\'utf-8\',errors=\'replace\')\n'
                ' return i,p.returncode,p.stdout\n'
                'with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool: rows=list(pool.map(run,range(16)))\n'
                'for i,code,out_text in sorted(rows):\n'
                ' print(f\'FLAKE_ATTEMPT {i} EXIT {code}\',flush=True); print(out_text,end=\'\',flush=True); print(f\'FLAKE_ATTEMPT_END {i}\',flush=True)\n'
                'valid=all((code==0 and \'1 passed; 0 failed\' in text) or (code==101 and \'execution_cli.rs:680:\' in text and \'execution cancelled\' in text and \'0 passed; 1 failed\' in text) for _,code,text in rows)\n'
                'codes=sorted({code for _,code,_ in rows}); print(\'FLAKE_CODES \' + json.dumps(codes),flush=True)\n'
                'sys.exit(0 if valid and set(codes)=={0,101} else 2)\n'
            )
            env=os.environ.copy();env['CARGO_TARGET_DIR']=str(out/'compatibility-cargo')
            result=capture([sys.executable,'-X','utf8','-B','-c',probe_code,exe,folder],env=env,cwd=folder,expected=0)
            text=result['stdout'];require('FLAKE_CODES [0, 101]' in text,'baseline instability not reproduced; do not suppress a difference')
            require('execution_cli.rs:680:' in text and 'execution cancelled' in text and '0 passed; 1 failed' in text,'different baseline failure')
            require('1 passed; 0 failed' in text,'missing original assertion success')
            probes=[result]
            known.add(flaky)
            instabilities.append(dict(test=flaky,classification='BaselineIntermittentFailure',assertion='original execution_cli.rs:680 empty stderr after cancellation',parallel_replays=16,baseline_replays=probes))
        baseline_failures=set(a['failures'])-known
        current_failures=set(b['failures'])-known
        require(a['result']['exit_code']==(101 if a['failures'] else 0),'baseline test outcome mismatch: '+a['suite'])
        require(b['result']['exit_code']==(101 if b['failures'] else 0),'current test outcome mismatch: '+b['suite'])
        require(current_failures<=baseline_failures,'new host CLI regression: '+a['suite'])
    require(snapshot()==before,'source changed during compatibility')
    isolation.source_workspace(root, out, before, require)
    save(out/'compatibility.json',dict(source=before,baseline=baseline,reports=reports,original_guard_sha256=test_identity,instabilities=instabilities,status='no_new_failures_with_reproduced_baseline_instability' if instabilities else 'no_new_failures_baseline_failures_recorded'))
    print('SERVICE_COMPATIBILITY_NO_NEW_FAILURES; BASELINE_FAILURES_RECORDED',flush=True)
