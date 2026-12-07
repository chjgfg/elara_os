"""Service/reused-runtime checks on native Linux inside an isolated VM."""
import importlib.util
import sys
import json
import subprocess

def run(root,out,tools,a,capture,snapshot):
    sys.modules['acceptance']=a.base
    spec=importlib.util.spec_from_file_location('service_linux',root/'tools/memory/linux.py')
    checks=importlib.util.module_from_spec(spec);spec.loader.exec_module(checks)
    checks.OUTPUT=out;checks.snapshot=snapshot;checks.capture=capture
    def guest_test(args, **kw):
        command = list(args)
        command[-1] = command[-1].replace('./target/debug/elara_os ', 'env RUST_MIN_STACK=16777216 ./target/debug/elara_os ')
        return a.test(command, **kw)
    checks.test=guest_test
    original=checks.platform
    def platform():
        kit=original();kit.TOOLS=out/'platform';kit.TOOLS.mkdir(parents=True,exist_ok=True)
        kit.ZIG=tools/'zig-x86_64-windows-0.14.1/zig.exe'
        kit.QEMU=tools/'qemu-20260811';kit.BASE=tools/'ubuntu-24.04-minimal-cloudimg-amd64.img'
        kit.DEBUG=out/'cargo'/kit.TARGET/'debug'
        sys.path.insert(0,str(tools/'python'))
        def record_run(args,*,env=None,timeout=None,check=True):
            result=capture(args,env=env,timeout=timeout or 1800,expected=0 if check else None)
            return subprocess.CompletedProcess(args,result['exit_code'],result['stdout'])
        kit.run=record_run
        return kit
    checks.platform=platform
    before=snapshot();kit=platform()
    # cmd.exe's 8191-character limit truncates smoltcp's feature list. A native
    # transparent wrapper preserves every argument and only maps guest fixtures.
    wrapper=out/'platform/rustc-wrapper.exe'
    capture(['rustc','--edition','2021','-D','warnings',root/'tools/service_manager/rustc_wrapper.rs','-o',wrapper])
    original_env=kit.cross_env
    def cross_env(*,guest_paths=True):
        env=original_env(guest_paths=False)
        if guest_paths:
            env['RUSTC_WRAPPER']=str(wrapper)
            env['ELARA_GUEST_MANIFEST']=kit.GUEST
        return env
    kit.cross_env=cross_env
    def execution_platform():
        fresh=platform()
        fresh.cross_env=cross_env
        return fresh
    checks.platform=execution_platform
    clippy=capture(['cargo','clippy','--offline','--locked','--target',kit.TARGET,'--all-targets','--','-D','warnings'],env=kit.cross_env(guest_paths=False))
    build=capture(['cargo','test','--offline','--locked','--target',kit.TARGET,'--lib','--no-run','--message-format=json-render-diagnostics'],env=kit.cross_env())
    artifacts={}
    for line in build['stdout'].splitlines():
        try:item=json.loads(line)
        except json.JSONDecodeError:continue
        if item.get('reason')=='compiler-artifact' and item.get('executable') and item['target']['name']=='elara_os':
            path=__import__('pathlib').Path(item['executable'])
            artifacts['elara_os']=dict(path=path.relative_to(root).as_posix(),sha256=a.digest(path),bytes=path.stat().st_size)
    a.require(set(artifacts)=={'elara_os'} and before==snapshot(),'Linux build source/artifact mismatch')
    a.save(out/'linux-build.json',dict(source=before,clippy=clippy,build=build,artifacts=artifacts))
    checks.execute(filters=('service_manager::','user_runtime::','memory::','task_runtime::','network::','network_runtime::'))
