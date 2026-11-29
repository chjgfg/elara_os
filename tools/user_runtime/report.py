"""Roundtrippable final evidence, with explicit unverified hardware delivery probes."""
from __future__ import annotations
import json
import re
import acceptance as a

def execute():
    source=a.snapshot();stages={}
    for name in ["policy","windows","kernel-build","baremetal","baremetal-sse","ata-delay","linux-build","linux","negative"]:
        item=json.loads((a.OUTPUT/(name+".json")).read_text(encoding="utf-8"))
        a.require(item["source"]==source,"stale acceptance: "+name)
        stages[name]=item
    windows=stages["windows"]["results"];linux=stages["linux"]["results"]
    a.require([r["test_names"] for r in windows]==[r["test_names"] for r in linux],"cross-platform test identities differ")
    a.require(stages["linux"]["base_unchanged"] and stages["linux"]["vm_exit"]==0 and len(stages["linux"]["boot_ids"])==1,"Linux lifecycle failed")
    negatives=stages["negative"]["results"]
    a.require(len(negatives)==40 and len({r["gate"] for r in negatives})==40,"missing negative controls")
    a.require(sum(r["kind"]=="policy" for r in negatives)==30 and sum(r["kind"]=="hardware" for r in negatives)==10,"negative control coverage differs")
    a.require(stages["baremetal"]["context"]=="xsave-avx" and stages["baremetal-sse"]["context"]=="fxsave-sse","context fallback not executed")
    hardware=stages["baremetal"]["result"]["stdout"]
    unverified=re.findall(r"^UNVERIFIED mode=(\d+) reason=(\S+)",hardware,re.M)
    boots=[]
    for name in ["baremetal","baremetal-sse"]:
        stage=stages[name]
        a.require(stage["boot_volume_unchanged"] and stage["scenarios"]==a.SCENARIOS,"boot archive or scenario mismatch")
        for run in ["result","reboot"]:
            item=stage[run];output=item["stdout"]
            a.require(item["exit_code"]==33 and "USER_ACCEPTANCE_OK" in output and not a.kernel_failed(output) and "ATA_ERROR" not in output,"incomplete hardware boot or ATA failure")
            a.require(re.findall(r"^PASS (\S+)",output,re.M)==a.SCENARIOS,"hardware scenario identities differ")
            a.require(sorted(re.findall(r"^UNVERIFIED mode=(\d+) reason=(\S+)",output,re.M))==sorted(unverified),"exception capability changed across boots")
            a.require("DATA_CREATED" in output if run=="result" else "DATA_RETAINED" in output and "DATA_CREATED" not in output,"persistence boot mismatch")
            oom=re.findall(r"^RING3_OOM victims=(\d+) survivors=(\d+) retries=(\d+) completed=(0x[0-9a-f]+) free=(\d+)",output,re.M)
            a.require(len(oom)==1 and tuple(map(int,oom[0][:3]))==(1,2,1) and int(oom[0][3],16)==7,"physical exhaustion stop/offcpu/retry not proven")
            a.require("20M" in item["command"] and item["command"][item["command"].index("-smp")+1]=="2","hardware scale differs")
            boots.append({"cpu_mode":stage["context"],"run":run,"oom":{"victims":1,"survivors":2,"retries":1,"completed_mask":7,"free_pages":int(oom[0][4])},"seconds":item["seconds"]})
    report={"schema":"elara.user-runtime.acceptance.v3","date":"2026-11-29","baseline":"037818ad197a6f6b9cfe1c6ffdeaaa857366694c","branch":"codex/user-runtime-finalize","scope":"bounded_smp_x86_64_userspace_interruptible_io_sdk_m1_threads_durable_data_ring3_oom_v3","source":source,
        "summary":{"policy_passed":stages["policy"]["result"]["passed"],"windows_passed":sum(r["passed"] for r in windows),"linux_passed":sum(r["passed"] for r in linux),"windows_host_regression_passed":sum(r["passed"]for r in stages["windows"]["host_regressions"]),"hardware_scenarios_each_boot":len(a.SCENARIOS),"independent_hardware_boots":len(boots),"hardware_boots":boots,"negative_controls":len(negatives),"unverified_exception_delivery":[{"mode":int(m),"reason":why} for m,why in unverified]},
        "limits":["Elara int80 ABI v3 has 28 calls; old numbers/layouts preserved; not Linux/POSIX compatibility; bounded 16 processes and 8 capabilities each","Eager SysV RELA linker with at most four execute-authorized libraries; no PT_INTERP, GNU-only hash, symbol versions, IFUNC, constructors or lazy/dlopen linking","SDK threads are cooperative M:1, main plus seven, private stacks/TLS/FPU and shared process budgets; blocking calls block the process; fork keeps only its caller","HostFiles reuses writable DataRoot/OpenFile; baremetal boot USTAR stays read-only; no-execute /data has eight flat files of 4096 bytes, two checksummed snapshots and quarantine after uncertain commits; not a general disk VFS","Interactive Ring3 shell supports help/echo/cat/put/append/run/exec/exit and bounded quoting; host shell remains separate; pipelines/redirection/job-control and generic IPC remain adjacent module work","Physical exhaustion proven with real Ring3 xorshift-filled pages, two CPUs/two NUMA nodes/20MiB, victim stop/offcpu/reclaim and fault retry; no 16-CPU scale claim","x87/SSE/AVX capability branches exercised; AVX-512/other XCR0 components disabled; actual #XM/#AC delivery remains unverified on this backend and excluded from passing gates","Kernel traps are non-preemptible; no production WCET/latency certification; signals and general device drivers remain separate module work"],"stages":stages}
    delay=stages["ata-delay"]
    a.require(delay["production_disk_unchanged"] and delay["positive"]["result"]["exit_code"]==33 and delay["control"]["result"]["exit_code"]==0 and delay["control"]["injection"].get("guest_assertion_observed"),"delayed flush control incomplete")
    a.require(all(delay[name]["injection"]["break_hit"] and delay[name]["injection"]["held_seconds"]>=6 for name in ["positive","control"]),"real flush not delayed")
    report["summary"]["ata_flush_delay_seconds"]=6
    report["summary"]["ata_flush_budget_negative_controls"]=1
    path=a.ROOT/"docs/user-runtime-completion-acceptance-2026-11-29.json"
    a.save(path,report)
    a.require(json.loads(path.read_text(encoding="utf-8"))==report,"final JSON roundtrip")
    print("USER_RUNTIME_REPORT_OK",json.dumps(report["summary"],ensure_ascii=False),"sha256="+a.digest(path),flush=True)
