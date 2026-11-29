"""Roundtrippable final evidence, with explicit unverified hardware delivery probes."""
from __future__ import annotations
import json
import re
import acceptance as a

def execute():
    source=a.snapshot();stages={}
    for name in ["policy","windows","kernel-build","baremetal","baremetal-sse","linux-build","linux","negative"]:
        item=json.loads((a.OUTPUT/(name+".json")).read_text(encoding="utf-8"))
        a.require(item["source"]==source,"stale acceptance: "+name)
        stages[name]=item
    windows=stages["windows"]["results"];linux=stages["linux"]["results"]
    a.require([r["test_names"] for r in windows]==[r["test_names"] for r in linux],"cross-platform test identities differ")
    a.require(stages["linux"]["base_unchanged"] and stages["linux"]["vm_exit"]==0 and len(stages["linux"]["boot_ids"])==1,"Linux lifecycle failed")
    a.require(len(stages["negative"]["results"])==29,"missing negative controls")
    a.require(stages["baremetal"]["context"]=="xsave-avx" and stages["baremetal-sse"]["context"]=="fxsave-sse","context fallback not executed")
    hardware=stages["baremetal"]["result"]["stdout"]
    unverified=re.findall(r"^UNVERIFIED mode=(\d+) reason=(\S+)",hardware,re.M)
    report={"schema":"elara.user-runtime.acceptance.v2","date":"2026-11-29","baseline":"fc19bf71c65461adac96a9209669f1aefeecc7d3","branch":"codex/user-runtime-complete","scope":"bounded_smp_x86_64_userspace_path_loading_eager_dynamic_tls_v2","source":source,
        "summary":{"policy_passed":stages["policy"]["result"]["passed"],"windows_passed":sum(r["passed"] for r in windows),"linux_passed":sum(r["passed"] for r in linux),"windows_host_regression_passed":sum(r["passed"]for r in stages["windows"]["host_regressions"]),"hardware_scenarios_each_cpu_mode":len(a.SCENARIOS),"negative_controls":29,"unverified_exception_delivery":[{"mode":int(m),"reason":why} for m,why in unverified]},
        "limits":["Elara int80 ABI, not Linux/POSIX compatibility; bounded 16 processes, 8 capabilities per process","Eager SysV RELA linker with at most four execute-authorized libraries; no PT_INTERP, GNU-only hash, symbol versions, IFUNC, constructors or lazy/dlopen linking","HostFiles uses real writable DataRoot/OpenFile; baremetal USTAR boot volume is read-only, not a writable general disk VFS","Interactive Ring3 shell supports help/echo/cat/run/exec/exit and bounded quoting; host shell remains a separate execution environment; no pipeline/redirection/job-control claim","x87/SSE/AVX enabled through explicit capability branch; AVX-512/other XCR0 components disabled","SSE arithmetic #XM and alignment #AC delivery were not verified on this TCG backend; probes excluded from passing gates","OOM stop/offcpu/CR3-ACK/retry orchestration has deterministic shared guards, not an end-to-end Ring3 physical-exhaustion hardware claim","Kernel traps are non-preemptible; no production WCET/latency certification; IPC/signals and general device drivers remain separate module work"],"stages":stages}
    path=a.ROOT/"docs/user-runtime-extensions-acceptance-2026-11-29.json"
    a.save(path,report)
    a.require(json.loads(path.read_text(encoding="utf-8"))==report,"final JSON roundtrip")
    print("USER_RUNTIME_REPORT_OK",json.dumps(report["summary"],ensure_ascii=False),"sha256="+a.digest(path),flush=True)
