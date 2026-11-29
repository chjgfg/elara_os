"""Roundtrippable final evidence, with explicit unverified hardware delivery probes."""
from __future__ import annotations
import json
import re
import acceptance as a

def execute():
    source=a.snapshot();stages={}
    for name in ["policy","windows","kernel-build","baremetal","linux-build","linux","negative"]:
        item=json.loads((a.OUTPUT/(name+".json")).read_text(encoding="utf-8"))
        a.require(item["source"]==source,"stale acceptance: "+name)
        stages[name]=item
    windows=stages["windows"]["results"];linux=stages["linux"]["results"]
    a.require([r["test_names"] for r in windows]==[r["test_names"] for r in linux],"cross-platform test identities differ")
    a.require(stages["linux"]["base_unchanged"] and stages["linux"]["vm_exit"]==0 and len(stages["linux"]["boot_ids"])==1,"Linux lifecycle failed")
    a.require(len(stages["negative"]["results"])==15,"missing negative controls")
    hardware=stages["baremetal"]["result"]["stdout"]
    unverified=re.findall(r"^UNVERIFIED mode=(\d+) reason=(\S+)",hardware,re.M)
    report={"schema":"elara.user-runtime.acceptance.v1","date":"2026-11-29","baseline":"fddb09c371de0ab61562860a76ba812006e2c1c8","branch":"codex/user-runtime","scope":"bounded_static_x86_64_bsp_userspace_v1","source":source,
        "summary":{"policy_passed":stages["policy"]["result"]["passed"],"windows_passed":sum(r["passed"] for r in windows),"linux_passed":sum(r["passed"] for r in linux),"hardware_scenarios":len(a.SCENARIOS),"negative_controls":15,"unverified_exception_delivery":[{"mode":int(m),"reason":why} for m,why in unverified]},
        "limits":["BSP userspace scheduling; APs serve memory TLB IPIs, not Ring3 tasks","No dynamic linking, fork/exec syscall, POSIX/Linux ABI or host-shell takeover","x87/SSE context only; OSXSAVE/AVX are not enabled","SSE arithmetic #XM and alignment #AC delivery were not verified on this TCG backend; probes excluded from passing gates","Read capability in fixture is an explicit boot byte stream; no claim of general kernel VFS/disk driver integration","Kernel traps are non-preemptible and mask PIT while shootdown wait may service IPIs; no production WCET/latency certification"],"stages":stages}
    path=a.ROOT/"docs/user-runtime-acceptance-2026-11-29.json"
    a.save(path,report)
    a.require(json.loads(path.read_text(encoding="utf-8"))==report,"final JSON roundtrip")
    print("USER_RUNTIME_REPORT_OK",json.dumps(report["summary"],ensure_ascii=False),"sha256="+a.digest(path),flush=True)
