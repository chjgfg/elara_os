"""Join matching frozen receipts into the single formal, roundtrippable record."""
from __future__ import annotations
import datetime
import json
import subprocess
from acceptance import ROOT,OUTPUT,snapshot,save,require,SCENARIOS

def execute():
    source=snapshot()
    phases={name:json.loads((OUTPUT/(name+".json")).read_text(encoding="utf-8")) for name in ["policy","windows","linux-build","linux","kernel-build","baremetal","negative"]}
    for name,phase in phases.items():
        require(phase["source"]==source,"mismatched source: "+name)
    windows=phases["windows"]
    linux=phases["linux"]
    require(windows["status"]==linux["status"]=="passed","native regression not passed")
    identities=lambda phase:[n for r in phase["results"] for n in r["test_names"]]
    names=identities(windows)
    require(names==identities(linux) and len(names)==len(set(names)),"native test identities differ or repeat")
    require(linux["vm_exit"]==0 and linux["base_unchanged"] and len(linux["boot_ids"])==1,"Linux lifecycle incomplete")
    require(phases["baremetal"]["scenarios"]==SCENARIOS,"missing hardware scenarios")
    negative=phases["negative"]["results"]
    require(len(negative)==15 and len({r["gate"]for r in negative})==15 and all(r["compiled"] for r in negative),"missing compiled negative gates")
    policy=phases["policy"]["result"]["test_names"]
    pure_memory=[n for n in policy if n.startswith("memory::")]
    native_memory=[n for n in names if n.startswith("memory::")]
    require(set(pure_memory).issubset(native_memory),"root crate did not run pure memory guards")
    for entry in source["files"]:
        entry["git_blob_oid"]=subprocess.check_output(["git","hash-object",entry["path"]],cwd=ROOT,text=True).strip()
    report={"schema":"elara-memory-acceptance-v1","status":"passed","recorded_at":datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).isoformat(),
            "baseline":"0130f73ccfc5c1406611f640d8bbec623e872745","source":source,
            "scope":{"kernel":"single-CPU x86-64; actual CR3/PF/WP/NX/Ring3/TLB and heap; 32-MiB managed window; 2-MiB per-space hardware virtual window",
                     "host":"explicit OpenFile capability-backed mapping API; default Shell still uses host memory",
                     "excluded":["SMP/TLB broadcast","NUMA/hotplug","disk swap/hibernation","huge-page allocation","transparent host mmap","ELF loader/syscall ABI"]},
            "summary":{"pure_memory_tests":len(pure_memory),"shared_scheduler_tests":len(policy)-len(pure_memory),"native_memory_tests_per_platform":len(native_memory),"native_regression_per_platform":len(names),"hardware_scenarios":len(SCENARIOS),"negative_gates":len(negative)},
            "evidence":phases}
    formal=ROOT/"docs/memory-management-acceptance-2026-11-29.json"
    save(formal,report)
    imported=json.loads(formal.read_text(encoding="utf-8"))
    require(imported==report and snapshot()["sha256"]==source["sha256"],"formal record or source roundtrip failed")
    print("MEMORY_FORMAL_ACCEPTANCE_OK",json.dumps(report["summary"]),"files",source["count"],"sha256",source["sha256"],flush=True)

if __name__=="__main__":
    execute()
