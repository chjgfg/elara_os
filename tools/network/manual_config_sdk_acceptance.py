"""Development-only native and freestanding checks for the actual op15 C SDK."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
from manual_config_service_acceptance import ROOT, execute


def native_source():
    header = (ROOT / "src/user_runtime/sdk/elara.h").read_text(encoding="utf-8")
    for old,new in [("typedef unsigned long el_u64;","typedef unsigned long long el_u64;"),
                    ("typedef long el_i64;","typedef long long el_i64;")]:
        if header.count(old)!=1: raise AssertionError("original LP64 ABI")
        header=header.replace(old,new,1)
    begin=header.index("static inline el_i64 el_call(")
    end=header.index("\n}",begin)+2
    header=(header[:begin]+"static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n"
            +"static inline el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){return mock_call(n,a,b,c);}"
            +header[end:])
    header=header.replace("static inline ","static inline __attribute__((unused)) ")
    folder=ROOT/"src/user_runtime/sdk/net/manual_config"
    declaration=(folder/"manual_config.h").read_text(encoding="utf-8")
    implementation=(folder/"mod.c").read_text(encoding="utf-8")
    if declaration.count('#include "../../elara.h"')!=1 or implementation.count('#include "manual_config.h"')!=1:
        raise AssertionError("actual SDK includes")
    return "\n".join([header,declaration.replace('#include "../../elara.h"',"",1),
        implementation.replace('#include "manual_config.h"',"",1),(folder/"native_tests.c").read_text(encoding="utf-8")])


def run(out):
    out=out.resolve()
    if not out.is_relative_to(ROOT/"target") or out.exists(): raise ValueError("new SDK evidence directory under target")
    zig=ROOT/"target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"
    if not zig.is_file(): raise FileNotFoundError(zig)
    encoded=native_source().encode("utf-8")
    out.mkdir(parents=True)
    (out/"native-source.c").write_bytes(encoded)
    binary=out/"sdk.exe"
    compiled=execute([zig,"cc","-std=c11","-Wall","-Wextra","-Werror","-O1","-x","c","-","-o",binary],encoded)
    if compiled["exit_code"]: raise AssertionError("strict native SDK compilation")
    tested=execute([binary])
    match=re.search(r"MANUAL_CONFIG_SDK_NATIVE_OK checks=(\d+) calls=(\d+)",tested["stdout"])
    if tested["exit_code"] or not match: raise AssertionError("all actual SDK assertions")
    sdk=ROOT/"src/user_runtime/sdk"
    elf=out/"manual-config-probe.elf"
    probe=('#include "manual_config.h"\nint el_main(el_u64 argc,char **argv,char **env){'
           '(void)argc;(void)argv;(void)env;el_manual_status out;return (int)el_manual_control(0,0,&out); }\n').encode("utf-8")
    flags=[zig,"cc","-target","x86_64-linux-musl","-nostdlib","-ffreestanding",
           "-fno-stack-protector","-fno-unwind-tables","-fno-asynchronous-unwind-tables",
           "-mno-red-zone","-Oz","-g0","-Werror","-Wall","-Wextra","-fPIC",
           "-ffunction-sections","-fdata-sections","-fvisibility=hidden","-shared",
           "-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096,--no-undefined"]
    freestanding=execute([*flags,sdk/"start.S",sdk/"runtime.c",sdk/"threads.c",sdk/"thread.S",
        sdk/"net/manual_config/mod.c","-I",sdk/"net/manual_config","-x","c","-","-o",elf],probe)
    if freestanding["exit_code"] or elf.read_bytes()[:5]!=bytes([127,69,76,70,2]):
        raise AssertionError("linked real freestanding ELF without unresolved symbols")
    value=dict(schema="elara.manual-config-sdk-development.v1",formal_acceptance=False,
        native_compile=compiled,native_test=tested,checks=int(match[1]),calls=int(match[2]),
        native_source_sha256=hashlib.sha256(encoded).hexdigest(),
        native_binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
        freestanding=freestanding,elf=dict(bytes=elf.stat().st_size,sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),executed=False),
        windows_configuration_changes=0)
    receipt=out/"sdk.json"
    receipt.write_text(json.dumps(value,indent=2),encoding="utf-8")
    if json.loads(receipt.read_text(encoding="utf-8"))!=value: raise AssertionError("SDK JSON roundtrip")
    print("MANUAL_CONFIG_SDK_DEVELOPMENT_OK checks="+str(value["checks"])+" calls="+str(value["calls"])+" freestanding=true ring3=false",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir",type=Path,required=True)
    run(parser.parse_args().out_dir)
