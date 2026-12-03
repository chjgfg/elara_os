"""Applied DHCP DNS to caller-owned UDP/A resolver. No host networking.

Actual SDK/codecs/adapter run against one raw-syscall model. No Ring3/NIC/NSS
claim. Products stay in target; mutation source exists only in memory.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("dns_query_acceptance", ROOT / "tools/network/dns_query_acceptance.py")
query = importlib.util.module_from_spec(spec)
spec.loader.exec_module(query)
base = query.base
require, run = base.require, base.run
ADAPTER = ROOT / "src/user_runtime/sdk/net/dns_config/resolver"
CONTROL_NAMES = ["open-exact", "send-exact", "result-exact", "ticket-exact",
                 "query-errno", "transport-errno", "close-error", "double-error",
                 "late-close", "late-receive", "again-exact", "retransmit-exact",
                 "explicit-slot", "absent-slot", "post-close-exact", "close-order", "nonready-classification"]


def hashes():
    result = query.hashes()
    result[Path(__file__).relative_to(ROOT).as_posix()] = digest(Path(__file__))
    path = ROOT / "src/script/contract/shell-exports.ld"
    result[path.relative_to(ROOT).as_posix()] = digest(path)
    return dict(sorted(result.items()))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def included(path, includes):
    source = path.read_text(encoding="utf-8")
    for include in includes:
        require(source.count(include) == 1, "actual include " + str(path))
        source = source.replace(include, "", 1)
    return source


def native_source(legacy=False, changed=None):
    old_tests = (ROOT / "src/user_runtime/sdk/net/dns_config/native_tests.c").read_text(encoding="utf-8")
    source = query.native_source()
    require(source.count(old_tests) == 1, "actual SDK model header")
    source = source.replace(old_tests, "", 1)
    runtime = (ROOT / "src/user_runtime/sdk/runtime.c").read_text(encoding="utf-8")
    begin = runtime.index("void *el_memcpy(")
    # The native TU uses the exact el_mem* bodies. Compiler aliases belong to
    # the freestanding runtime TU; importing them here would replace host libc.
    end = runtime.index('#include "compiler_memory/mod.h"', begin)
    require(runtime.count('#include "compiler_memory/mod.h"') == 1,
            "original freestanding compiler-memory binding")
    source += runtime[begin:end]
    source += included(ROOT / "src/user_runtime/sdk/net/net.h", ['#include "../elara.h"'])
    source += included(ROOT / "src/user_runtime/sdk/net/dns/mod.c", ['#include "../net.h"'])
    source += included(ROOT / "src/user_runtime/sdk/net/dns_config/dns_binding.h", ['#include "dns_config.h"'])
    source += included(ROOT / "src/user_runtime/sdk/net/dns_config/binding.c", ['#include "dns_binding.h"'])
    if legacy:
        for path in ["http/mod.c", "client/mod.c", "tests.c"]:
            include = '#include "net.h"' if path == "tests.c" else '#include "../net.h"'
            part = included(ROOT / "src/user_runtime/sdk/net" / path, [include])
            # Preserve independent production TU-local symbol namespaces.
            source += "\n#define lower http_lower\n" + part + "\n#undef lower\n" if path == "http/mod.c" else part
    else:
        source += included(ADAPTER / "resolver.h", ['#include "../dns_binding.h"', '#include "../../net.h"'])
        source += changed if changed is not None else included(ADAPTER / "mod.c", ['#include "resolver.h"'])
        source += (ADAPTER / "native_tests.c").read_text(encoding="utf-8")
    return source


def binding_source():
    header = (ROOT / "src/user_runtime/sdk/elara.h").read_text(encoding="utf-8")
    for old, new in [("typedef unsigned long el_u64;", "typedef unsigned long long el_u64;"),
                     ("typedef long el_i64;", "typedef long long el_i64;")]:
        require(header.count(old) == 1, "actual LP64 ABI")
        header = header.replace(old, new, 1)
    begin = header.index("static inline el_i64 el_call(")
    end = header.index("\n}", begin) + 2
    header = (header[:begin] + "static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n"
              + "static inline el_i64 el_call(el_u64 n,el_u64 a,el_u64 b,el_u64 c){return mock_call(n,a,b,c); }"
              + header[end:])
    header = header.replace("static inline ", "static inline __attribute__((unused)) ")
    parts = [header]
    for relative, include in [
        ("src/user_runtime/sdk/net/dns_config/dns_config.h", '#include "../../elara.h"'),
        ("src/user_runtime/sdk/net/dns_config/mod.c", '#include "dns_config.h"'),
        ("src/user_runtime/sdk/net/dns_config/dns_binding.h", '#include "dns_config.h"'),
        ("src/user_runtime/sdk/net/dns_config/binding.c", '#include "dns_binding.h"'),
    ]:
        parts.append(included(ROOT / relative, [include]))
    parts.append((ROOT / "src/user_runtime/sdk/net/dns_config/binding_native_tests.c").read_text(encoding="utf-8"))
    return "\n".join(parts)


def elf_report(path):
    data = path.read_bytes()
    require(data[:7] == b"\x7fELF\x02\x01\x01" and len(data) <= 16 * 1024, "original ELF64 LE 16KiB limit")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    require(header[1:3] == (3, 62), "x86_64 ET_DYN")
    entry, offset, stride, count = header[4], header[5], header[9], header[10]
    executable = False
    for index in range(count):
        kind, flags, at, address, _, size, memory, _ = struct.unpack_from("<IIQQQQQQ", data, offset + index * stride)
        require(kind != 3, "no host PT_INTERP")
        require(at + size <= len(data) and size <= memory, "bounded original ELF segments")
        if kind == 1:
            require(flags & 3 != 3, "original W^X")
            executable |= bool(flags & 1 and address <= entry < address + memory)
        if kind == 2:
            require(all(struct.unpack_from("<qQ", data, p)[0] != 1 for p in range(at, at + size, 16)), "no DT_NEEDED")
    require(executable, "entry in executable PT_LOAD")
    sections, section_stride, section_count = header[6], header[11], header[12]
    undefined, exports = [], []
    for index in range(section_count):
        values = struct.unpack_from("<IIQQQQIIQQ", data, sections + index * section_stride)
        if values[1] not in {2, 11}:
            continue
        for at in range(values[4], values[4] + values[5], values[9]):
            symbol = struct.unpack_from("<IBBHQQ", data, at)
            if symbol[0] and symbol[3] == 0:
                undefined.append(at)
            elif values[1] == 11 and symbol[0]:
                strings = struct.unpack_from("<IIQQQQIIQQ", data, sections + values[6] * section_stride)
                exports.append(data[strings[4] + symbol[0]:].split(b"\0", 1)[0].decode("ascii"))
    require(not undefined, "no undefined external symbols")
    require(exports == ["_start"], "only the original entry is exported")
    return {"bytes": len(data), "sha256": digest(path), "executed": False, "w_x": True, "undefined": undefined, "exports": exports}


def verify(receipt):
    evidence = json.loads(receipt.read_text(encoding="utf-8"))
    require(evidence["sources"] == hashes(), "exact current source closure")
    require(evidence["scope"] == "native_development_passed" and evidence["fresh_boots"] == 0, "explicit development evidence")
    require(evidence["host_network_operations"] == 0 and evidence["public_dns_connections"] == 0, "no host or public network evidence")
    compiler = Path(evidence["compiler"]["path"])
    require(compiler.is_file() and digest(compiler) == evidence["compiler"]["sha256"], "actual compiler hash")
    expected_artifacts = {name + ".exe" for name in ["native", "sdk", "binding-sdk", "binding-runtime", "legacy", *CONTROL_NAMES]} | {"dhcp-dns-lookup.elf"}
    require(set(evidence["artifacts"]) == expected_artifacts, "complete actual artifact set")
    for relative, sha in evidence["artifacts"].items():
        path = (receipt.parent / relative).resolve()
        require(path.is_relative_to(receipt.parent.resolve()) and path.is_file() and digest(path) == sha, "actual artifact hash " + relative)
    require(all(evidence[k]["exit"] == 0 for k in ["compiler_version", "native_build", "native", "sdk_build", "sdk", "binding_sdk_build", "binding_sdk", "binding_runtime_build", "binding_runtime", "binding_no_std", "legacy_build", "legacy", "freestanding_build"]), "positive command exits")
    require(evidence["native"]["output"] == "DHCP_DNS_LOOKUP_NATIVE_OK scenarios=58 checks=1076 transport=modeled_only\n", "actual complete bound adapter assertions")
    require(evidence["binding_sdk"]["output"] == "DNS_BINDING_NATIVE_OK checks=67 calls=5\n", "actual op10/op11 SDK assertions")
    require("6 passed; 0 failed" in evidence["binding_runtime"]["output"], "all six real Service and Runtime op10/op11 regressions")
    require(evidence["sdk"]["output"] == "DNS_CONFIG_NATIVE_OK checks=356 calls=21\n", "original SDK assertions")
    require("NET_NATIVE_TESTS_OK groups=5 hostile_cases=8192" in evidence["legacy"]["output"], "original explicit-server assertions")
    require([c["name"] for c in evidence["controls"]] == CONTROL_NAMES and all(c["build"]["exit"] == 0 and c["failed"]["exit"] == 1 and c["failed"]["output"] == "DHCP_DNS_LOOKUP_FAIL " + c["assertion"] + "\n" for c in evidence["controls"]), "compiled designated necessity failures")
    require(elf_report(receipt.parent / "dhcp-dns-lookup.elf") == evidence["elf"], "ELF round trip")
    print("DHCP_DNS_LOOKUP_RECEIPT_VERIFIED sources=" + str(len(evidence["sources"])) + " controls=" + str(len(evidence["controls"])), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--verify-receipt", type=Path)
    parser.add_argument("--zig", type=Path, default=Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe"))
    parser.add_argument("--cargo-target-dir", type=Path, default=Path("target/network-dhcp"))
    parser.add_argument("--smoltcp-rlib", type=Path)
    parser.add_argument("--quick", action="store_true", help="development only, no receipt or necessity controls")
    args = parser.parse_args()
    if args.verify_receipt:
        verify(args.verify_receipt.resolve())
        return
    require(args.out_dir is not None, "explicit fresh output directory")
    out = (ROOT / args.out_dir).resolve()
    require(out.is_relative_to((ROOT / "target").resolve()) and not out.exists(), "fresh products only in target")
    require(args.zig.is_file(), "existing explicit compiler")
    out.mkdir(parents=True)
    os.environ["ZIG_GLOBAL_CACHE_DIR"] = str(out / "zig-global-cache")
    os.environ["ZIG_LOCAL_CACHE_DIR"] = str(out / "zig-local-cache")
    base.OUT = out
    before = hashes()
    evidence = {"scope": "native_development_passed", "fresh_boots": 0, "host_network_operations": 0, "public_dns_connections": 0,
                "interface_binding": "op10 atomically binds independently authorized query/UDP InterfaceId and applied publication; real Service/Runtime tests below; this runner has no guest evidence"}
    evidence["compiler"] = {"path": str(args.zig.resolve()), "sha256": digest(args.zig)}
    evidence["compiler_version"] = run([args.zig, "version"])
    cflags = [args.zig, "cc", "-x", "c", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror"]
    for name, source in [("native", native_source()), ("sdk", query.native_source()), ("legacy", native_source(legacy=True))]:
        executable = out / (name + ".exe")
        evidence[name + "_build"] = run([*cflags, "-", "-o", executable], source=source)
        evidence[name] = run([executable])
    require("DHCP_DNS_LOOKUP_NATIVE_OK" in evidence["native"]["output"], "actual adapter assertions")
    require("DNS_CONFIG_NATIVE_OK checks=356 calls=21" in evidence["sdk"]["output"], "original SDK regression")
    require("NET_NATIVE_TESTS_OK groups=5 hostile_cases=8192" in evidence["legacy"]["output"], "original explicit-server regression")
    binding_sdk = out / "binding-sdk.exe"
    evidence["binding_sdk_build"] = run([*cflags, "-", "-o", binding_sdk], source=binding_source())
    evidence["binding_sdk"] = run([binding_sdk])
    require("DNS_BINDING_NATIVE_OK" in evidence["binding_sdk"]["output"], "actual op10/op11 SDK checks")
    evidence["dependency"], external = base.protocol_dependency(args.cargo_target_dir, args.smoltcp_rlib)
    rust_flags = ["--edition=2021", "-D", "warnings", *external]
    rust_test = out / "binding-runtime.exe"
    evidence["binding_runtime_build"] = run(["rustc", *rust_flags, "--test", "-", "-o", rust_test], source=base.harness())
    evidence["binding_runtime"] = run([rust_test, "network_runtime::sockets::dns_query::tests::dns_bound", "--test-threads=1", "--nocapture"])
    require("6 passed; 0 failed" in evidence["binding_runtime"]["output"], "six actual Service and Runtime binding tests")
    evidence["binding_no_std"] = run(["rustc", *rust_flags, "--crate-type", "lib", "-", "-o", out / "binding-runtime.rlib"], source=base.harness())
    sdk = ROOT / "src/user_runtime/sdk"
    elf_flags = [args.zig, "cc", "-target", "x86_64-linux-musl", "-nostdlib", "-ffreestanding",
                 "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
                 "-mno-red-zone", "-Oz", "-g0", "-Werror", "-Wall", "-Wextra", "-fPIC",
                 "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden", "-shared",
                 "-Wl,-e,_start,--no-undefined,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096",
                 "-Wl,--version-script=" + str(ROOT / "src/script/contract/shell-exports.ld")]
    probe = '#include "resolver.h"\nint el_main(el_u64 argc,char **argv,char **env){(void)argc;(void)argv;(void)env;el_dns_lookup_request q={1,0,7,3,"www.baidu.com",53000,el_ticks()+100,10};el_dns_lookup_result r=el_dns_lookup_applied(&q);return r.kind==EL_DNS_LOOKUP_ADDRESS?0:1;}\n'
    evidence["freestanding_build"] = run([*elf_flags, sdk / "start.S", sdk / "runtime.c", sdk / "threads.c", sdk / "thread.S", sdk / "net/dns/mod.c", sdk / "net/dns_config/mod.c", sdk / "net/dns_config/binding.c", ADAPTER / "mod.c", "-I", ADAPTER, "-I", sdk / "net/dns_config", "-x", "c", "-", "-o", out / "dhcp-dns-lookup.elf"], source=probe)
    evidence["elf"] = elf_report(out / "dhcp-dns-lookup.elf")
    if args.quick:
        print("DHCP_DNS_LOOKUP_DEVELOPMENT_OK no_receipt=1", flush=True)
        return
    source = included(ADAPTER / "mod.c", ['#include "resolver.h"'])
    controls = [
        ("open-exact", 'if(!exact(&w,EL_DNS_STAGE_BEFORE_OPEN))', 'if(0&&!exact(&w,EL_DNS_STAGE_BEFORE_OPEN))', "open-exact", "changed publication must terminate at designated Exact gate"),
        ("send-exact", 'if(!exact(&w,EL_DNS_STAGE_BEFORE_SEND))', 'if(0&&!exact(&w,EL_DNS_STAGE_BEFORE_SEND))', "send-exact", "changed publication must terminate at designated Exact gate"),
        ("result-exact", 'if(!exact(&w,EL_DNS_STAGE_BEFORE_RESULT))', 'if(0&&!exact(&w,EL_DNS_STAGE_BEFORE_RESULT))', "result-exact", "changed publication must terminate at designated Exact gate"),
        ("ticket-exact",
         ['configuration(w,&w->result.identity,stage,&snapshot)', 'for(unsigned i=0;i<4;i++)if(el_dns_binding_word(binding.bytes,24+i*8)!=w->result.identity.words[i]){', 'configuration(&w,&w.result.identity,EL_DNS_STAGE_AFTER_CLOSE,&snapshot)'],
         ['configuration(w,0,stage,&snapshot)', 'for(unsigned i=4;i<4;i++)if(el_dns_binding_word(binding.bytes,24+i*8)!=w->result.identity.words[i]){', 'configuration(&w,0,EL_DNS_STAGE_AFTER_CLOSE,&snapshot)'],
         "identities", "every original ticket component gates address delivery"),
        ("query-errno", 'w->result.kind=EL_DNS_LOOKUP_CONFIG_ERROR;\n        w->result.error=code;', 'w->result.kind=EL_DNS_LOOKUP_CONFIG_ERROR;\n        w->result.error=-EL_INVALID;', "config-error", "original query errno must survive"),
        ("transport-errno", 'w->result.error=raw<0?raw:-EL_INVALID;', 'w->result.error=-EL_INVALID;', "open-denied", "readable config grants no UDP authority"),
        ("close-error", 'if(w->result.close_return)', 'if(0&&w->result.close_return)', "close-error", "close failure must block address delivery"),
        ("double-error", 'w->result.cause=w->result.kind;', 'w->result.cause=EL_DNS_LOOKUP_INVALID;', "double-error", "primary errno and close failure both survive"),
        ("late-close", 'if(now>=w->request.deadline_ticks)', 'if(now>w->request.deadline_ticks)', "late-close", "late close must not deliver an address"),
        ("late-receive", 'if(now>=w->request.deadline_ticks)', 'if(now>w->request.deadline_ticks)', "late-result", "late receive must not deliver an address"),
        ("again-exact", 'if(!exact(&w,EL_DNS_STAGE_BEFORE_SEND))', 'if(!w.result.sends&&!exact(&w,EL_DNS_STAGE_BEFORE_SEND))', "again-exact", "AGAIN retry must revalidate before second send"),
        ("retransmit-exact", 'if(!exact(&w,EL_DNS_STAGE_BEFORE_SEND))', 'if(!w.result.sends&&!exact(&w,EL_DNS_STAGE_BEFORE_SEND))', "retransmit-exact", "timed retransmit must revalidate before second datagram"),
        ("explicit-slot", 'snapshot.bytes+80+request->dns_slot*4', 'snapshot.bytes+80', "success", "explicit second slot uses its network-order IPv4"),
        ("absent-slot", 'if(!(snapshot.bytes[93]&(1U<<request->dns_slot)))', 'if(0&&!(snapshot.bytes[93]&(1U<<request->dns_slot)))', "success", "only ready applied DNS enters bound UDP open"),
        ("post-close-exact", 'if(!configuration(&w,&w.result.identity,EL_DNS_STAGE_AFTER_CLOSE,&snapshot))', 'if(0&&!configuration(&w,&w.result.identity,EL_DNS_STAGE_AFTER_CLOSE,&snapshot))', "change-during-close", "post-close Exact must gate delivery"),
        ("close-order", 'if(!exact(&w,EL_DNS_STAGE_BEFORE_RESULT))', 'finished(&w,fd);if(!exact(&w,EL_DNS_STAGE_BEFORE_RESULT))', "success", "closed binding handle is never queried"),
        # Remove the adapter admission path to verify its public status mapping.
        # The SDK's fixed-layout validator remains an independent syscall barrier.
        ("nonready-classification",
         ['if(!configuration(&w,0,EL_DNS_STAGE_INITIAL,&snapshot))', 'if(!(snapshot.bytes[93]&(1U<<request->dns_slot)))', 'if(!el_dns_config_identity(&snapshot,&w.result.identity))', 'if(!exact(&w,EL_DNS_STAGE_BEFORE_OPEN))'],
         ['if(!configuration(&w,0,EL_DNS_STAGE_INITIAL,&snapshot)&&0)', 'if(0&&!(snapshot.bytes[93]&(1U<<request->dns_slot)))', 'if(0&&!el_dns_config_identity(&snapshot,&w.result.identity))', 'if(0&&!exact(&w,EL_DNS_STAGE_BEFORE_OPEN))'],
         "not-ready", "non-ready config maps to its exact lookup status"),
    ]
    evidence["controls"] = []
    for name, old, new, scenario, assertion in controls:
        changed = source
        for before_gate, after_gate in zip(old if isinstance(old, list) else [old], new if isinstance(new, list) else [new]):
            require(changed.count(before_gate) == 1, "exact production gate " + name)
            changed = changed.replace(before_gate, after_gate, 1)
        executable = out / (name + ".exe")
        build = run([*cflags, "-", "-o", executable], source=native_source(changed=changed))
        failed = run([executable, scenario], expected=1)
        require("DHCP_DNS_LOOKUP_FAIL " + assertion in failed["output"], "designated business assertion " + name)
        evidence["controls"].append({"name": name, "assertion": assertion, "build": build, "failed": failed})
    require(hashes() == before, "no source drift")
    evidence["sources"] = before
    evidence["artifacts"] = {p.name: digest(p) for p in sorted(out.iterdir()) if p.suffix in {".exe", ".elf"}}
    receipt = out / "dhcp-dns-lookup.json"
    with receipt.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(evidence, stream, ensure_ascii=False, indent=2)
        stream.write("\n");stream.flush();os.fsync(stream.fileno())
    require(json.loads(receipt.read_text(encoding="utf-8")) == evidence, "receipt JSON round trip")
    verify(receipt)
    print("DHCP_DNS_LOOKUP_ACCEPTANCE_OK controls=" + str(len(controls)) + " receipt=" + str(receipt), flush=True)


if __name__ == "__main__":
    main()
