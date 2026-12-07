"""Native boundary model for actual dispatcher, DHCP helper and result worker."""
from pathlib import Path
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tools/network"))
import user_net_cli_nss_acceptance as cli


def source(overrides=None):
    changes = overrides or {}
    app = ROOT / "src/user_runtime/apps/net_cli"
    sdk = ROOT / "src/user_runtime/sdk"

    def read(path):
        return changes.get(path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8"))

    def includes(text):
        return re.sub(r'^#include "[^"\n]+"\s*$', '', text, flags=re.M)

    header = read(sdk / "elara.h").replace("typedef unsigned long el_u64;", "typedef unsigned long long el_u64;").replace("typedef long el_i64;", "typedef long long el_i64;")
    begin = header.index("static inline el_i64 el_call(")
    end = header.index("\n}", begin) + 2
    header = header[:begin] + "static el_i64 mock_call(el_u64,el_u64,el_u64,el_u64);\n" + header[begin:end].split("{", 1)[0] + "{return mock_call(n,a,b,c);}" + header[end:]
    header = header.replace("static inline ", "static inline __attribute__((unused)) ")
    parts = [header]
    for name in ["net/net.h", "net/dns_config/dns_config.h", "net/dns_config/dns_binding.h", "net/dns_config/resolver/resolver.h", "net/nss/selected/selected.h"]:
        parts.append(includes(read(sdk / name)))
    parts += [read(app / "arguments.h"), includes(read(app / "internal.h")), includes(read(app / "arguments.c"))]
    parts.append(cli.rename_privates(includes(read(sdk / "net/dns/mod.c")),
        {"name", "lower", "word", "equal", "hostname", "decode_status", "decode",
         "identity_max", "answer_max", "valid_edns", "edns_rcode", "edns_scan", "edns_answer"},
        "bridge_dns_"))
    for name, symbols, prefix in [
        ("dispatch.c", {"output", "error_output", "prefix", "decimal", "emit", "number", "failed", "selector", "number_env", "space", "selector_mode", "read_selector", "el_main"}, "dispatch_"),
        ("dhcp.c", {"scratch", "names", "decimal", "failure", "el_main"}, "dhcp_"),
        ("result.c", {"decimal", "prefix", "emit", "number", "el_main"}, "result_"),
    ]:
        parts.append(cli.rename_privates(includes(read(app / name)), symbols, prefix))
    parts.append(read(app / "bridge_tests.c"))
    return "\n".join(parts)


def controls():
    """Exact production mutations; each must compile then fail its own guard."""
    app = "src/user_runtime/apps/net_cli/"
    return [
        dict(name="public-stderr-rejects-invalid-before-effects", file=app+"dispatch.c",
             old="error_output=decimal(*env+13);if(!error_output)return 2;",
             new="error_output=decimal(*env+13);",
             assertion="public_run(4,curl,bad_env)==2&&!opens&&!reads&&!writes&&!closes&&!execs&&!loads&&!queries&&!http_calls&&!fixed_calls&&!http_attempts&&!result_attempts"),
        dict(name="selector-65-byte-bound", file=app+"dispatch.c",
             old="if(!cap||(el_u64)got>cap){result=EL_NET_TOO_BIG;break;}",
             new="if(!cap||(el_u64)got>cap){result=EL_NET_OK;break;}",
             assertion='run(3,hosts)==1&&!execs&&!loads&&closes==1&&strstr(captured,"error=6")'),
        dict(name="helper-target-before-dns", file=app+"dhcp.c",
             old='if(!internal_target(argv)||!el_equal(argv[6],"0"))return 2;',
             new='if(!el_equal(argv[6],"0"))return 2;',
             assertion="helper(0,private,env)==2&&loads==0&&queries==0&&execs==0"),
        dict(name="final-dns-absolute-deadline", file=app+"dhcp.c",
             old="if(result==EL_NET_OK&&el_ticks()>=deadline)result=EL_NET_TIMEOUT;",
             new="if(result==EL_NET_MORE&&el_ticks()>=deadline)result=EL_NET_TIMEOUT;",
             assertion='run(4,curl)==28&&queries==1&&!http_calls&&strstr(captured,"net: dns error=")'),
        dict(name="dhcp-errors-never-fallback-or-success", file=app+"dhcp.c",
             old='if(result!=EL_NET_OK)return internal_failure(err,"dns",result);',
             new='if(result==EL_NET_PERMISSION)result=EL_NET_OK;else if(result!=EL_NET_OK)return internal_failure(err,"dns",result);',
             assertion='run(4,curl)==expected&&queries==1&&!http_calls&&!fixed_calls&&strstr(captured,"net: dns error=")'),
        dict(name="http-exec-permission-diagnostic", file=app+"result.c",
             old="status==-13?EL_NET_PERMISSION:EL_NET_IO",
             new="status==-13?EL_NET_IO:EL_NET_IO",
             assertion=r'run(4,curl)==1&&http_attempts==1&&!strcmp(captured,"net: http error=10\n")'),
        dict(name="dhcp-http-worker-image", file=app+"result.c",
             old='const char *path="/lib/net-http-dhcp";',
             new='const char *path="/lib/net-http";',
             assertion='!strcmp(r->path.data,"/lib/net-http-dhcp")&&r->envc==2&&r->argc==7&&!strcmp(args[0],"/lib/net-http-dhcp")&&!strcmp(args[1],"www.baidu.com")&&!strcmp(args[2],"/robots.txt")&&!strcmp(args[3],"16909060")&&!strcmp(args[4],"8100")&&!strcmp(args[5],"1")&&!strcmp(args[6],"1")'),
        dict(name="sdk-dhcp-loader-rejects-fixed-before-sources",
             file="src/user_runtime/sdk/net/nss/selected/mod.c",
             old="if(dhcp_only&&c->mode!=EL_NET_NSS_DHCP)return EL_NET_INVALID;",
             new="if(dhcp_only&&c->mode==EL_NET_NSS_UNSELECTED)return EL_NET_INVALID;",
             assertion="DHCP loader rejects fixed before all source reads"),
    ]


def main():
    cache = Path("D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache/native")
    zig = Path("D:/develop/workspace/rust_workspace/elara_os/target/platform-tools/zig-x86_64-windows-0.14.1/zig.exe")
    if not cache.is_dir() or not zig.is_file():
        raise RuntimeError("existing D-drive compiler and cache required")
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(cache), ZIG_LOCAL_CACHE_DIR=str(cache),
               TMP=str(cache), TEMP=str(cache), TMPDIR=str(cache))
    exe = cache / "net-cli-dhcp-bridge-native.exe"
    subprocess.run([str(zig), "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O1", "-x", "c", "-", "-o", str(exe)], input=source().encode(), env=env, check=True)
    subprocess.run([str(exe)], env=env, check=True)


if __name__ == "__main__":
    main()
