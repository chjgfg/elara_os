"""Compile the actual fixed and DHCP HTTPS exec chains with modeled lookup."""
from pathlib import Path
import re
import sys
sys.dont_write_bytecode = True
import tls_provider as provider
import user_net_cli_nss_acceptance as cli
import importlib.util

ROOT = provider.ROOT
APP = ROOT / "src/user_runtime/apps/net_cli"


def source():
    spec = importlib.util.spec_from_file_location("bridge_native", APP / "bridge_native.py")
    bridge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bridge)
    raw = bridge.source()
    tests = (APP / "bridge_tests.c").read_text(encoding="utf-8")
    provider.require(raw.endswith(tests), "exact prior bridge test boundary")
    raw = "#define EL_NET_CLI_HTTPS 1\n" + raw[:-len(tests)]
    def includes(text):
        return re.sub(r'^#include "[^"\n]+"\s*$', "", text, flags=re.M)
    raw += "\n" + cli.rename_privates(includes((APP / "mod.c").read_text(encoding="utf-8")),
        {"response", "names", "output", "error_output", "prefix", "decimal_value",
         "emit", "number", "address", "failed", "launch_number", "http_exec", "el_main"}, "fixed_")
    return raw + "\n" + (APP / "https_tests.c").read_text(encoding="utf-8")


def main():
    binary = provider.CACHE / "native/https-cli-tests.exe"
    env = provider.environment()
    import subprocess
    subprocess.run([str(provider.ZIG), "cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-O1", "-x", "c", "-", "-o", str(binary)],
                   input=source().encode(), env=env, check=True)
    subprocess.run([str(binary)], env=env, check=True)


if __name__ == "__main__":
    main()
