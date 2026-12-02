"""Bounded Ring3 DNS TCP fallback; private QEMU hub, no host networking changes."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import external_acceptance as old
import user_dns_wire as wire

n, s, u, ROOT = old.n, old.s, old.u, old.ROOT
OUT = ROOT/'target/network-user-dns'
NET = ROOT/'src/user_runtime/sdk/net'


def native_source(overrides=None):
    overrides = dict(overrides or {})
    tests = (NET/'resolver/tests.c').read_text(encoding='utf-8').replace('#include "../net.h"', '')
    resolver = overrides.get('src/user_runtime/sdk/net/resolver/mod.c',
                             (NET/'resolver/mod.c').read_text(encoding='utf-8')).replace('#include "../net.h"', '')
    overrides['src/user_runtime/sdk/net/tests.c'] = resolver+'\n'+tests
    return old.native_source(overrides)


def native(zig):
    exe = OUT/'native-tests.exe'
    build = n.run([zig,'cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-x','c','-','-o',exe],
                  source=native_source(),env=n.environment())
    test = n.run([exe],env=n.environment())
    n.require('USER_DNS_NATIVE_OK cases=20 transport=modeled_only' in test['output'],'actual SDK bounded fallback cases')
    return dict(build=build,tests=test,legacy=old.native(zig))


def users(qemu,zig):
    a = u.users(qemu,zig);original=a.build_users
    def build_users(root,output):
        original(root,output);sdk=root/'src/user_runtime/sdk'
        flags=[zig,'cc','-target','x86_64-linux-musl','-nostdlib','-ffreestanding',
               '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-mno-red-zone',
               '-Oz','-g0','-Werror','-Wall','-Wextra','-fPIC','-ffunction-sections','-fdata-sections',
               '-fvisibility=hidden','-shared',
               '-Wl,-e,_start,--gc-sections,-s,--hash-style=sysv,-z,now,-z,relro,--build-id=none,-z,max-page-size=4096']
        a.capture([*flags,sdk/'start.S',sdk/'runtime.c',sdk/'threads.c',sdk/'thread.S',
                   sdk/'net/dns/mod.c',sdk/'net/resolver/mod.c',root/'src/user_runtime/apps/net_dns/mod.c',
                   '-o',output/'users/network'])
        n.require((output/'users/network').stat().st_size<=16*1024,'original bounded Ring3 ELF limit')
    a.build_users=build_users;return a


def guests(a,binary,output,mode,deny):
    original_disk,original_wire,extra=u.disk,u.wire,u.EXTRA
    def disk(app,out):
        u.disk=original_disk
        try:return s.socket_disk(app,out)
        finally:u.disk=disk
    def combined(out,mode):
        return dict(raw_irq=original_wire(out,mode),dns=wire.verify(out,deny),
                    wire_controls=wire.controls(out,deny))
    u.disk,u.wire,u.EXTRA=disk,combined,[*extra,'ring3_dns_udp_tc_tcp_explicit_permission_and_reclaim']
    try:return u.guests(a,binary,output,mode)
    finally:u.disk,u.wire,u.EXTRA=original_disk,original_wire,extra


def guest_build(args,deny):
    a=users(args.qemu,args.zig);output=OUT/args.mode/('denied' if deny else 'allowed')
    features=['network-user-dns-deny-control' if deny else 'network-user-dns-probe']
    if args.mode=='msix':features.append('network-msix-probe')
    binary=a.build_kernel(output=output,features=features)
    build=json.loads((output/'kernel-build.json').read_text(encoding='utf-8'))
    return dict(deny=deny,mode=args.mode,build=build,boots=guests(a,binary,output,args.mode,deny))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    platform = Path('D:/develop/workspace/rust_workspace/elara_os/target/platform-tools')
    p.add_argument('--zig',type=Path,default=platform/'zig-x86_64-windows-0.14.1/zig.exe')
    p.add_argument('--native-only',action='store_true')
    p.add_argument('--qemu',type=Path,default=platform/'qemu-20260811/qemu-system-x86_64.exe')
    p.add_argument('--mode',choices=['intx','msix'],default='intx')
    args = p.parse_args()
    n.require(args.zig.is_file(),'existing Zig tool')
    OUT.mkdir(parents=True,exist_ok=True);old.OUT.mkdir(parents=True,exist_ok=True)
    before = u.snapshot();evidence = dict(native=native(args.zig))
    if not args.native_only:
        n.require(args.qemu.is_file(),'existing QEMU tool')
        evidence['guests']=[guest_build(args,deny) for deny in [False,True]]
    n.require(before == u.snapshot(),'unchanged source during tests')
    value = dict(schema='elara.network-user-dns.v1',status='development_passed',source=before,evidence=evidence,
                 host_network_configuration_changes=False,private_hub_only=True,new_public_connections=0)
    path = OUT/('native.json' if args.native_only else args.mode+'.json');path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    n.require(json.loads(path.read_text(encoding='utf-8')) == value,'complete JSON roundtrip')
    print('USER_DNS_ACCEPTANCE_OK development_passed native=20 legacy_groups=5 boots='+str(0 if args.native_only else 4),flush=True)


if __name__ == '__main__':main()
