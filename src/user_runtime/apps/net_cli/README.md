# Ring3 Shell 网络命令

`arguments.c` 负责有界参数解析。`getent` 和 `curl` 使用同一个
multicall ELF，由真实 `argv[0]` 区分，沿用原 Shell fork/exec、输出句柄、
退出码和预算。`mod.c` 现通过原 NSS/VFS 配置链选定地址，再使用原
用户态 NET SDK 和 syscall49 发起 DNS/HTTP。

```text
/bin/getent hosts www.baidu.com
/bin/curl -i http://www.baidu.com/robots.txt
/bin/getent hosts www.youtube.com
/bin/curl -i http://www.youtube.com/robots.txt
status
```

本独立分支尚未提供 NSS 命令的 Ring3 Shell 正式验收入口。集成时须
同步链接 `resolver/mod.c` 和 `nss/mod.c`，把三个固定 `/etc` 文件及
其 VFS 权限打包进镜像，再通过真实 fork/exec 验收。原 Shell 回执绑定
旧源码，不适用于当前 NSS 接线。本模块 runner 只做原生模型与真实
ELF 链接，不启动 QEMU，也不访问公网或修改 Windows 网络。

命令先经原路径规范化与 `el_open` 授权门读取 `/etc/nsswitch.conf`，
按 `hosts:` 顺序读取 `/etc/hosts`、`/etc/resolv.conf`。配置中的单个
`nameserver` 决定 DNS 对端，不再在命令中写死 `10.0.2.3`。只有
`NO_ADDRESS` 可以继续下一个源；权限、配置、超时等错误立即停止。
即使查询字面 IP 或 hosts 命中，也必须先成功加载完整所需配置。
getent 的这两种命中不联网；curl 不发 DNS 帧，HTTP 仍须原 TCP80 授权。

DNS 本地端口53000，HTTP本地端口54000。配置读取、DNS 与 HTTP 共用
初始 tick+8000 的绝对截止，配置末次 close 返回后额外检查截止。原
8192字节响应缓冲串行复用为4096字节配置 scratch、解析 scratch 和
HTTP 响应。默认仍为原普通 DNS、UDP-only，不启用 EDNS、DNSSEC 或
TCP fallback。命令调用显式 `el_net_nss_resolve_udp_only`，其策略门在
literal/files/DNS 之前拒绝 `TCP_ON_TC`；直接 UDP-only resolver 也先
拒绝该策略。通用 NSS/resolver API 仍保留原 TCP fallback 与显式 EDNS
能力。HTTP 仍仅 GET/80，默认 body，`-i` 输出完整 response。
HTTP 状态码不强行改成传输错误，正式公网门要求实际200至399响应。

HTTPS、userinfo、显式端口、fragment和危险路径返回2，且不读取配置
或联网。传输错误返回1，DNS无地址6，输出失败23，超时28，响应超界63。
尚无 TLS、重定向跟随、通用 POSIX 选项、并发 HTTP、ip/ping/ss 或
配置服务。NSS 的显式 EDNS API 另有独立验收，未改变本命令默认协议。

本模块验收入口：

```text
python -X utf8 -B -u tools/network/user_net_cli_nss_acceptance.py --output-dir target/network-user-cli-nss-final-r1 --compiler-cache target/network-user-cli-nss-r3 --runtime-source C:/Users/Administrator/.codex/worktrees/network-stack/elara_os/src/user_runtime/sdk/runtime.c
```

该命令在本独立分支只读复用已存在的共享 runtime；集成到具有该
compiler-memory ABI 的主工作区后可省略 `--runtime-source`。输出目录
必须是 `target/` 下的新目录，重跑须换目录名。

runner 要求27项命令边界、36项完整生产链场景及2322次断言，另有
16项 UDP-only API 限制场景。11项控制由8项原摘门、真实旧 CLI
历史对照及2项 UDP-only 策略摘门组成。每项必须先编译成功，再由
指定业务断言退出1；原生模型结果不计为 Ring3、wire 或公网证据。
CLI 和4项原应用/API容量回归都保留原16 KiB、W^X、无未定义符号、
无 NEEDED/INTERP 门及3项 ELF 反例，并绑定实际源码、共享 runtime
和产物 SHA。当前实测 ELF 字节数为 CLI 16312、原 NSS 应用16248、
原 pipeline 应用15040、显式 EDNS NSS APIs 14032、显式 EDNS pipeline
APIs 10016。原 NSS 应用只将既有 trace helper 设为 noinline 以共享
诊断分支；没有放宽容量门。回执经 fsync、JSON 往返及18项独立篡改
拒绝；`--verify-receipt` 只回放已有证据，不产生新启动。

标准编译器内存 ABI 与共享 runtime 的身份、16 KiB 装载边界由链接
审计绑定；本 native runner 不声称执行 `/bin/compiler_memory` 或
`/bin/compiler_memory_override`。

本目录 README 只记录上述命令接线与 native 证据；网络全局范围由
[网络唯一账本](../../../../docs/network.md) 管理，Ring3、公网、TLS 和
通用 POSIX 能力须分别验收。
