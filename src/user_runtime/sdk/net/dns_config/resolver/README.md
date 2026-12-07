# Applied DHCP DNS 的用户态 UDP/A 适配器（开发层）

入口为 [resolver.h](resolver.h) 的 `el_dns_lookup_applied`，实现在 [mod.c](mod.c)。它复用 [DNS 配置 SDK](../dns_config.h)、[DNS-bound UDP SDK](../dns_binding.h)、[DNS codec](../../dns/mod.c) 和 syscall49。op10 原子要求独立 query grant、UDP Policy、完整 InterfaceId 和精确 applied publication，并将 descriptor 锁定到该 publication；op11 在每次发送前及地址交付前读取锁定状态。它不新增 Runtime、线程、grant 或系统配置。原 [显式 server API](../../client/mod.c) 保持独立；本模块不是 NSS、公共 DNS 接通或完整 resolver 的验收。

调用者明确给出 interface display index、DNS slot 0/1、名称、nonce、本地端口、attempts 1..8、retry ticks 和同一个绝对 deadline ticks。缺少所选 DNS 时返回 `NO_SERVER`，不暗中改用另一 slot，不做 TCP、EDNS、files 或服务器回退。nonce 是调用者输入，不宣称可信熵；单次查询只支持已有 A/UDP codec 和512字节消息，TC 返回原 `TRUNCATED`。

初次 op9 只接受 Ready，从 applied publication 提取原 interface index 及 Publisher/Network instance/interface generation/publication generation 四元组。open 前、每次 send（含 AGAIN 重试、定时重传）前和交付终态 DNS 结果前，均用同一票据 Exact 查询；成功打开后还通过 op11 检查原绑定 socket 的 publication 状态、DNS slot 与服务器地址。非 Ready 显式返回 `UNAVAILABLE`、`BLOCKED`、`STALE` 或 `FOREIGN_SERVICE`，保留 state/detail；单次解析不刷新票据后继续使用新 DNS。每次配置/绑定状态读取都经原 Runtime 的128字节 I/O 预算和用户内存门；实际数据报仍经原 syscall49/Service/Runtime 费用门。

结果按值返回，`kind` 为终态，`cause` 保留关闭前的结果，`stage` 标识失败位置，`error` 保留原负 errno，`operation_return` 另保留短数据报等原返回值。关闭失败通过 `CLEANUP_FAILED`、`CLOSE_FAILED` 与 `close_return` 表达，原失败原因不会被覆盖；只有最终 `ADDRESS` 带可用地址，失败不泄露之前解析出的地址。`config_calls`、`sends`、`datagrams`、`receives` 分别记录实际配置读取、send调用、已接受完整数据报和receive调用次数。所有已打开 socket 都尝试原 close；关闭失败不宣称资源已经退役。

成功的 `binding` 结果为 `EL_DNS_SOCKET_APPLIED_PUBLICATION`，表示 op10 已通过两份独立授权和精确发布代次检查，socket 由原 Service 锁定到完整 InterfaceId 与所选 DNS。若尚未打开 socket，则保持 `EL_DNS_SOCKET_INTERFACE_UNPROVEN`。仅 query grant 不足以发包；DNS 地址或本地端口超出原 UDP Policy 时仍返回原 `Permission`，不扩大 grant。

所有循环使用原 ticks deadline，检查 syscall 返回时越界、tick倒退和关闭后越界；Service毫秒只由 op9 SDK校验租约，不能自行当作用户 ticks。op10 消除了打开 socket 时 query/UDP InterfaceId 和 publication 身份分开的窗口；op11 与下一次调用之间仍是两次系统调用，但实际 UDP send 会再次由 Service 绑定门复核。交付结果前先检查仍存活的精确绑定，再关闭 socket，关闭后只复核同一配置身份及 deadline，不查询已关闭的句柄。publication 失效后 Service 撤销该 socket 并保留状态；已复制到其他 adapter 的配置和用户已经收到的答复无法撤回。没有缓存、后台刷新、独立 net_service PID监督或系统 NSS装入。

独立的 [真实 Ring3 验收入口](../../../../../../tools/network/dhcp_dns_ring3_acceptance.py) 已跑通无 IPv4 地址启动、QEMU user backend 的 DHCP DORA、读取已发布 DNS、解析 `www.baidu.com`、停止 DHCP 后锁存 `Unavailable(Disabled)`/`Closed`、旧 UDP send 返回 `Stale`，以及最终 close 后 status 返回 `BadHandle`。线上校验独立解析 DHCP/IPv4/UDP/DNS，核对所选 DNS 与实际报文目的地址、应答 A/CNAME 链，并拒绝停止后的任何发送；三种校验和有效的旧请求插帧反例必须转红。该回执为一次完整启动的 `development_passed`，不是 NSS 自动装入、HTTP/HTTPS、物理网卡或完整网络子系统验收；宿主返回的 A 地址也不保证是公网直连地址。全程不更改 Windows 网卡、DNS、路由、防火墙、服务、代理或驱动。

从仓库根运行（每次必须使用新的 target 输出目录）：

~~~powershell
python -X utf8 -B -u tools/network/dhcp_dns_resolver_acceptance.py --out-dir target/dhcp-dns-resolver
python -X utf8 -B -u tools/network/dhcp_dns_resolver_acceptance.py --verify-receipt target/dhcp-dns-resolver/dhcp-dns-lookup.json
python -X utf8 -B -u tools/network/dhcp_dns_ring3_acceptance.py
python -X utf8 -B -u tools/network/dhcp_dns_ring3_acceptance.py --verify-receipt target/network-dhcp-dns-ring3/acceptance.json
~~~

[native_tests.c](native_tests.c) 编译真实 SDK/codec/adapter，只建模最底层 syscall；58 个场景、1076 条检查覆盖关闭顺序和关闭期间配置变化，17 种摘门反例必须命中指定业务断言，另有真实 Service/Runtime 的6个绑定测试。runner 同时回归原配置SDK和原显式server API；摘门源码只在内存，必须严格编译成功后命中指定业务断言。freestanding ELF严格链接真实SDK runtime，复用原 [入口导出白名单](../../../../../script/contract/shell-exports.ld) 仅导出 `_start`，保留原16KiB、W^X、无PT_INTERP/DT_NEEDED及无undefined门；此原生 runner 的ELF只链接未执行，真实执行由上述独立 Ring3 runner 提供。源码、原白名单、编译器、实际EXE与ELF SHA和命令输出绑定到独占新建JSON，fsync后回读，并支持单独verify。`--quick` 仅开发检查，不写正式回执。

开发首轮完整ELF为130008字节，被原容量门拒绝；根因是隐式内存操作引入Zig compiler runtime，其默认导出保留了整套算术/数学符号。改为复用原仅导出 `_start` 的白名单，让原gc-sections去除不使用的compiler runtime，未扩大16KiB限制，未用内存函数替身规避真实SDK。
