# 受权只读网络查询与 ip

本目录是用户态 /bin/ip 的独立源码入口。生产代码调用原 syscall49 op7，读取原 Network 所属接口和路由；没有宿主 socket、静态测试回退、第二套 Runtime 或配置修改入口。

## 接口和权限

- src/network/engine/query/mod.rs：对原接口和显式 IPv4 路由表的只读视图。每次查询校验完整实例、slot、代际，不推进时间或 DAD/DHCP。
- src/network_runtime/sockets/query/mod.rs：Service::authorize_query(runtime, pid, [InterfaceId; N]) 由可信调用者显式授予 1–4 个接口的只读查询权，与 UDP4/TCP4/UDP6/TCP6 socket grants 独立。
- 查询和 socket grants 共用原 16 个进程域槽，fork/spawn 沿原 SocketServices::inherit 原子继承，退出沿原 forget 撤销；不存在默认可见接口。
- src/user_runtime/sockets/query/mod.rs：syscall49 op7；64 字节请求为 [1, output_ptr, 1024, 0, 0, 0, 0, 0]。先检查并 pin 可写用户页，再用原任务与全局 I/O 桶预约 1024 字节。暂时缺额返回 Again，请求超过桶上限按原规则拒绝；已准入失败保留完整预约代价。
- src/user_runtime/sdk/net/config/config.h 是 1024 字节 v1 快照的单一布局入口；SDK 拒绝短结果、未知版本、重复接口、越权路由关联和保留位污染。展示索引 net1 等不是内核句柄。

接口快照含原 link/up/MTU/MAC、当前 IPv4/前缀/启用状态、IPv6/前缀/DAD 状态/静态 gateway；显式 IPv4 路由含 network/prefix/gateway/metric。未获授权接口及其路由不进入快照。一把原服务锁下形成完整快照，没有分页游标漂移。

## 程序入口

支持 ip link [show]、ip addr [show]、ip address [show]、ip route [show]，地址和路由可加 -4 或 -6。默认 ip route 展示 IPv4；ip -6 route 展示现有静态 IPv6 配置。直连路由由查询到的当前地址和前缀推导；tentative/duplicate/clock-exhausted IPv6 不显示成可用地址，相关路由标记 inactive。

原 IPv4 loopback 的 next_hop 只接受其精确本地地址；因此路由展示为该地址 /32，地址展示仍保留实际配置的 /8，不能据此宣称整个 127/8 可达。

所有输出沿继承的 ELARA_STDOUT / ELARA_STDERR，每条换行记录在固定256字节缓冲中构造，并只调用一次原 syscall1 write。短写、零写、Again、中断及其他写错误均返回23，不重试残尾，也不继续后续记录；缓冲溢出同样拒绝。该边界避免本程序主动将一行拆成多次写，但不代替内核日志接收端自身的并发保证。未知命令、写配置样式参数和无效继承句柄在查询前拒绝。没有 ip addr add、link set 或用户态 DHCP 控制权；后者由独立 netcfg 授权门提供。

## 本里程碑证据边界

运行入口：python -X utf8 -B -u tools/network/config_acceptance.py --cargo-target-dir target/network-dhcp --out-dir target/network-config-query-final。脚本自动运行 offline/locked Cargo 构建，从本次 compiler-artifact JSON 精确取得 smoltcp 0.14.0 的唯一库产物，不按目录文件时间猜依赖。可选 --smoltcp-rlib 必须与该 Cargo 事件的路径完全一致；原 --dep-dir 猜选入口已移除。脚本只在 target/ 生成编译物和新回执，拒绝覆盖旧回执，并核对验收前后源码 SHA 不漂移。

依赖回执记录 Cargo.lock 中的源/版本/checksum、实际 package ID/feature 集合/target/profile、全部 Cargo 产物路径及 SHA、Cargo/rustc 版本、清单 SHA 和相关编译环境。选择器单独验证缺失/重复产物、外来源、宿主特性、缺 IPv6、显式路径不符六个拒绝分支；两个微型 target 内文件仅用于选择器反例，不交给 rustc。旧 mtime 判据在同一反例中必须失败。

- Rust 原始 harness 检查真实 Network / Service / Runtime 查询门、跨页 usercopy、预算、独立授权和继承退出；变异源码在内存里送入 rustc。
- 六个加强测试包装实际 Service 并统计 query_network 入口：只读输出、第二页 pin 失败、错/缺失 ServiceKey、任务/全局预算拒绝均不能调用 provider 或产生预算代价；另以 Runtime 入口合法、op7 内部身份被替换的窗口独立钉住第二道 ServiceKey 门。缺独立 query grant 则属于已准入失败，保留1024字节预约、完成0字节，不能误判为免费调用。失败路径同时核对原输出、pin 清理和后续合法调用。已绑定 provider 消失由原 flush_io 提前返回 Permission，不当作 NotImplemented。
- 原生 C 模型链接实际 SDK/解析器/命令函数，只验证参数、ABI 边界和输出；不是 Ring3 或 wire 证据。
- 原 freestanding 编译链生成真实 x86-64 ip.elf，最多 16KiB；编译成功不代表已在 Ring3 执行。
- 输出记录专项入口为 python -X utf8 -B -u tools/network/output_record_acceptance.py --before-commit 023c84d60ae40027520ec8d78e6759dc7abe7802 --out-dir target/network-output-record-final。它同时验证 ip/netcfg；原生边界逐次检查单条完整记录、256字节上限及失败不续尾，并编译历史真实 emitter、分片写和接受短写三类对照后要求指定断言失败。回执与 ELF 只写新 target 子目录，不覆盖既有回执。
- 本 worktree 不启动 QEMU。/bin/ip 的磁盘打包、原来宾服务显式 authorize_query 和真实 Shell 命令运行，由主集成里程碑独立验收。本里程碑不声称用户态网络配置服务或完整网络模块完成。

验收和程序都不修改 Windows 网卡、路由、DNS、代理、防火墙、服务、驱动或注册表，不创建 TAP、桥接、定时任务或恢复包。

主集成入口为 python -X utf8 -B -u tools/network/config_ring3_acceptance.py --full；独立回放使用 --verify-receipt docs/network-config-acceptance-2026-12-02.json。只有正式回执 milestone_passed 且独立回放通过，才认领真实 Shell 查询及 DHCP 控制；获取后的普通 TCP/UDP、NSS 发布和常驻服务不在该配置镜像内。
