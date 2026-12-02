# Applied DHCP DNS 的用户态 UDP/A 适配器（开发层）

入口为 [resolver.h](resolver.h) 的 `el_dns_lookup_applied`，实现在 [mod.c](mod.c)。它只复用原 [DNS 配置 SDK](../dns_config.h)、[DNS codec](../../dns/mod.c) 和 syscall49 UDP open/send/receive/close，不新增 Runtime、线程、grant 或系统配置。原 [显式 server API](../../client/mod.c) 保持独立；本模块不是 NSS、公共 DNS 接通或完整 resolver 的验收。

调用者明确给出 interface display index、DNS slot 0/1、名称、nonce、本地端口、attempts 1..8、retry ticks 和同一个绝对 deadline ticks。缺少所选 DNS 时返回 `NO_SERVER`，不暗中改用另一 slot，不做 TCP、EDNS、files 或服务器回退。nonce 是调用者输入，不宣称可信熵；单次查询只支持已有 A/UDP codec 和512字节消息，TC 返回原 `TRUNCATED`。

初次 op9 只接受 Ready，从 applied publication 提取原 interface index 及 Publisher/Network instance/interface generation/publication generation 四元组。open 前、每次 send（含 AGAIN 重试、定时重传）前和交付终态 DNS 结果前，均用同一票据 Exact 查询。非 Ready 显式返回 `UNAVAILABLE`、`BLOCKED`、`STALE` 或 `FOREIGN_SERVICE`，保留 state/detail；单次解析不刷新票据后继续使用新 DNS。每次读取都经原 op9 的128字节预算和用户内存门；实际数据报仍经原 syscall49/Service/Runtime 费用门。

结果按值返回，`kind` 为终态，`cause` 保留关闭前的结果，`stage` 标识失败位置，`error` 保留原负 errno，`operation_return` 另保留短数据报等原返回值。关闭失败通过 `CLEANUP_FAILED`、`CLOSE_FAILED` 与 `close_return` 表达，原失败原因不会被覆盖；只有最终 `ADDRESS` 带可用地址，失败不泄露之前解析出的地址。`config_calls`、`sends`、`datagrams`、`receives` 分别记录实际配置读取、send调用、已接受完整数据报和receive调用次数。所有已打开 socket 都尝试原 close；关闭失败不宣称资源已经退役。

**接口授权边界未闭合。** 原 UDP open 不带 interface 参数，实际 InterfaceId 来自 PID 的 UDP Policy。用户 adapter 不能读取或证明这项策略，所以结果的 `binding` 始终为 `EL_DNS_SOCKET_INTERFACE_UNPROVEN`；可信启动点仍须证明 query grant 与 UDP Policy 绑定同一个完整 InterfaceId。仅 query grant 不足以发包，DNS地址超出原 UDP授权时原 `Permission` 不被吞掉，也不扩大 grant。

所有循环使用原 ticks deadline，检查 syscall 返回时越界、tick倒退和关闭后越界；Service毫秒只由 op9 SDK校验租约，不能自行当作用户 ticks。票据复核与后续动作之间仍存在 TOCTOU；没有内核原子配置+发送事务，没有撤销复制到其他 resolver 的配置或旧 channel。没有缓存、后台刷新、独立 net_service PID监督、系统 NSS装入或Ring3/NIC执行证据。

从仓库根运行（每次必须使用新的 target 输出目录）：

~~~powershell
python -X utf8 -B -u tools/network/dhcp_dns_resolver_acceptance.py --out-dir target/dhcp-dns-resolver
python -X utf8 -B -u tools/network/dhcp_dns_resolver_acceptance.py --verify-receipt target/dhcp-dns-resolver/dhcp-dns-lookup.json
~~~

[native_tests.c](native_tests.c) 编译真实 SDK/codec/adapter，只建模最底层 syscall。runner 同时回归原配置SDK和原显式server API；摘门源码只在内存，必须严格编译成功后命中指定业务断言。freestanding ELF严格链接真实SDK runtime，复用原 [入口导出白名单](../../../../../script/contract/shell-exports.ld) 仅导出 `_start`，保留原16KiB、W^X、无PT_INTERP/DT_NEEDED及无undefined门，ELF只链接未执行。源码、原白名单、编译器、实际EXE与ELF SHA和命令输出绑定到独占新建JSON，fsync后回读，并支持单独verify。`--quick` 仅开发检查，不写正式回执。

开发首轮完整ELF为130008字节，被原容量门拒绝；根因是隐式内存操作引入Zig compiler runtime，其默认导出保留了整套算术/数学符号。改为复用原仅导出 `_start` 的白名单，让原gc-sections去除不使用的compiler runtime，未扩大16KiB限制，未用内存函数替身规避真实SDK。
