# 用户态 DNS 持久连接与有界流水线

入口声明位于上级 net.h，实现为本目录 mod.c，生产边界测试为 tests.c。
本增量复用原 syscall49 TCP、原 Service TCP53 能力、原 Runtime 和原单次
1472 字节传输上限。它不创建线程或独立 Runtime，不分配内存，不读取配置，
不隐式扩大权限。UDP-only 和显式 TC→TCP one-shot 接口保留原行为。

## 连接与结果生命周期

调用者持有以 {0} 初始化的 el_net_dns_pipeline，所有 API 必须串行调用。
不得复制仍持有连接的结构、直接改内部字段，或把 scratch/answer 与连接结构重叠。
open 使用显式 IPv4 DNS 地址、本地端口和绝对 deadline，仅连接 TCP53。
已打开、关闭待重试或尚有未取结果的结构不能被 open 覆盖。

submit 验证原始域名标签并复制名称，最多 253 个可见字符，包含可选末尾根点；
单个标签和 DNS wire 长度仍经原 parser 校验。每连接固定 4 槽，QUEUED、ACTIVE、
READY 都占槽，满槽返回 EL_NET_BUSY。transaction ID 是调用者输入，必须在
0..65535 内严格递增；拒绝旧 ID、相同 ID 和回绕，避免已完成 ID 被迟到响应重用。
输入或容量检查失败不消费 ID；用尽 ID 后须取完结果、close 并显式 open 新连接。
这项约束不提供随机熵，也不构成 DNS 认证。

run 只借用本次调用的 512..65535 字节 scratch，先发送全部已排队查询，再接收
同批响应。每条消息保留两字节网络序长度，精确读取当前帧，不消费下一帧；
部分读写、AGAIN、分段前缀与合并到达的多个响应均可处理。响应可以乱序，
必须归入 ACTIVE 且 ID 相同的槽，并复用 el_net_dns_answer_tcp 验证完整问题。
未知/重复 ID、错问题、格式错误、容量不足或半帧 EOF 均终止连接，不跳过错误。
运行成功后连接继续保留，可在 take 释放槽位后提交下一批。

take 的返回值表示是否取到结果；取到后 answer.result 才是该查询的
EL_NET_OK、EL_NET_NO_ADDRESS 或明确失败，answer.ipv4 只在成功时有效。
尚未运行的查询返回 EL_NET_MORE；未知或已经取走的 ID 返回 EL_NET_MISMATCH。
查询失败不会抹去此前 READY 的成功结果。run 的 EL_NET_OK 表示本批处理完毕，
不表示本批每个名字都有地址。

每次 open/run 使用调用者给定的绝对 deadline；部分传输和 AGAIN 不重置预算。
最后一个正字节到达后也再次检查 deadline，睡眠 syscall 的权限/系统错误保留
为真实失败，不伪装成正常响应。同步 run 运行期间不支持另一线程并发取消；
cancel 只在 API 调用之间生效，未完成槽变成 EL_NET_CANCELLED，已完成槽保留。

close 是显式 abort；它不证明 FIN 被对端确认。close/cancel/失败均调用原 close。
关闭失败时保留 fd、close_error 和 after_close，状态为 CLOSE_PENDING，禁止新连接
覆盖能力；调用 close 重试成功后才进入 CLOSED、CANCELLED 或 FAILED。
terminal_result 保留原操作结果，system_error 保留底层失败，close_error 单独记账。
故障和取消后的结果仍可 take；只有全部取走且不再 CLOSE_PENDING 才允许 reopen。
原接口没有隐式重连、无限队列或缓存；它不隐式启用下述显式 EDNS 扩展，
也没有 DNSSEC 验证、AAAA、可信系统熵或 NSS 接入。

## 可运行命令与证据

从仓库根执行：

~~~powershell
python -X utf8 -B -u tools/network/user_dns_pipeline_acceptance.py
python -X utf8 -B -u tools/network/user_dns_pipeline_acceptance.py --verify-receipt target/network-user-dns-pipeline/native.json
~~~

当前 native 检查 78 项，包含四查询逆序、跨批连接复用、READY 容量、ID 用尽、
分段、AGAIN、3000 字节附加记录、权限、绝对 deadline、取消、关闭失败重试以及
FAILED/CANCELLED 终态归属。另有 8 个只在内存改变生产门的必要性反例：旧 ID、
响应 ID 归槽、完整问题、帧容量、末尾 deadline、取消结果、关闭失败保留能力、
原传输分片；每个都必须先编译成功再在指定断言失败，编译失败不算通过。
同轮重跑原 one-shot DNS 20 项，以及原 UDP-only/HTTP/parser 5 组、8192 恶意输入。
freestanding pipeline.o 使用真实 SDK 头编译，但尚未代表整个程序链接、装载或启动。

所有 syscall 都明确建模，域名 www.baidu.com / www.youtube.com 是封闭夹具，
没有连接公共 DNS 或网站。本回执状态是 native_development_passed，fresh_boots=0；
该 native 回执不包含该 API 的 Ring3/wire/真实网络和原整机启动回归。统一集成须另做该层验收，
不能把旧 resolver/NSS 的 4 次启动或 Rust 核心 DNS 能力记作本实现的新启动结果。
工具冻结全部生产/测试源码并记录编译、运行、必要性反例和对象哈希，JSON 写后回读；
verify-receipt 复核原始源码与证据，不重新运行，不能冒充 fresh boot。

## 入口与修订

原 one-shot 能力与 wire 范围见 ../resolver/README.md，固定配置与 VFS 权限见
../nss/README.md。本目录是用户态流水线当前唯一实现与开发证据入口。
2026-12-02 新增独立 native 开发里程碑；旧正式回执保持原样并绑定各自源码。

后续独立启动夹具入口为 ../../../apps/net_dns_pipeline/README.md；它使用自己的
用户程序及 feature，保留原 16 KiB 门。独立开发回执仅准备/构建，不能把解码器
的合成自测计作真实启动。统一集成正式入口为 tools/network/user_dns_pipeline_integration.py，
在仓库根加 --full 执行完整门，不加参数只复核正式 JSON；准确同源范围与4启动
条件见 docs/network.md 的“用户态DNS持久连接与四槽流水线”。只有正式JSON及
独立verify通过才认领该层交付，不能借用其他模块回执。

## 2026-12-02：显式 EDNS 持久流水线开发增量

新增 el_net_dns_edns_pipeline 与对应 open/submit/run/take/close/cancel 六个入口。
类型内嵌原 transport、独立 edns 配置和四槽 reply 元数据；原 pipeline、slot、
answer 的布局与原函数签名保持不变。仍须以 {0} 初始化、串行调用，不复制或改写
活动连接内部字段，不将 scratch、配置或答案与连接结构重叠。

open 先验证 udp_payload=512..1232 与 dnssec_ok=0/1，再通过原 TCP53 连接入口；
无效配置不得打开描述符。配置在打开时复制，调用者后续修改原配置不影响连接。
每个查询在原两字节 TCP 长度帧内追加唯一 OPT，使用原 EDNS parser 校验完整
问题、OPT 位置/唯一性/线格式根名称、扩展 RCODE、version 和有界选项。

这里仍是 TCP-only 连接：广告 UDP 大小不限制 TCP 应答长度，run 的 scratch
保持 512..65535，单次 syscall 仍不超过 1472 字节。不存在 UDP 重试或无 OPT
重新查询；服务器未返回 OPT 时可兼容接受，但发出的查询始终携带显式 OPT。
BADVERS、非零 version、畸形 OPT 或未知/重复 transaction 均终止连接，
不自动降级或重新连接。DO 仅请求记录，AD 位和任何 reply.flags 都不证明签名。

回复按原 ACTIVE slot 和 transaction ID 归属；乱序到达也必须返回各自的
udp_payload、rcode、version、flags。take 同时交付 transport 与 edns；其返回值
仍只表示是否取到答案，实际查询结果在 answer.transport.result。元数据不作为
解析成功证明；例如 BADVERS 的失败答案可携带实际 rcode=16。其他未完成槽被
终止时保留原失败结果且无伪造元数据，已经 READY 的成功答案及元数据均保留。
取走或重新使用槽位不会把前一查询的 OPT 元数据泄漏给后一查询。

所有新入口复用原绝对 deadline、四槽容量、严格递增 ID、逐帧读取、迟到旧 ID
拒绝、取消和 CLOSE_PENDING 能力保留门。没有独立 syscall、Service 授权、
Runtime、预算或后台线程；原权限拒绝仍返回 EL_NET_PERMISSION。

独立执行入口：

~~~powershell
python -X utf8 -B -u tools/network/user_dns_edns_pipeline_acceptance.py
python -X utf8 -B -u tools/network/user_dns_edns_pipeline_acceptance.py --verify-receipt target/network-user-dns-edns-pipeline/native.json
~~~

开发树若仍使用旧 runtime，可用 --runtime-source 指定已有原 SDK runtime.c；
连同其 elara.h、compiler_memory/mod.h 冻结 SHA，不复制兼容 adapter。产物只写
target 内全新目录，JSON 独占写入、fsync 后回读，重验还核对实际 native EXE
与严格 ELF 的哈希。默认会拒绝覆盖既有证据目录。

本批 native 为 94 场景、11246 断言，另有 12 项编译成功后命中指定断言的
生产门反例。回归包含原 pipeline 78/8 反例、parser 103/10 反例及 8192 恶意
输入、原 one-shot 20、原 NET 五组/8192 恶意输入、EDNS resolver 57/15787 断言。
严格 freestanding ELF 真实链接全部六个新入口与原 runtime，保留 16 KiB、
W^X、无 PT_INTERP/DT_NEEDED/undefined 门；该 ELF 未启动。

证据状态仅为 native_development_passed，fresh_boots=0，公共 DNS 连接数为 0。
域名 www.baidu.com / www.youtube.com 均为封闭 syscall 模型夹具；没有改动
Windows 网络配置。本批不声明 EDNS pipeline Ring3/wire、公网 DNS、DNSSEC、
AAAA 或 NSS EDNS 集成已经完成，也不借用旧回执计入新启动数。

2026-12-02统一集成另实际链接原普通pipeline程序，保持原16KiB门；
该构建检查不增加任何EDNS或原pipeline启动数。EDNS的NSS one-shot显式
native入口见../nss/README.md，不等于NSS接入持久连接。当前统一同源入口
与证据边界以docs/network.md顶部“用户态显式EDNS与原NSS兼容集成”为准。
