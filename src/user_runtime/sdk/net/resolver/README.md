# 用户态 DNS TCP 回退增量

`el_net_resolve_config` 使用真实 syscall49，调用方提供 `el_net_dns_config`、
512..65535 字节 scratch 与 `el_net_dns_report`。`nonce` 是显式测试/调用参数，
不是可信系统熵。UDP53、TCP53 必须分别经原 Service 授权；HTTP80 权限不能替代 TCP53。

只有完整匹配 transaction、QR/opcode、QDCOUNT、域名及 A/IN 问题的 UDP TC
应答才能触发 TCP。两条通道共用同一个绝对 deadline，TCP 每次 syscall
最多传输 1472 字节，处理部分读写、AGAIN、短前缀、超容量及半帧 EOF，
所有已打开描述符走原 close。close 仍为 AbortUnconfirmed，不能外推成 FIN 获对端确认。

原 `el_net_resolve` 保持 UDP-only 默认策略；原 `el_net_dns_answer` 的 512 字节门不变。
`el_net_dns_answer_tcp` 是显式的大消息入口，仍保留原 RR 数、CNAME、压缩指针工作上限。

在项目根目录可运行：

```powershell
python -X utf8 -B -u tools/network/user_dns_acceptance.py --native-only
python -X utf8 -B -u tools/network/user_dns_acceptance.py
python -X utf8 -B -u tools/network/user_dns_acceptance.py --mode msix
```

新专项将 native 模型与实际 wire 证据分开。私有 hub 中的 www.baidu.com 查询与
203.0.113.7 应答为明确标注的封闭夹具，不是公共 DNS 实测结果。每个 interrupt 模式
分别启动允许 TCP53 和只授 HTTP80 的镜像，各 fresh/reboot 两次；保留原 Ring3、
Shell、块 IRQ、DMA 回收和重启持久化场景。独立 Python oracle 核对原帧 checksum、
UDP 问题及 TC、TCP 双向握手和长度帧、完整 DNS 记录、用户结果、逐帧费用与最终零引用。

范围边界：本增量不包含用户库的持久/流水线 TCP、用户 EDNS、DNSSEC、可信系统熵、
缓存、NSS、系统解析配置或通用网络服务。原 Rust 核心已有的持久流水线及 EDNS
不能作为这些用户态能力已经完成的证据。

2026-12-02 增量索引：显式用户态持久/流水线 API 的实现和独立正式集成门
见 ../pipeline/README.md；其Ring3/wire验收须由自身正式JSON及独立verify证明，不能借用本回执。

## 2026-12-02：显式 EDNS resolver 开发增量

新增 el_net_resolve_edns_config。配置 el_net_dns_edns_config 将原六字段 transport
与独立 edns 组合；报告 el_net_dns_edns_report 分别保存原 transport 计数和最终一次
EDNS 解析元数据。原 el_net_dns_config 布局、el_net_resolve_config 的 512 字节默认值、
UDP-only 旧入口与原 syscall49/Service 授权门保持原意。

调用者显式给出 udp_payload=512..1232、dnssec_ok=0/1；scratch 至少容纳广告的 UDP
大小，仍不得超过 65535 字节。无效配置或 scratch 小于广告值时，在打开 UDP 前失败。
UDP 接收长度采用广告值，且不超过原 1472 字节单次传输门。重试、TCP53 查询和
应答、TC 完整问题验证统一采用 EDNS 入口；两条传输共用原绝对 deadline，最终
一次 UDP/TCP 接收跨过 deadline 也返回 TIMEOUT。TCP 每次读写仍最多 1472 字节。

BADVERS、非零 EDNS version、完整但畸形的 OPT/选项等错误不会因 TC 被吞掉；
没有自动退回无 OPT 查询的分支。正常未携带 OPT 的响应仍按 EDNS 兼容规则接受，
这不等于自动降级或重新发起 legacy 查询。DO 只请求记录，响应 AD 位也不证明签名。
本模块不进行 DNSSEC 验证，不接入 NSS 或持久/流水线 EDNS。

可执行入口为 tools/network/user_dns_edns_resolver_acceptance.py，默认仅进行 native
syscall 模型、必要性反例及严格 freestanding ELF 链接；该 ELF 不是已启动应用。
--runtime-source 可指定只读的原 SDK runtime.c，连同其 elara.h 和 compiler_memory/mod.h
一起冻结 SHA；不得复制或构造兼容 adapter。默认使用当前树的原 SDK runtime.c。
--output-dir 必须是 target 内尚不存在的目录；--verify-receipt 只读重验原始 JSON。

验收计数：resolver 57 场景/15787 断言、15 个编译成功后命中指定断言的反例；
回归 EDNS parser 103/10 反例/8192 hostile、pipeline 78/8 反例、原 resolver 20、
原 NET 5 组/8192 hostile、fixture 26、生产服务端模型 4/502，以及原关闭顺序和
拆写诊断两项反例。总计 35 个必要性反例。它们均为模型或构建证据，fresh_boots=0，
公共 DNS 连接数为 0；不能外推为 Ring3、抓包、公共 DNS 或完整网络子系统验收。

同批生产截止时间修复单独计入：原 UDP resolver 在最后一次 receive 返回时若已到
deadline，曾可能交付成功。共用 worker 现于 receive 前和非负返回后检查同一 deadline；
原 legacy API 与新 EDNS API 两侧均有 UDP_LATE 正例和恢复旧行为后命中各自断言的
反例。原 20 场景及既有历史回执不改计数、不覆写原始字节。

统一集成保留一份 resolve_wire；公开入口显式选择 query/answer/truncated 回调，
使未使用的 EDNS 不被普通 DNS 程序链接。failed/closed 只增加 noinline，
函数体、权限、关闭和绝对 deadline 不变。DNS 的 equal 同样仅禁止重复内联。
这不是扩大容量或删功能；原 NSS 实际程序 16320 字节，原 16 KiB 门保持。
同源正式入口及证据边界以 docs/network.md 顶部“用户态显式EDNS与原NSS兼容集成”为准。
