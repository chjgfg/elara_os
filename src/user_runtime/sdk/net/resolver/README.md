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
