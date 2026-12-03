# TCP4 接收 wire 费用归属

## 主线组合验收入口

与 connected、未分片且精确 peer 的 UDP6 RX 一起集成时，使用
`tools/network/rx_mainline_integration.py`，固定原 1002 项共享身份并新增
TCP4 13 项、UDP6 2 项。它顺序运行 1017 项共享测试、三个 no_std、
全目标 Clippy、五个原生摘门失败，以及五组各两次成功启动和两个
指定硬件失败。构建复用现有 D 盘缓存，仅将实际执行的最终产物留在
本批输出内。准备阶段要求当前 HEAD 为已交付 ping 基线。

正式回执为 [主线组合回执](../../../../docs/network-rx-mainline-acceptance-2026-12-03.json)，
实际状态以该文件和独立复验为准。已存在完整本批输出后的只读复验命令：

```powershell
python -X utf8 -B -u tools/network/rx_mainline_evidence.py --output target/network-rx-mainline-r3 --verify-receipt docs/network-rx-mainline-acceptance-2026-12-03.json
```

该复验不启动 VM，检查冻结源码、真实构建命令、独立报文计费、完整
启动归档、原始记录和五种回执篡改拒绝。接收方向尚不覆盖 TCP6、
Echo、TCP 非 Established 状态、分片重组成本或网络多核分工。

本目录只处理已经连接且处于 `Established` 的 IPv4 TCP 报文归属，复用
`Service::ingest`、原 `Runtime::service_io` 和原 `IoShaper` 的准入/计费门。
它不新建 Runtime、不重新装配 TCP 接收队列，也不把 wire 费用等同于 CPU
成本或用户进程 `read` 数据受益。

## 实际生效条件

1. `Network::preview_tcp4_ingress` 只读检查原接口/link/filter/本地 IPv4、
   非分片、IP 和 TCP checksum，以及 `TcpRepr::parse` 的 header/option 门。
2. token 绑定接口实例、代际和 TCP epoch；池中本地/远端地址与端口四元组
   只能对应唯一的 active `Established` channel。多条候选显式返回 `Ambiguous`。
3. 唯一 TCP description 必须仍有引用、允许读、属于 TCP 且授权未撤销；
   再通过原 `socket_read_io_owner` 选择实际活跃、owned、可读的 Runtime 引用。
   creator 退出后的选择沿用原确定性继承持有者规则，write-only 不能代替。
4. observation 不是 permit。实际 ingest 仍先执行原 preflight，再向所选
   task 申请整帧 wire 预算。`Wait` 不消费 Budget、不推进协议、不交还 NIC
   descriptor；同一原帧获准后只收一次费用。原协议门处理重复数据，真实
   重发/重复 ACK 的每一帧分别计费。合法纯 ACK/窗口更新也计该连接的 wire 费用。

## 明确保留 worker 的分支

SYN、FIN、RST、没有 ACK、监听/pending、非 `Established`、未知/歧义四元组、
无可读持有者、撤权、foreign Runtime、旧接口或 TCP epoch、IPv4 分片和 IPv6
继续使用显式 worker 及原预算。类型 `TcpRxControl` 给出已识别连接的回退原因；
不将任意第一个候选或 creator 的过期 PID 当成资源所有者。

TCP6、监听/握手/关闭状态、分片重组成本、TCP CPU 成本、公平接收队列和
多队列/SMP 网络分工仍是后续范围。本增量不证明公网、HTTPS/TLS、DNSSEC
或完整网络子系统完成。

## 可复现入口

测试在本目录 `tests.rs` 和核心 `src/network/tcp/channels/ingress/tests.rs`；
专用真实来宾入口为 `tools/network/tcp_rx_acceptance.py`。命令必须在对应
工作树执行，`--output` 使用本树 `target/` 下未存在的新目录：

```powershell
python -u -X utf8 -B tools/network/tcp_rx_acceptance.py --stage native --output target/network-tcp-rx-owner/native-new
python -u -X utf8 -B tools/network/tcp_rx_acceptance.py --stage controls --output target/network-tcp-rx-owner/controls-new
python -u -X utf8 -B tools/network/tcp_rx_acceptance.py --stage guest --output target/network-tcp-rx-owner/guest-new
python -u -X utf8 -B tools/network/tcp_rx_acceptance.py --stage guest-control --output target/network-tcp-rx-owner/ack-control-new
```

来宾使用两个 QEMU 私有 hubport NIC，UART 只使用宿主 loopback。专用 C
fixture 通过 `ELARA_TCP_RX_PROBE` 替换原 `tcp_probe`，原 ELF 16 KiB 门、
原 parser、原启动验收及 Shell fixture 不变。不修改 Windows 网卡、DNS、
路由、防火墙、代理、服务、驱动或注册表。

证据应区分：严格编译成功、原生业务通过、摘门业务失败、真实双核 Ring3
启动、独立 wire 审计、集成并双远端核对。开发回执不是主线交付证明。
