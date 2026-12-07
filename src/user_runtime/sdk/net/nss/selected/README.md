# 显式选择固定 DNS 或 DHCP DNS 的用户态 NSS

入口为 `selected.h`。本目录只选择 DNS 来源并适配原 DHCP bound resolver；
配置读取、hosts/resolv.conf 解析、名称校验和 sources 顺序仍由上级原 NSS 唯一实现负责。
没有第二份 Runtime、VFS、权限、UDP 实现、宿主配置导入或默认服务器。

Elara 只读启动卷的 `/etc/nss-dns.conf` 必须明确包含一条指令：

```text
fixed
```

或者：

```text
dhcp 1 0
```

接口为 1..4，DNS slot 为 0..1。总计至多 64 ASCII 字节；允许首尾空格/tab、
一个末尾 LF 或 CRLF，不支持多条指令、注释、默认值、环境覆盖或隐式 slot 回退。
缺失、无权限、格式错误、读取/关闭失败都会使加载状态不可用。

`el_net_nss_selected_load` 保留原 NSS load 的 server=0、端口、nonce、scratch、
VFS 256 字节分片和绝对 deadline 约束。fixed 读取原 resolv.conf；dhcp 完全跳过
该文件，只在实际走到 DNS source 时调用原 `el_dns_lookup_applied`。调用者显式给出
重试次数 1..8 和非零 retry_ticks；DHCP 只接受 UDP_ONLY，不能默默丢弃 TCP 策略。

`el_net_nss_selected_load_dhcp` 是同一配置装载核心的 DHCP-only 入口；
完整校验 selector 后，若模式不是 DHCP，在读取 sources 前返回 INVALID。
它继续加载 nsswitch.conf 和所需 hosts，但不读取 resolv.conf，也不把固定 DNS
解析器链接进 DHCP-only helper。通用 load 的 fixed/DHCP 行为和权限门保持。

`el_net_nss_selected_resolve` 保留固定模式普通 DNS 能力；
`el_net_nss_selected_resolve_udp_only` 明确拒绝 TCP policy。
`el_net_nss_selected_resolve_dhcp` 是受原 16 KiB 装载约束的 DHCP worker 入口，
明确拒绝 fixed。共享 source worker 和 DNS callback，不复制解析或遍历代码。
混合 fixed/DHCP 单 ELF 首轮实际超限；专用 DHCP worker 通过，不意味着混合 CLI
也已通过。交互 CLI 采用同 Runtime/权限/绝对 deadline 下的 dispatcher 和分离 helper；
其正式交付须通过 `tools/network/dhcp_shell_nss_mainline.py` 的同源 native、
fixed dispatcher 和 DHCP 租约来宾聚合门，不能由本节历史专用 probe 代替。

报告内嵌完整原 `el_net_nss_report` 和 `el_dns_lookup_result`，保留 cause、stage、
retirement、绑定状态、原 errno、operation/close 返回值、完整 identity 和调用计数。
`lookup_attempted=0` 表示本次没有 DNS lookup；literal/files 不打开 DNS handle，
也不产生 publication identity。只有 kind=ADDRESS、retirement=CLOSED、
binding=APPLIED_PUBLICATION 的 DHCP 结果可以交付地址。只有真正 DNS NO_ADDRESS
能继续下一个 source；UNAVAILABLE/BLOCKED/STALE/FOREIGN/NO_SERVER/关闭失败等
不得变成 NO_ADDRESS 或悄悄转向固定 DNS。只在函数返回 OK 时使用输出地址。
调用期间配置和所有调用者存储不得重叠或并发修改。

## 验收入口和证据边界

较新 IPv6/DHCP/RX 主线的聚合集成入口为仓库
`tools/network/nss_selected_integration.py`。它另跑原固定 NSS 的允许/拒权和
初启/重启四次完整来宾，以及 selected 两次新盘完整来宾；selected 的两次
不冒充持久卷重启。每次 selected VM 返回后立即保存完整原始观察，统一验证器
同时核对完整 Ring3/Shell/双核/IRQ/块设备/CPU 上下文及 DMA 门。正式完成状态
以 `docs/network-nss-selected-acceptance-2026-12-03.json` 和同源只读复验为准，
不存在或未通过时不认领主线交付；下文首次分支结果仍只属于自己的冻结源码。

```powershell
python -X utf8 -B -u tools/network/user_nss_selected_acceptance.py --out-dir target/network-nss-selected-native-new --application --separate-objects
python -X utf8 -B -u tools/network/user_nss_selected_ring3_acceptance.py --out-dir target/network-nss-selected-ring3-new --mode intx
python -X utf8 -B -u tools/network/user_nss_selected_ring3_acceptance.py --verify-receipt target/network-nss-selected-ring3-r1/acceptance.json
```

输出目录必须是不存在的 target 子目录。native 使用真实 SDK/解析器/适配器，
只建模原始 syscall；保留原 bound resolver 的独立回归和指定业务断言反例。
原 NSS 42 场景和 8 反例仍用原 `user_nss_acceptance.py` 回归，不能由新测试代替。
freestanding 编译按 TU 对 bound transport 禁用自动内联，其他 TU 仍按 Oz；
没有改变 C 行为。严格检查原 16 KiB、W^X、无 PT_INTERP/DT_NEEDED/undefined 和仅 _start 导出。

Ring3 专用 probe 使用真实 Elara VFS 的 DHCP 选择文件、nsswitch.conf、hosts，
resolv.conf 被故意设置为无权限且内容非法。私有 QEMU user 后端获取 DHCP，
通过原绑定权限解析 `www.baidu.com`；停网撤销发布后，同一个 NSS config 必须
得到 UNAVAILABLE 且不再发包。独立 oracle 检查原始网卡帧、DHCP DORA、真实 DNS
问题/应答及其地址归属，加入校验和合法的停网后帧和假结果反例。

这不是 getent/curl 已接入、混合模式 CLI、物理网卡、DNSSEC、TLS/HTTPS 或公网源站
连通性验收。真实 DNS 事务可能返回特殊用途地址，不能据此声称百度源站可达。
所有网络只经 QEMU user 后端，不修改 Windows 网卡、DNS、路由、防火墙、代理、服务或驱动。

2026-12-03 本批实测：selected 81 项调用场景、总计 2093 检查，包含单独打印的原 bound
resolver 58 场景/1076 检查；4 个新反例均先编译成功后在指定业务断言失败。
旧 NSS 42 场景/8 反例及记录边界 9 场景通过；EDNS NSS 60 场景/1269 检查、原
EDNS resolver 57 场景/15787 检查及合计 33 反例回归通过。专用实际来宾 ELF 为
16216 字节；INTx 两次完整内核启动 exit33，原始网卡事务及停网后零发送重放通过。
该批未启动 MSI-X selected 探针。完整网络能力账本仍以仓库 docs/network.md 为权威，
不得把这些限定证据升级为整个网络模块完成。

首次 Ring3 runner 已完成两次 boot 和 wire 检查并写下原始回执，但最后 Python
JSON 往返比较把 oracle 的 tuple 与 JSON list 相比而报错。只修复序列化表示并新增
只读重放；原执行 runner 按回执中的源 SHA 保存在同批 frozen-runner.py。验证器
核对其 SHA、全部其他源码和工具不变，并逐函数 AST 确认 users/disk/boot/controls
及做 tuple/list 归一化后的 wire 完全相同；不重复启动，也不改写原始回执。
