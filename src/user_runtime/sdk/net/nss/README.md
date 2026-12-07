# 用户态有限 NSS 与固定配置

显式选择固定 DNS 或 DHCP DNS 的新入口及证据边界见 [selected 子模块](selected/README.md)。
原固定配置、普通/UDP-only/EDNS API 保持独立；selected 的历史专用 DHCP worker 来宾证据
不能外推为交互 getent/curl。新的 dispatcher/helper 接线以网络账本顶部的
DHCP Shell NSS 同源聚合门为准，不证明 HTTPS 或公网源站连接。

入口为 `el_net_nss_load` 和 `el_net_nss_resolve`，类型声明集中在上级 `net.h`。实现不分配内存，不读取宿主 Windows 配置，不修改主机网络。

## 配置与边界

`el_net_nss_load` 通过原 SDK `el_open` 路径规范化、原 VFS open/read/close 和原文件权限门，读取 Elara 内部固定的 `/etc/nsswitch.conf`，再按策略读取 `/etc/hosts`、`/etc/resolv.conf`。调用者提供 DNS 的本地 UDP/TCP 端口、绝对 deadline、nonce 和显式 TC 回退策略；输入 transport 的 server 必须为零，唯一服务器来自配置。没有环境变量覆盖或隐含特权服务。

支持下列有限格式，行尾可用 `#` 注释：

```text
# /etc/nsswitch.conf；还支持 dns files、files、dns
hosts: files dns
# /etc/hosts；总计最多 16 个规范名/别名
203.0.113.9 local.elara local-alias
# /etc/resolv.conf；只支持一个 IPv4 nameserver
nameserver 10.0.0.2
```

名称保留原始标签结构通过已有 DNS 查询门后，才剥一个末尾根点；大小写统一为小写。双末尾点不能被预处理接受，hosts 加载和 lookup 共用同一校验门。矛盾别名、重复 source、未知 source、多个 nameserver、未知 resolver 选项、IPv6 配置、超限文件及超过 16 个名称均明确报错，不能默默截断。仅加载策略实际需要的文件。load scratch 为 512..4096 字节；resolve scratch 为 512..65535 字节。普通 VFS read 每次最多 256 字节，与网络 syscall 的 1472 字节边界分开。缺失配置、权限错误、非法格式和超时会使整个配置不可用；`ready` 只在全部成功后置位。部分读取、AGAIN、关闭失败和配置 I/O 都受原绝对 deadline 及原 VFS 授权限制。

解析顺序为：有效 IPv4 字面值直接返回；否则按配置执行 files/DNS。只有 DNS 的 `EL_NET_NO_ADDRESS` 可以继续下一个 source；网络权限、超时、解析错误不能偷偷退回 files。DNS 仍分别要求原 Service 的 UDP53 和 TCP53 授权，HTTP80 授权不能代替 TCP53。nonce 是调用者输入，不宣称系统熵。

## 复现与证据分级

统一集成时另发现DNS探针分次写诊断记录可被NIC日志插入，来宾exit33不能代替wire通过。探针现将整行记录在256字节内一次提交，短写/超长/残缺记录失败；新增9项原生边界及未修改旧实现的编译成功后指定失败对照，严格wire判据保持。正式入口为仓库的 tools/network/user_nss_integration.py；记录模型不能替代其四次实际完整启动。

从仓库根执行：

```powershell
python -X utf8 -B -u tools/network/user_nss_acceptance.py
python -X utf8 -B -u tools/network/user_nss_acceptance.py --native-only --output-dir target/network-user-nss-canonical-fix
python -X utf8 -B -u tools/network/user_nss_acceptance.py --verify-receipt target/network-user-nss-canonical-fix/native.json
```

原生 42 项检查使用真实 SDK `el_open` 路径包装及建模 syscall；它们不是 Ring3 证据。另有 8 个移除关键防线的必要性反例，要求编译成功且在指定断言失败，其中单独摘掉普通 VFS read 的 256 字节分片，或在 DNS 标签校验之前剥根点，都必须失败。完整模式在私有 QEMU hub 中运行配置允许/拒绝两份镜像，各执行 fresh/reboot，共 4 次原完整 Ring3 启动验收。拒绝镜像把 Elara 启动归档的 resolv.conf 权限设为零，必须经原 VFS 返回 -13，部分配置不可解析，且显式分界前无网络帧。之后的 `RING3_NSS_INDEPENDENT_DIRECT_PROBE_BEGIN` 是独立直接 DNS API 回归；不得把它归因于被拒绝的 NSS。允许镜像验证 files、literal 零网络以及来自 resolv.conf 的 DNS TC/TCP 回退。

`www.baidu.com` 是私有 hub 的明确夹具名称，响应 203.0.113.7；这组验收不连接公网、不证明访问百度。线端检查独立核对 DNS 身份、TCP 长度帧、原始包校验和、逐帧费用和最终零引用。探针仍严格保留原 16 KiB ELF 装载门、W^X 和原启动归档容量；仅对该体积受限探针禁用自动循环向量化，保留相同 C 行为。

本里程碑不是完整 Linux NSS、UID/GID 权限系统、通用系统网络配置服务或全功能 resolver。显式用户态持久/流水线 TCP 的实现和独立正式集成门见 ../pipeline/README.md，尚未接入 NSS，不能借本NSS回执认领其Ring3/wire验收。原 NSS API 仍使用普通 DNS；下述显式 EDNS 接口只有独立 native 开发证据。DNSSEC、可信系统熵和缓存仍未实现，不能借内核已有功能外推完成。

2026-12-02 复审修订：旧版先剥根点，再调用允许一个根点的 DNS 门，错误接受 `local.elara..`。原源码加回归时该断言实际失败；修复后新增双末尾点加载/lookup 拒绝和单末尾点、大小写等价正例，原生总数由 36 增至 42，必要性反例由 7 增至 8。旧版 4 次 Ring3 回执保留并绑定旧源码，不冒充此次修复的启动证据；新回执使用独立输出目录，统一集成后须按同一源码重新运行完整模式。

## 2026-12-02：显式 NSS EDNS one-shot 开发增量

新增 `el_net_nss_edns_load` / `el_net_nss_edns_resolve`，类型和原型在上级
`net.h`。`el_net_nss_edns_config` 内嵌原 `sources` 配置与按值复制的 `edns`；
`el_net_nss_edns_report` 内嵌原 `transport` 报告与最后一次 DNS 尝试的 OPT
元数据。原 NSS 类型、布局、入口和普通 DNS 行为保持不变。内部只复用一份
source 遍历逻辑，显式模式调用原 `el_net_resolve_edns_config`，没有第二套
VFS、Runtime、预算、线程或默认授权。

load 输入为 `el_net_dns_edns_config`，其中 `transport.server` 必须为零；
唯一 IPv4 DNS 地址仍从原 `/etc/resolv.conf` 取得。调用者明确指定
`udp_payload=512..1232`、`dnssec_ok=0/1`，无效 EDNS 配置在打开配置文件前
拒绝。其余配置、原 256 字节 VFS read 分片、绝对 deadline、完整加载后
才置 ready，以及固定文件权限错误全部复用原 load。重载失败会清除可用状态，
不能继续使用上一次加载的配置。不要重叠配置、report、scratch 或输出存储，
不要在调用期间并发修改配置。

resolve 仍按原策略处理 IPv4 字面值、files 和 DNS。仅 DNS `NO_ADDRESS`
可以继续下一个 source；权限、超时、BADVERS、畸形 OPT 等错误立即返回，
不得降级到普通 DNS 或利用 files 隐藏 DNS 错误。UDP53 和 TC 后的 TCP53
仍各需原 Service 授权，HTTP80 权限不能代替 TCP53。TCP 重查仍携带相同
显式 OPT；无 OPT 的兼容应答可接受，但不会触发无 OPT 重新查询。

每次调用先清 report。files / literal 命中不打开网络连接，OPT 字段为零；
如 DNS 返回 NXDOMAIN 后 files 命中，`transport.source` 为 FILES，原 DNS
报告及 `edns.rcode=3` 保留为该次尝试记录。OPT、DO、AD 或成功返回均不代表
DNSSEC 签名验证。仅成功时使用 IPv4 输出。load scratch 仍为 512..4096，
resolve scratch 为 512..65535；仅真正走 DNS 时才要求 scratch 容得下广告
UDP payload，files / literal 不凭 EDNS 广告大小扩大内存需求。

独立命令：

```powershell
python -X utf8 -B -u tools/network/user_nss_edns_acceptance.py
python -X utf8 -B -u tools/network/user_nss_edns_acceptance.py --verify-receipt target/network-user-nss-edns/native.json
```

旧开发树可用 `--runtime-source` 指定已有原 SDK runtime.c；runner 同时冻结
其 elara.h 和 compiler_memory/mod.h，不生成兼容 adapter。所有编译物与
回执仅写入 target 下的全新目录，拒绝覆盖旧证据；JSON 独占写、fsync 后
回读，并绑定实际执行的本批 EXE、必要性反例 EXE 和严格 ELF 的 SHA。

新 native 为 60 场景、1269 断言，10 项必要性反例均须编译成功后命中指定
业务断言；另回归原 NSS 42 场景/8 反例、EDNS resolver 57 场景/15787 断言
及其 15 反例。合计 33 项反例，不把编译失败当作防线有效。原 NSS runner
的第六项曾指向重构前的 `el_net_dns_truncated` 调用；统一集成将旧 runner
与本独立 runner 均指向当前 `truncated_for` 生产门，并保留函数引用以避免
unused 编译错误。沿用原 `resolver/tests.c` 的 `resolve(WRONG_QUESTION)`
业务断言，不改原测试、阈值或历史回执。

严格 freestanding ELF 真实链接新 load/resolve 与原 SDK runtime，保留原
16 KiB、W^X、无 PT_INTERP / DT_NEEDED / undefined 门；ELF 未启动。证据
仅为 `native_development_passed`，`fresh_boots=0`，公共 DNS 连接数为零。
www.baidu.com / www.youtube.com 仅为封闭模型夹具。未修改 Windows 网络配置。
本批不认领 Ring3/wire、公网 NSS、命令链 NSS、DHCP 发布、自动刷新、持久
NSS pipeline、AAAA、DNSSEC 或 UID/GID 权限系统已经完成。

统一集成将 DNS 选择放在公开入口的私有 callback 中，source 遍历仍只有一份；
普通 NSS 不再因共用 worker 引用 EDNS 实现。配合 resolver/DNS 三处函数体
不变的 noinline，原真实 NSS 从 18320 字节降为 16320 字节，严格 16 KiB、
W^X、无解释器/动态依赖/未定义符号门保持。完整门中的四次原 NSS 启动仅为
普通 DNS/VFS 兼容证据，不能作为 EDNS 启动或 wire 证据。统一正式入口与
是否交付以 docs/network.md 顶部“用户态显式EDNS与原NSS兼容集成”为准。
