# 用户态有限 NSS 与固定配置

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

本里程碑不是完整 Linux NSS、UID/GID 权限系统、通用系统网络配置服务或全功能 resolver。显式用户态持久/流水线 TCP 的实现和独立正式集成门见 ../pipeline/README.md，尚未接入 NSS，不能借本NSS回执认领其Ring3/wire验收。用户 EDNS、DNSSEC、可信系统熵和缓存仍未实现，不能借内核已有功能外推完成。

2026-12-02 复审修订：旧版先剥根点，再调用允许一个根点的 DNS 门，错误接受 `local.elara..`。原源码加回归时该断言实际失败；修复后新增双末尾点加载/lookup 拒绝和单末尾点、大小写等价正例，原生总数由 36 增至 42，必要性反例由 7 增至 8。旧版 4 次 Ring3 回执保留并绑定旧源码，不冒充此次修复的启动证据；新回执使用独立输出目录，统一集成后须按同一源码重新运行完整模式。
