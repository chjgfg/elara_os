# DHCP DNS 可信发布核心

入口为 [typed API](mod.rs)，调用点在 [原 Service](../mod.rs) 和
[DHCP 管理门](../dhcp/mod.rs)。协议与权限测试在 [tests.rs](tests.rs)，复现入口为
[dns_publication_acceptance.py](../../../../tools/network/dns_publication_acceptance.py)。
本文件是这一增量的能力说明；系统网络总账由集成方在合入时同步。

## 本增量提供的能力

- Service::dns_snapshot(interface) 仅从同一 Network 的 State.lease 派生 DNS 配置；
  candidate 在 ACK、探测或资源阻塞阶段均不能发布。
- DnsSnapshot 明确区分 Ready、Unavailable 和 Blocked。无 DHCP、无 DNS、尚未获得
  租约、NAK/到期和永久失败有独立原因；接口失效、链路失效、候选未应用、配置不一致、
  时钟尚未对齐或代际耗尽明确阻塞，不选择公共 DNS 作为回退。
- DnsPublication 的字段只能由发布者构造，绑定 Service 发布者身份、完整
  InterfaceId、不回绕代际和完整已应用 Lease。相同地址变更 DNS、相同 DNS 更新
  租约期限均产生新代际。稳定读取不推进代际；DNS 恢复成旧地址也不恢复旧票据。
- validate_dns(ticket) 对当前身份重新检查，明确返回 Current、Stale、ForeignService、
  Unavailable 或 Blocked。可信消费者在准入新解析工作前必须重新验证；票据的副本本身
  不能延长租约，也不能授权网络访问。
- 续租、重绑等待及候选应用阻塞期间，若旧 applied lease 仍然有效，继续发布旧 DNS，
  DnsUpdate 分别标记 Renewing、Rebinding 或 CandidateBlocked。候选成功应用后
  才换代；NAK、到期或 stop 立即撤销旧配置。
- 既有 advance、DHCP start/poll/stop 和入站处理完成后，刷新已观察的发布状态。
  这能记录两个 DNS 查询之间发生的撤销或变更。原 Service 的 Session 方法是私有的，
  外部不能借出其中 Network 绕过刷新。新增的可信配置修改门也必须执行这一刷新。

## 时间、权限和成本

调用者必须先通过原 Service::advance 推进可信单调时间。读取或验证 DNS 不接受用户
提供的时间、不主动 poll DHCP；将已有租约的同一 Network 移入新的 Service 后，时间
尚未对齐时返回 ClockBeforeLease，旧 Service 的票据始终返回 ForeignService。
时钟/入站 I/O 仍共用原 Service 和原 Runtime，没有创建第二套 Runtime。

每个 Service 固定增加 368 字节 Publisher 存储，包含 4 个接口槽；每张票据 96 字节，
单个内部 Entry 为 80 字节。这是本机 x86-64 实测布局。刷新最多扫描 4 个既有观察记录，
无堆分配；单接口代际耗尽后该槽永久阻塞，旧票据同时失效。全局发布者身份同样使用
checked 原子递增，耗尽时 Service::new 返回 Again。

该入口属于可信 Rust 接线层，没有新增 syscall、SDK 或用户态授权，也没有改变原 query、
DHCP control、UDP/TCP socket 的权限门和共同 I/O 预算。trusted 指发布的是本地已经
应用的租约，不代表 DHCP 报文已获得密码学认证。

## 复现与尚未接线的部分

在本仓库执行：

    python -X utf8 -B -u tools/network/dns_publication_acceptance.py --out-dir target/network-dns-publication-final

runner 从实际 Cargo JSON 唯一 smoltcp artifact 核对 Cargo.lock、六个 features 和精确
rlib；对共享源码闭包冻结哈希，执行真实 Rust Network/Service/Runtime 测试、no_std
构建及生产门的必要性对照。对照源码只驻内存，产物与正式回执只在指定 target 目录。
--quick 只用于开发，不产生正式验收回执。

本增量没有将配置装进 Rust Resolver，没有自动关闭或重建已有 DNS UDP/TCP channel，
没有提供 NSS/系统解析 syscall、netd 监督器接线或真实 Ring3/NIC 验收；既有进行中查询
需要后续消费者在发送及完成边界使用票据撤销。没有改动宿主 Windows 的网卡、路由、
DNS、代理、防火墙、服务、驱动或注册表。
