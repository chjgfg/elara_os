# 受权 DHCP 控制客户端

本目录提供 freestanding x86-64 用户程序 netcfg，通过 syscall49 op8 调用原 Network/Service 的 DHCP 状态机。它不调用 Windows 或宿主网络 API。

- 命令：netcfg dhcp status、start、stop、poll、acquire [timeout_ticks]。
- 独立内核授权 authorize_dhcp(runtime,pid,完整接口ID,可信Config) 限定一个接口及固定参数；socket/query 授权不带配置写权。没有默认授权。
- status 只读；start 不等于完成获取；poll 通过原 DISCOVER/OFFER/REQUEST/ACK、backend 接受及 ARP 等待门。只有实际 Bound 且已有租约、控制返回后的原 tick 未回退且严格小于原绝对截止时，才报告 acquire 成功。
- acquire 使用原 Runtime 的绝对 tick deadline，默认6000 tick、上限30000 tick；每次等待最多10 tick。当前裸机 tick 为10ms，但客户端不向 Service 提供时间，Service 由原内核驱动循环 advance 单调毫秒时间。
- 控制回执固定256字节，先校验/pin用户输出，再按原 Runtime/IoShaper 收费。已经准入的失败也保留成本，原 DHCP 线路流量另走既有 Session/Runtime/IoShaper。
- grant 随原进程继承；退出仅删授权，不停止共享接口租约。多个继承者共用每接口 XID 后继记录；耗尽拒绝而不回绕。可信核心不得在控制器不可见时另行重启同一 DHCP 客户端。
- acquire 超时/中断不会偷偷撤销租约；需要撤销时显式执行 stop。DNS 输出仅为租约候选，未安装到 NSS。
- acquire 只是一次获取，不是常驻服务；长期 T1/T2 续租仍须原可信驱动循环持续 poll，或由另一个长期受权进程负责。
- 每条输出记录先在固定256字节缓冲中完成，再一次调用原 syscall1 write。短写、零写、Again、中断或其他写错误均返回23，不重试残尾或继续后续行。这里证明用户程序的记录边界，不代替内核日志接收端的并发保证。

原生模型测试验证实际 SDK/参数解析/输出及等待逻辑；不声称真实 Ring3、NIC、DHCP服务器已验收。主会话另接镜像、真实 Shell 授权和 QEMU 验收。

主集成入口为 python -X utf8 -B -u tools/network/config_ring3_acceptance.py --full；独立回放使用 --verify-receipt docs/network-config-acceptance-2026-12-02.json。只有正式回执 milestone_passed 且独立回放通过，才认领真实 Shell 获取/停止和原 DHCP/ARP 线路执行。该镜像只授查询与控制，未授权普通 TCP/UDP；不是 DHCP 后 HTTP 或 NSS 自动发布、长期租约 daemon 的验收。

输出专项验收入口为 python -X utf8 -B -u tools/network/output_record_acceptance.py --before-commit 023c84d60ae40027520ec8d78e6759dc7abe7802 --out-dir target/network-output-record-final；与 ip 共用同一条记录边界，包含历史真实 emitter、分片写、接受短写六个必要性对照及两个真实 ELF 构建。基础 op8 的完整 Rust/原生验收入口仍是 tools/network/dhcp_control_acceptance.py。

2026-12-02 截止时间修订：旧版 Bound 分支可以绕过控制调用返回后的时钟检查，调度延迟可能让到期回复被误报成功。现有调用前、控制返回后、等待前均检查同一个绝对截止时间，不重置等待窗口；到期或时钟回退不会显示 Bound/lease，也不追加 sleep 或控制重试。超时仍不撤销共享租约。新专项入口为 python -X utf8 -B -u tools/network/dhcp_deadline_acceptance.py --before-commit 7fb2acbe807739164550a5754f1d6d29b00601fd --out-dir target/network-dhcp-deadline-final；它执行真实历史命令及移除新鲜读时钟、放宽截止相等条件、移除回退门四个必要性对照。原生情景同时覆盖截止前 Bound、截止时/后 Bound、调用内回退、跨截止预算等待及截止前中断。输出专项的历史对照只恢复原 emit 函数，保留当前命令和截止检查，防止其他旧逻辑掩盖输出守卫。
