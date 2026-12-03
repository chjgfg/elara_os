# 用户态 DHCP 持续驱动主体

本目录提供 freestanding x86-64 程序 netd。service.h / policy.c 是无系统调用的显式状态策略，mod.c 只通过原 SDK DHCP op8、原 Runtime ticks/sleep 和继承的输出句柄驱动。它不创建 Runtime、线程或宿主网络连接。

- 启动先 Status：已有共享状态直接 Poll；只有 Disabled 才 Start。竞争 Start 返回 Busy 时重新 Status，不 stop/start 重置 XID。
- Bound 后仍持续 Poll，驱动内核已有 T1/T2；ApplyBlocked 明确报告为退化并继续有界 Poll，不冒充获得新地址。Attempts/Identity/ServiceClock 耗尽分别报告，返回75并交由未来监督器处理，不自行清空内核状态。
- 每轮至多等一个原 Runtime tick，绝不把服务毫秒当作 tick。服务时间仍只由原内核 advance 提供；本程序不向内核传时钟或修改可信 DHCP 参数。
- 原 ticks 在控制前、控制返回后、输出后及 sleep 返回后检查不回退；服务毫秒单独检查。sleep 成功却未到原绝对 wake 时显式失败，不自旋。tick 溢出拒绝。
- 默认持续运行；netd --until-tick N 使用调用者指定的绝对停止边界供受控运行。netd --for-ticks N 在本次调用首次原时钟读数上检查加法溢出并锚定一个绝对边界，之后不重置；首次控制前的时钟倒退也拒绝。控制返回已达边界时不再发布 Bound 或追加等待；预算拒绝、调度延迟不会延长边界。0 是立即结束，非法参数在控制前拒绝。
- 中断返回130；其他控制/时钟/等待错误返回1；输出短写、零写、Again、中断或失败返回23；每条记录一次原 raw write，不重试残尾。所有退出都不发送 Stop，不撤销共享租约。
- 状态变化才输出有界整行，包含原 tick、服务毫秒和 XID。DNS 始终标 nss=unchanged；未发布系统 resolver。

native_tests.c 编译实际 SDK、策略及事件循环，仅把原始 syscall 换成模型。模型租约状态用于检查持续 Poll、T1/T2 调度、绝对停止、退出重启等用户态逻辑，不代表真实 DHCP 报文、Ring3、NIC、守护进程启动监督或系统 NSS 已验收。原核心状态机与权限、预算、DMA 契约仍由既有 Rust/整机验收负责。

复现命令：

    python -X utf8 -B -u tools/network/net_service_acceptance.py --out-dir target/network-net-service-final

runner 执行实际 SDK 原生测试及17个摘门必要性对照，构建不超过16KiB的真实 netd.elf（只构建，不执行），核对x86-64 ET_DYN、可执行段内的真实入口、无宿主解释器或DT_NEEDED库，并写入可往返导入的 JSON 回执。源码冻结范围明确为本模块、全部SDK源码和本runner，不冒充全内核冻结。构建和回执仅在指定 target 子目录；已有回执拒绝覆盖。

真实来宾入口为 tools/network/net_service_integration.py --full；只读重放使用 --verify-receipt docs/network-net-service-acceptance-2026-12-02.json。它在原配置镜像中打包真实bin/netd，通过Shell启动三次独立前台进程，检查首次DORA/ARP、退出重启保留租约、Stop撤销地址与路由后再次获取；允许/拒绝两镜像各初启重启。正式JSON不存在或未独立重放通过时，不认领Ring3通过。net_service_wire.py是独立UART/报文验收器，--self-test只构造合成记录，不构成真实启动证据。

新增真实租约生命周期验收由 `tools/network/netd_renewal_acceptance.py` 驱动独立 Ring3 `net_renewal` 启动真正的 netd；覆盖受控10/40秒wire租约下的T1单播续租、T2广播重绑定、NAK/到期撤销与重新获取，并核对旧applied-DNS身份、UDP绑定和旧发送失效。第五次真实摘门只在target私有netd ELF省略Bound Poll，要求应用返回215而原完整内核仍正常完成。同源正式回执为 `docs/network-netd-renewal-mainline-acceptance-2026-12-04.json`；此门不缩放生产时钟，不是长时间常驻验收。

尚未完成：独立服务PID与Shell管理grant隔离、退出监督/有界重启、失效IoOwner与全局过期推进接线、IPv4 TCP丢失后的家族级退休和恢复、租约落盘、文件NSS自动发布及长时间常驻运行。applied DHCP DNS查询/原子UDP绑定已由各自里程碑接入，不能继续笼统写成“DHCP DNS均未实现”。当前受控netd不代表完整常驻网络服务，不能把本程序主体完成报告为用户态网络服务整体完成。
