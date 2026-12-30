# 用户态 DHCP 持续驱动主体

## 默认发行的手工期望协调（2026-12-30开发中）

默认发行用EL_NETD_MANUAL_APPLY和同进程原eager库，入口/错误与预算边界见[manual_apply](manual_apply/README.md)。实际原Read→期望文件→原Apply/Clear已经开发接线；旧EL_NETD_MANUAL_CONFIG只读profile及DHCP-only兼容profile保留。Ready只表示驱动存活，不是Applied或DHCP成功。下面旧profile边界不覆盖本节；正式状态以网络账本为准。

本目录提供 freestanding x86-64 程序 netd。service.h / policy.c 是无系统调用的显式状态策略，mod.c 通过原 SDK DHCP op8、原 Runtime ticks/sleep 驱动；前台模式使用继承的输出句柄，显式 `--supervised` 模式使用原服务管理 ABI。它不创建 Runtime、线程或宿主网络连接。

- 启动先 Status：已有共享状态直接 Poll；只有 Disabled 才 Start。竞争 Start 返回 Busy 时重新 Status，不 stop/start 重置 XID。
- Bound 后仍持续 Poll，驱动内核已有 T1/T2；ApplyBlocked 明确报告为退化并继续有界 Poll，不冒充获得新地址。Attempts/Identity/ServiceClock 耗尽分别报告，返回75并交由调用者或已配置的服务监督器处理，不自行清空内核状态。
- 物理链路丢失时，DHCP Poll 以 `progress=8` 返回可恢复状态，丢失原因 `loss=5`；netd 保留服务实例并按原 Runtime 单 tick 有界重试。链路恢复后继续 Poll，内核重新执行 DHCP；链路 down 已撤销旧 IPv4、路由、DNS publication 与旧 IPv4 TCP 句柄。真实 QEMU down/up 与再次 HTTPS 已由 `docs/network-https-link-recovery-acceptance-2026-12-12.json` 正式验收，私网 fixture 与公网分开记账。
- 每轮至多等一个原 Runtime tick，绝不把服务毫秒当作 tick。服务时间仍只由原内核 advance 提供；本程序不向内核传时钟，受管实例只可调整下述六个参数。
- 原 ticks 在控制前、控制返回后、输出后及 sleep 返回后检查不回退；服务毫秒单独检查。sleep 成功却未到原绝对 wake 时显式失败，不自旋。tick 溢出拒绝。
- 默认持续运行；netd --until-tick N 使用调用者指定的绝对停止边界供受控运行。netd --for-ticks N 在本次调用首次原时钟读数上检查加法溢出并锚定一个绝对边界，之后不重置；首次控制前的时钟倒退也拒绝。控制返回已达边界时不再发布 Bound 或追加等待；预算拒绝、调度延迟不会延长边界。0 是立即结束，非法参数在控制前拒绝。
- 中断返回130；其他控制/时钟/等待错误返回1；输出短写、零写、Again、中断或失败返回23；每条记录一次原 raw write，不重试残尾。所有退出都不发送 Stop，不撤销共享租约。
- 状态变化才输出有界整行，包含原 tick、服务毫秒和 XID。DNS 始终标 nss=unchanged；未发布系统 resolver。

受管模式新增固定 /data/netd.lease，记录160字节，包含格式版本、序号、接口显示索引、重新确认策略版本、历史租约字段及损坏校验。记录是非可信地址偏好，不能恢复旧单调时钟有效期、路由或DNS；新 op8 action4 仅在 DISCOVER option50 提供地址，仍需完整新 DORA、后端实际提交和原ARP冲突探测。服务器可以给出不同地址。显示索引不充当跨启动设备身份或授权凭据。

每份新租约复用原 /data 双快照事务一次写160字节；不变快照不写，失租写空记录，格式/长度/策略/校验错误回退普通DORA并以新记录修复。sync预算等待保留显式待同步阶段和原句柄，每tick只重试sync，不重复日志写；已提交待同步记录先完成，再提交最新失租空记录。I/O、短读/短写、权限、容量、sync失败或序号溢出退出78并隔离后续写，不报告持久化成功。文件仍受原Runtime预算、VFS授权与每文件4096字节限制。租约只提供地址偏好，独立的策略记录和生产可信时间分别验收；正式状态以唯一网络账本为准。

## 下次启动使用的 DHCP 策略

默认联网控制台执行下列命令。show 显示下次冷启动的值，set 不更换正在使用的策略，reset 保存默认值。

    run /bin/netd --policy-show
    run /bin/netd --policy-set 750 7000 3 2000 20000 321
    run /bin/netd --policy-reset

参数依次为初始延迟 0–1000 ms、重试间隔 1000–60000 ms、尝试次数 1–8、ARP 探测等待 1000–60000 ms、DECLINE 后等待 10000–600000 ms、路由 metric 0–65535。默认 `0 4000 4 1000 10000 100`。参数越界退出 2。控制台及其后代单独持有 `/data/netd.policy` 写权，通用数据目录写权不足以修改或替换它。原双快照日志内的 160 字节记录为 ENDP0001、LE64 长度、六个 LE64 字段、88 个保留零字节、前 152 字节的 FNV-1a 64。校验只检测损坏。缺失和损坏分别显示 missing-default、corrupt-default。写入、同步或关闭未确认返回 78，不能据此推断旧值仍在。受管读取遇预算等待按 tick 重试，I/O 错误退出 78。

受管 netd 在 Ready 前使用 syscall 49 op14，固定 64 字节请求和 256 字节输出，复用原 pin、预算及接口代际检查。精确进程的策略权不能随普通 DHCP grant 继承。Disabled 时装载策略，已有活动配置时重启只读当前值。相同配置可幂等应用，活动时改值返回 Busy。控制台命令只访问策略文件，不申请实时配置权。

`tools/network/dhcp_policy_acceptance.py --out-dir` 使用全新 target 子目录冻结默认内核、SDK、原生测试及工具。单盘六次启动检查首次保存、重启、三种损坏和重置，另跑默认和配置六次回归。`tools/network/dhcp_policy_verify.py --out-dir … --roundtrip … --receipt …` 从串口、独立回环报文和双银行重算结果并复验归档。此矩阵不覆盖公网、真实断电或长期常驻。

native_tests.c 编译实际 SDK、策略及事件循环，仅把原始 syscall 换成模型。模型租约状态用于检查持续 Poll、T1/T2 调度、绝对停止、退出重启等用户态逻辑，不代表真实 DHCP 报文、Ring3、NIC、守护进程启动监督或系统 NSS 已验收。原核心状态机与权限、预算、DMA 契约仍由既有 Rust/整机验收负责。

复现命令：

    python -X utf8 -B -u tools/network/net_service_acceptance.py --out-dir target/network-net-service-final

runner 执行实际 SDK 原生测试、20个驱动摘门、11个租约持久化摘门、6个策略摘门及5个服务就绪摘门对照，构建不超过16KiB的真实 netd.elf（只构建，不执行），核对x86-64 ET_DYN、可执行段内的真实入口、无宿主解释器或DT_NEEDED库，并写入可往返导入的 JSON 回执。源码冻结范围为本模块、全部SDK源码、原服务ABI头和本runner，不冒充全内核冻结。构建和回执仅在指定 target 子目录；已有回执拒绝覆盖。真实同盘重启、损坏记录回退及再次HTTPS的开发入口为 tools/network/lease_persistence.py；固定fixture时间和根只用于该私网测试。

`--supervised` 不继承 stdio，拒绝 `ELARA_STDOUT/ELARA_STDERR` 环境；先由 syscall63 op8 取得当前真实服务代际，首次原 SDK 验证成功的 DHCP Status、策略确认和租约记录装载后，用 op7 通知相同代际就绪。就绪只表示授权驱动循环已运行，不代表已取得 Bound 租约。身份或就绪通知失败返回77，DHCP拒绝仍走原控制错误退出，退出不 Stop。服务集成由 `network-netd-supervision` 启动 profile 显式开启；在原统一内核基础检查后自动进入已有 `/bin/init`，不需要手工从 Shell 启动 netd。

可信内核接线核对服务名、只读 boot VFS 的 `/bin/netd`、daemon/notify、固定 `netd,--supervised` 参数和空环境，再核对实际 PID/TaskKey/代际；在首次 dispatch 前只给受管实例原 DHCP grant 与独立策略权。独立监督 profile 的 init 只承担原 NIC worker 的 IoOwner 预算，默认联网 profile 的 init 另有查询及客户端权限，可独立读取已安装的路由；其他服务和同名但不匹配的定义不获授权。退出清退、同盘 epoch、有界指数退避及风暴上限复用原 Manager。DMA结束仍经原设备 reset/drain 后回收。实现位于 `src/user_runtime/baremetal/external/netd.rs`，真实来宾验收入口为 `tools/network/netd_supervision_acceptance.py`。交付状态由唯一网络账本与同源正式回执记录，不由这里的实现说明认领。

真实来宾入口为 tools/network/net_service_integration.py --full；只读重放使用 --verify-receipt docs/network-net-service-acceptance-2026-12-02.json。它在原配置镜像中打包真实bin/netd，通过Shell启动三次独立前台进程，检查首次DORA/ARP、退出重启保留租约、Stop撤销地址与路由后再次获取；允许/拒绝两镜像各初启重启。正式JSON不存在或未独立重放通过时，不认领Ring3通过。net_service_wire.py是独立UART/报文验收器，--self-test只构造合成记录，不构成真实启动证据。

新增真实租约生命周期验收由 `tools/network/netd_renewal_acceptance.py` 驱动独立 Ring3 `net_renewal` 启动真正的 netd；覆盖受控10/40秒wire租约下的T1单播续租、T2广播重绑定、NAK/到期撤销与重新获取，并核对旧applied-DNS身份、UDP绑定和旧发送失效。第五次真实摘门只在target私有netd ELF省略Bound Poll，要求应用返回215而原完整内核仍正常完成。同源正式回执为 `docs/network-netd-renewal-mainline-acceptance-2026-12-04.json`；此门不缩放生产时钟，不是长时间常驻验收。

有限服务启动、授权和退出监督的实现及验收边界以上述独立启动 profile 和唯一网络账本为准。IPv4 TCP丢失后的家族级退休和恢复已有独立正式回执；租约与策略落盘入口及边界见上文，正式状态由唯一网络账本记载。文件NSS自动发布及长时间常驻运行仍须分别验收。applied DHCP DNS查询/原子UDP绑定已由各自里程碑接入，不能继续笼统写成“DHCP DNS均未实现”。当前受控netd不代表完整常驻网络服务，不能把本程序主体完成报告为用户态网络服务整体完成。
