# 受权网络配置客户端

## 默认发行的期望文件profile（2026-12-30开发中）

默认构建现在用EL_MANUAL_REQUEST_CLI，manual命令保存独立受保护/data/netd.manual并只显示desired；不向普通Shell授op15。入口和错误边界见[manual_request](manual_request/README.md)。原直连profile仍保留，下节描述该旧profile，不代表默认发行直接获得控制权限。实际地址/路由和重启恢复已有开发来宾结果，但正式状态以网络账本为准。

## 手工 IPv4 控制（2026-12-30开发增量）

复用同一个netcfg、原Runtime/Service及独立syscall49 op15，字节合同见[手工ABI](../../sockets/manual_config/README.md)。C SDK和CLI已通过原生模型与实际freestanding ELF构建，但真实发行仍未为普通Shell/netcfg授予手工配置能力；没有此独立精确Pid授权就会拒绝。下列是程序语法，不是普通Shell现已能配置网络的交付声明。

- netcfg manual status
- netcfg manual clear
- netcfg manual apply ADDRESS/PREFIX [dns=IP|-] [dns2=IP|-] [route=SLOT,NET/PREFIX,VIA|-,METRIC]...

Apply一次提交完整配置，不合并旧DNS/路由；不写任何option即为空DNS/空自有路由，不能回退到旧DHCP DNS。两个DNS槽、八个稀疏路由槽（0..7），metric为0..65535；重复键/槽、尾随垃圾、未知选项和越界值先于任何系统调用拒绝。示例：netcfg manual apply 10.0.0.42/24 dns=10.0.0.53 route=7,0.0.0.0/0,10.0.0.1,100。实际地址、网络规范、网关及容量仍由核心门校验，CLI语法校验不提供拓扑合法性保证。

每次命令仅调用一次op15；不带用户接口索引或时钟，不借DHCP权限，不自动调用Stop/Start，不擅自重试。退出0表示本次有效的非pending结果；配置退休中返回75（status观察到退休也返回75），输出requested而非active，必须由原TCP worker清退后重试同一请求。错误1、语法2、输出失败23、中断130分别保留；输出失败不回滚已被内核接受的配置。Inactive仅表示无手工配置，不推断是否有DHCP地址。

开发命令：python -X utf8 -B -u tools/network/dhcp_control_acceptance.py --native-only --out-dir target/network-manual-config/cli-r3。实际1545检查=原1010+新增535，通过原3项DHCP摘门；另manual_config_cli_controls.py完成4项指定C业务失败。dhcp_deadline_acceptance.py的原4项和output_record_acceptance.py的原6项全部通过。回执、精确命令和容量修订以[网络账本](../../../../docs/network.md)为准；上述已存在输出目录不可覆盖复跑。

两处原专项ELF构建及config_ring3_acceptance.users均接入同一个manual SDK和既有非装载.comment剔除脚本，保持16KiB上限。真实镜像flags构建的netcfg为14584字节，未运行Ring3；不能用链接通过代替可信授权/NSS/实际NIC切换验收。

## 原 DHCP 控制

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
