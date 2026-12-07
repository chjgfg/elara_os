# M1 原用户态九阶段回归适配（未执行候选）

该候选从 formal-revision7 逐字复制后由 formal-revision12 外层执行链使用，承担 regression 阶段，尚未进行真实编译或虚拟机验收。开发模型通过不能作为 M1、ping6、HTTPS 或整个网络模块完成的证据。旧 revision4 独审不覆盖本修订的工具身份和证据路径，须另行独审。

## 入口与先决条件

- 外层先完成未来真实交付的 ping6 提交 P、双远端 main 核对、候选源安装和同源 freeze；本适配器不绕过 execution.stage 的门。
- 执行入口为 regression.run(output)，只接收外层创建的本批 execution-* 目录；已有批次不得覆盖。
- 冷复验入口为 regression.verify(output, value)，由外层独立 verify 调用。它不启动进程、不编译、不启动 VM、不更新文档，也不创建目录。
- 纯开发检查命令：

    python -X utf8 -B -u target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/regression_checks.py

唯一构建缓存仍为既有 target/network-guest-build-cache。共享 guest 构建复用既有 app、kernel、shell-contract。本批完整回归最终产物从首次生成就保存在 execution-*/artifacts/regression/；Linux test ELF 立即校验复制到其中 linux-binaries/elara_os，保留原 Cargo JSON 缓存路径作来源，上传和冷核使用持久副本。至少保留40GiB D盘可用空间，门不降低；依赖缺失直接拒绝，不下载、不另建缓存根、分支或worktree。

## 原九阶段与验收边界

精确顺序为 policy、windows、kernel-build、toolchain、baremetal、baremetal-sse、linux-build、linux、completion-negative。

1. 原用户态 policy harness 全测试与 no_std 编译。
2. Windows 严格 Clippy，原用户态、内存、任务运行时三个 lib 筛选，原 fd_cli、execution_cli、task_runtime 宿主测试及构建。
3. 原 C/SDK 动态库、解释器、共享 Shell grammar、用户 fixture、内核实际构建与 Clippy，检查真实 Multiboot 头。
4. 读取实际 ELF 的 IFUNC、构造/析构数组、TLS BSS、RELRO、依赖和 16 KiB 边界。
5. max / xsave-avx 下真实双核 NUMA 初启与同盘重启，各检查原 19 场景、Shell UART 控制和持久化。
6. qemu64 / fxsave-sse 下相同完整初启与重启。
7. 原 GNU Linux 目标 Clippy 与实际测试 ELF 构建；编译器 JSON 原始输出全部保存，ELF 必须来自同一缓存。
8. 固定 Ubuntu 基盘启动一次，SSH 核对来宾 ELF SHA，执行与 Windows 精确同名的三组测试，正常关机；只使用 restrict=on 的 QEMU user 网络和 127.0.0.1 SSH 转发。
9. 原 11 个 policy 必要性摘门逐个实际编译并在指定断言失败，另作实际信号 SIMD 恢复摘门的初启和重启，精确要求 status=115、前置 dlopen 成功及信号恢复成功标志缺失。

总计为 **6 次 Elara 启动与 1 次 Linux 启动**。不会修改 Windows 网卡、地址、DNS、路由、代理、防火墙、服务、驱动或注册表。该回归不访问公网，不能证明公网 IPv6、TLS 或 HTTPS 可用。

## 原定义、原始证据与独立复验

适配器按 AST 装入六个原 runner 的函数、类和必要常量，排除旧 OUTPUT 的顶层建目录与旧交叉编译 wrapper 副作用。原 completion.report 的业务断言完整保留；只截去其末尾向历史 docs 发布回执的部分。候选不会发布或覆盖旧正式回执。

每条命令保存不可覆盖的 request、result、完整原始 stdout，QEMU 另保留实际 UART 文本。执行入口和冷复验都要求基础环境完整字典与 freeze.base_environment 精确相等；增加、删除或改变任一键都拒绝。request 固定完整 effective environment 的 SHA 和所选投影，真实 Rust 工具链路径、Linux cc/ar/wrapper、guest flags 与 ELARA_USER_ELF 必须精确一致。逐命令只按原 runner 扩展环境并完整重放，不允许自洽重写基础环境绕过 freeze。所有九阶段摘要位于当前 execution 的精确缓存路径，phase_commands 精确分割全部真实命令，不能借用其他批次或漏挂辅助构建、就绪检测和 SSH 命令。

独立复验从实际原件重哈希并重放原 policy/windows/build/toolchain/baremetal/negative 业务函数；Shell strip 与 boot archive 写操作仅在内存模拟并与磁盘现有字节比较，禁止真实写入。Linux 冷审完整核对建盘、受限 VM 参数、就绪重试、SSH、传输 tar 包、ELF 证明、测试输出解析与关机顺序。每条命令必须按原顺序精确消费一次，11+1 份摘门源码必须仅改变指定门，其余完整复制闭包与生产源码逐字一致。

阶段摘要状态只能是 original_nine_stages_passed_pending_independent_verify 且 formal_acceptance=false。最终是否交付须由外层同源 native、guest、该完整回归、必要性反例、aggregate 与独立 verify 一起判定。

2026-12-06 revision5纯开发自检已真实运行：13个正例、54个必要性拒绝模型通过，含原VM 0/33精确角色、SSH readiness255，以及错角色/普通业务SSH255/VM超时拒绝。原错误业务标记对照仍保留。aggregate对native/guest仍核精确返回码，regression交本模块全量原业务重放；不接受任意失败。编译、VM、Git写入及Windows网络配置修改均为0。它不能替代未来整条真实回归。

revision11 将原Linux cc/ar/rustc cmd包装器改为同源码原生PE三别名，保持全部原参数及业务环境语义。编译和PE身份进入linux-build记录，独立冷核只读重放。旧r10-r2正式native与六来宾通过、原九阶段回归command44因Windows命令过长失败，旧原件保留。真实开发长argv、原环境、退出码、只读重放和Linux构建预检不替代新冻结完整正式验收。18项runtime、TEST2及根README与用户计划共22件保护字节保持。

revision12仅将正式EXECUTION_ROOT改为target/m1，使用execution-r12；证据产物仍为output/artifacts/stage，唯一构建缓存仍为既有network-guest-build-cache。r11原九阶段在completion-negative复制出现WinError206；原native、六来宾、Linux398及失败原件有限保留，不作为本批通过。regression.py原字节、22件保护字节及全部原业务门保持。

fresh_output在冻结前对完整TEST_SUPPORT文件名及原生成尾路径执行UTF16<=239预算早检，20位时间戳和最长反例名均覆盖；纯内存cold fixture名称缩短，原判据不改。开发预检12项原completion-negative通过仍不抵充正式r12验收。

revision13将全部实际工具规范为真实路径，原SSH三工具及qemu-img纳入freeze，子环境绑定精确工具表并拒绝未知裸名；三项宿主集成测试使用show-output保留全部日志，原逐项ok及零fail/ignored门producer与reader共同强制。r12已主动停止且未正式通过；必须新冻结完整重跑，不以旧记录或开发回放抵充。

revision15在revision14候选基础上仅纳入两处已审查的冷核回放修复，并保留POSIX相对路径排序的变异源码闭包判据；r15 manifest和ZIP精确绑定r14父候选，仍逐文件核对路径、字节和唯一摘门。
