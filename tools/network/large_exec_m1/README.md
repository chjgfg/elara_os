# large-exec M1 revision10：Zig链接参数与历史控制器窗口显式修订，待正式验收

2026-12-07 从实际冻结r9的精确22工具有限派生，来源见revision10-origin.json。r9完整native已通过，首个正式Zig controller因合并-Tscript参数拒绝，原失败保留。真实小编译证明必须用独立-T参数；执行端与冷核端共用固定命令及精确POSIX脚本路径。

一次开发VM继续证明历史控制器把info0之后256页误认合法；真实P已有DSO保留窗口，0x40720000到stack guard只有219页。显式controller覆盖由旧原字节重算，保留257页拒绝，新增256及220页拒绝，并验证完整219页合法map/unmap；原17/18业务、512/511页caller授权、snapshot250、LOAD258和六项机制门不改。

原kernel off/on/probe构建及严格Clippy六命令均通过，故不加LLD线程参数。修订controller的开发allowed/max/20M/smp2/-net none已通过两次spawn、失败exec、提交exec、三图像1472RELA逐项核对和原池/堆回收。这些开发实证不抵充新冻结正式验收。

runtime18、TEST2、根README和用户授权计划保持r9原字节。文档域仍DOC4，候选46件、包含正式回执后47件。历史r5至r9失败原件及历史数量门保留。SOURCE_TOOLS固定formal-revision15，EXECUTION_ROOT固定target/m1，生产路径仍tools/network/large_exec_m1。

纯开发检查入口：

    python -X utf8 -B -u target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/driver.py --check
    python -X utf8 -B -u target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/regression_checks.py
    python -X utf8 -B -u target/next-large-elf-preparation-2026-12-06-r1/formal-revision12/delivery.py --check

新冻结须重跑双no_std、全部native、六摘门、六次20M/smp2 Ring3、原九阶段回归、独立冷核及证据往返。正式验收后逐文件独审、单中文提交、合main、双远端ls-remote核对。M1完整交付后先停并读取网络完整收尾计划。仅使用现有D盘缓存，Windows网络配置修改必须为0。M2保持暂停，本批不证明TLS/HTTPS完成。

revision10-r2 仅增加固定历史 cache-profile delivery 的两条 ROOT 相对 Windows 引用适配；完整旧 wrapper 路径/字节/SHA 和两条原始引用逐字段钉住，通用路径门不放宽。真实 lineage 闭包与拒绝模型已开发预检，仍须新冻结正式验收。旧 r10 封印保留；runtime18、TEST2、根 README 与用户计划字节不变。

revision11 将原Linux cc/ar/rustc cmd包装器改为同源码原生PE三别名，保持全部原参数及业务环境语义。编译和PE身份进入linux-build记录，独立冷核只读重放。旧r10-r2正式native与六来宾通过、原九阶段回归command44因Windows命令过长失败，旧原件保留。真实开发长argv、原环境、退出码、只读重放和Linux构建预检不替代新冻结完整正式验收。18项runtime、TEST2及根README与用户计划共22件保护字节保持。

revision12仅将正式EXECUTION_ROOT改为target/m1，使用execution-r12；证据产物仍为output/artifacts/stage，唯一构建缓存仍为既有network-guest-build-cache。r11原九阶段在completion-negative复制出现WinError206；原native、六来宾、Linux398及失败原件有限保留，不作为本批通过。regression.py原字节、22件保护字节及全部原业务门保持。

fresh_output在冻结前对完整TEST_SUPPORT文件名及原生成尾路径执行UTF16<=239预算早检，20位时间戳和最长反例名均覆盖；纯内存cold fixture名称缩短，原判据不改。开发预检12项原completion-negative通过仍不抵充正式r12验收。

revision13将全部实际工具规范为真实路径，原SSH三工具及qemu-img纳入freeze，子环境绑定精确工具表并拒绝未知裸名；三项宿主集成测试使用show-output保留全部日志，原逐项ok及零fail/ignored门producer与reader共同强制。r12已主动停止且未正式通过；必须新冻结完整重跑，不以旧记录或开发回放抵充。

revision15在revision14候选基础上仅纳入两处已审查的冷核回放修复，并保留POSIX相对路径排序的变异源码闭包判据；r15 manifest和ZIP精确绑定r14父候选，仍逐文件核对路径、字节和唯一摘门。
