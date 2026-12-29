# 项目协作约定

## 模块组织

- 一个模块一个文件夹；文件系统和 Shell 脚本模块是现有组织方式的参照。
- 内存管理统一位于 src/memory/，入口 mod.rs，硬件 unsafe 限定在其独立 baremetal crate。任务页、内核堆 backing 和压力回收复用同一 PhysicalMemory；宿主文件映射须复用 OpenFile 授权门，能力及边界见[内存管理账本](docs/memory-management.md)。
- 新增 Rust 模块使用 `src/<module>/mod.rs` 作为入口，对外导出集中在入口，内部按职责拆分子模块。
- 任务运行时与资源调度模块位于 `src/task_runtime/`，上下文/预算调度、QoS、就绪队列和测试分别组织在该目录内。
- 同步应用、后代作业和管道必须复用发起者的 Runtime，不能通过新建默认 Runtime 绕过共同预算。独立 API 的独立运行时与 Shell 会话共享运行时须明确区分。
- 本约定用于新增和当前正在调整的模块；不据此擅自搬迁其他现有模块。
- 用户程序与系统调用统一位于 src/user_runtime/；Runtime 独占共享 Scheduler/IoShaper/MemoryManager。装载失败回滚，用户拷贝先校验并 pin，切离 CR3 且 off-CPU 后回收。统一镜像及未获验收项见[用户运行账本](docs/user-runtime.md)，双核Ring3/IRQ迁移已有独立验收；不得将容量上限、只读启动卷或有限eager linker外推为全部SMP规模、通用可写裸机VFS或Linux兼容。

- 该模块的单核内核后端也必须留在同一目录：policy 为无分配共享策略，baremetal 为独立硬件 crate。宿主 Shell 的合作式 worker 不能冒充 IRQ 抢占；能力、限制及复现入口见 [内核后端账本](docs/task-runtime-kernel.md)。
- TaskKey、物理页、I/O 授权和计时器 ID 必须校验实例及代际；实时执行预算与继承阻塞预算分账。物理页回收必须先证明任务已停止且不再被选择。

## 里程碑交付

- 提交信息一律使用中文，只客观描述改动和实测结果。
- 设备模型/PCI/驱动统一放在 src/device/，unsafe仅在独立baremetal crate；DMA复用原PhysicalMemory，I/O复用原Runtime/IoShaper。取消或超时不得提前回收已发布DMA，须reset确认及禁busmaster读回，或获绑定设备身份的VT-d撤销、缓存失效及硬件drain证明后释放；PCI absent本身不是停止证明。独立INTx/MSI/MSI-X探针、集成异步IRQ及显式Polled分支见[设备账本](docs/device-model.md)。
- 完成并验收的里程碑必须合入 `main`，分别推送 Gitee、GitHub，并使用 `git ls-remote` 核对两个远端的 `main` 与本地提交一致。
- 核对通过后必须清理本次增量对应的旧 worktree 及其构建产物：对 `C:\Users\Administrator\.codex\worktrees\<名称>` 下本次使用的 worktree 执行 `git worktree remove <路径>`（连同其中 `target/` 等构建产物一并删除），再执行 `git worktree prune`，并删除已无内容的 `<名称>` 外层目录。删除前必须确认该 worktree 的 HEAD 已合入 `main` 且没有未提交改动；有未提交改动的不得删除，先列清单报告。主仓库自身的 `target/` 与其他人或其他进行中任务的 worktree 不在清理范围内。
- 开发中的增量留在开发分支，不将局部验证报告为整个模块完成。
