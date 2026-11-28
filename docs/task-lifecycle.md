# 任务生命周期实现与验收

本页是宿主原型内部TaskTable定时任务的当前能力账本。源码为[src/tasks.rs](../src/tasks.rs)；作用域脚本作业仍见[Shell脚本](shell-scripting.md)。两者都不对应宿主PID。

## 当前命令

```text
sleep 30 bg
kill -TERM 1
wait 1
echo $?
sleep 30 bg
kill -INT 2
wait 2
echo $?
ps
```

TERM与INT分别请求退出码143、130；普通数字只在当前会话TaskTable中查找。kill等待实际worker退出并join，成功返回0；wait报告并返回任务的实际终态。若自然超时先赢得竞争，保留退出码0，不将请求当作已经取消。已结束任务返回AlreadyExited并保留原状态，未知ID、0、不可取消的前台操作和数字ID上的STOP/CONT均明确拒绝。

`%ID`独立指向作用域脚本作业；原STOP/CONT/TERM/INT与ACK/取消语义保留。后台脚本worker不得终止普通数字定时任务，避免持有TaskTable等待时形成交叉依赖。应用执行域仍没有普通后台timer或数字kill授权。身份切换会退休旧表记录，ID在同一表中不复用；新进程建立新表，不继承旧会话任务。

## 生命周期与成本

- Task持有取消发送端及JoinHandle；worker只持有观察源Weak和完成发送端，不持有文件、描述符表或命名空间锁。
- `wait`、完成状态refresh和显式terminate均回收worker。Task析构先断开取消通道再join，覆盖表销毁、历史退休和身份切换；不遗留分离的timer线程。
- 创建使用可失败的thread::Builder；失败返回WorkerUnavailable并移除未启动行，已分配ID不倒退。
- 后台同时运行数沿用表容量；前台另保留1席。每个后台timer仍占一个宿主线程及通道，不是自研抢占式调度器或统一计时轮。
- TaskState、`ps`、`/proc/jobs`与wait复用同一实际终态，不以手工修改显示值代替取消。

## 验收记录

2026-11-28最终Windows受影响验收：任务核心11/0（0.06s）、完整script_language::job_tests20/0（227.27s，含新增2项接入）、task_lifecycle_cli1/0（6.80s，实际独立双进程）全部通过。覆盖TERM/INT、实际JoinHandle回收、重复终止、原退出码保全、未知/前台拒绝、容量释放、ID不复用、长timer会话退休、worker侧拒绝及%ID兼容。CLI实际输出joined: exited 143、TERM=143、joined: exited 130、INT=130和proc真实终态；配置、根外sentinel保持，新进程无旧任务。

相关73项与格式检查是受影响阶段记录；后续同一265文件源码已通过严格全目标Clippy、默认build及Windows整树1152/0/6完整验收，源码清单、命令、退出码与可往返回执见[当前完整验收](filesystem.md#windows-fs78-full-acceptance-2026-11-28)。可单独运行`cargo test --offline --locked --test task_lifecycle_cli -- --nocapture`复现真实命令序列。首次CLI因夹具将换行放进逐行输入引号而0/1，改为echo后通过，未改生产行为或放宽断言；首验任务11/0及接入2/0不重复累计。

必要性对照：撤去refresh和wait的join_worker调用后，两项timer_termination测试均成功编译后精确0 passed / 2 failed，分别命中worker未回收的断言；恢复src/tasks.rs原bytes并核对SHA-256后重新验收。不能仅靠终态字符串为143/130判定线程已join。

测试源：[任务核心](../src/tasks.rs)、[脚本接入](../tests/script/jobs.rs)、[真实程序](../tests/task_lifecycle_cli.rs)。本页不将宿主线程实现称为独立内核、宿主信号、进程组、TTY控制、完整QoS或OOM调度。
