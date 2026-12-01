# 网络任务断电接续记录

初版时间：2026-12-02 03:09，北京时间；03:18更新正式验收结果。用户说明04:00停电、07:00来电；不开定时任务、不假设电脑会自动恢复执行。开机后由本会话继续。本文只记录接续操作，能力以[网络唯一账本](network.md)为准。

## 位置与保护

- 开发目录：C:/Users/Administrator/.codex/worktrees/network-stack/elara_os，分支codex/network-stack。已确认worktree登记存在且有恢复保护锁；不要删除锁、恢复refs或prune。
- 主目录D:/develop/workspace/rust_workspace/elara_os属于另一会话codex/shell-script-lab，HEAD为8f37ebe；其中未跟踪docs/examples/shell-lab/不能混入本提交，不可checkout/reset/stash。
- 绝不修改Windows网卡、路由、DNS、代理、防火墙、服务、注册表或驱动。实际外网只测试www.baidu.com、www.youtube.com的/robots.txt。
- 不派子代理；一个里程碑一个中文提交，点名暂存，安全快进main，分别推Gitee/GitHub，git ls-remote核对。

## 已交付与当前开发

上一正式提交27fa0731f2d7d927d5e401c27dd72f933f4a6d0a已经合main、推两远端并以ls-remote核对：594共享测试、10次QEMU启动。Ring3实测百度HTTP200/2814字节、YouTube HTTP301及HTTPS跳转；尚无TLS。正式回执docs/network-external-acceptance-2026-12-02.json保留原字节。

本轮新增原Rust DNS核心的持久连接/4槽流水线，代码src/network/dns/pipeline/{mod.rs,tests.rs}，入口从src/network/dns/mod.rs导出。原单次路径仅调整request_tcp为父模块可见。正式完整门已通过：608项逐名共享测试、原根库network_runtime31/user_runtime169、同名DNS46、14项新测试、10项严格编译后的指定业务对照及全目标严格Clippy。正式回执docs/network-dns-pipeline-acceptance-2026-12-02.json已生成，--verify-receipt再次通过。开发回执仅是前版快照，不作为当前正式证据。

本轮提交范围为DNS源码、tools/network/{dns_pipeline_acceptance.py,census.py,socket_acceptance.py,external_acceptance.py,ipv6_acceptance.py}及README/网络账本/本记录/正式DNS JSON；准确状态以git status --short及git log为准。本轮fresh_qemu_boots=0，不表述成又跑了历史外网启动。提交、main和两远端的最终精确值记录到target/network-dns-pipeline/checkpoint-latest.json；开机先读它并现场核对，不能只信本文的提交前记录。

## 下一步

1. 读取git status --short、git log -3 --oneline及checkpoint-latest.json。正式完整门已经结束，旧session不可继续poll。
2. README及网络账本已更新。先执行--verify-receipt校验正式DNS回执；冻结包含的文档/源码不得随手改写。
3. 若需要完整重跑，使用--full并将--receipt指定到target/network-dns-pipeline/下尚不存在的JSON。不得覆盖已存在正式回执或重复冒领启动。
4. 当前完整门输出为DNS_PIPELINE_OK status=milestone_passed shared=608 new_tests=14 controls=10 fresh_boots=0；回读输出DNS_PIPELINE_RECEIPT_OK shared=608 controls=10 fresh_boots=0。
5. 若本轮提交、main及远端还未一致，先检查checkpoint最终结果再补未完成步骤，不重复提交已完成内容。点名git add本轮文件并中文提交。确认没有其他worktree检出main；检查git merge-base --is-ancestor main HEAD成功，再git fetch . refs/heads/codex/network-stack:refs/heads/main。分别push两个远端main，用git ls-remote核对完整提交。
6. 继续七项其余缺口及用户态NET，不把此增量标为整个网络完成。

## 重跑入口

~~~powershell
Set-Location C:/Users/Administrator/.codex/worktrees/network-stack/elara_os
git status --short
python -X utf8 -B -u tools/network/dns_pipeline_acceptance.py --controls
cargo clippy --offline --locked --all-targets --target-dir target/network-cargo -- -D warnings
~~~

开发可恢复归档位于target/network-dns-pipeline/recovery-2026-12-02.zip；归档必须有manifest、源码、实际开发回执、git diff及SHA256，生成后逐字节回读验证。归档不替代正式验收或提交，也不修改历史JSON。新检查点完成后在此追加精确结果。
