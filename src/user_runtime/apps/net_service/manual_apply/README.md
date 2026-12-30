# 受管netd期望配置协调库（开发中）

入口mod.h/mod.c。默认构建通过原有限eager linker装/lib/net-manual.so，唯一导出netd_manual_apply_step；同进程/原Runtime，无新服务或授权。实际主14768/库5688字节，各自保留16KiB门；原single-ELF审计不支持DT_NEEDED，不能删依赖求绿，须由原Rust linker和实际来宾验证。状态以[网络账本](../../../../../docs/network.md)为准。

每轮Read→完整期望文件→至多一次原Apply/Clear，各步骤后核原绝对tick截止。Missing/Corrupt不Clear现有状态，WAIT不Ready/DHCP，I/O终止交原监督清退。成功Clear当轮HOLD，下轮Read+文件才可DHCP。inactive幂等Clear须保留原DHCP排队Start/Poll。被替代pending先完成原payload/原Clear，不承认新期望成功。EINVAL也可能是SDK拒绝畸形成功回复，不能降级DHCP；REJECTED退出78，不每tick重写无效记录。原Manager在Ready前失败仅启动一个实例后Failed（Launch(Io)=105），没有自动退避重启；已经Ready的服务故障才遵从原有界重启/退避及风暴抑制策略。此前笼统的“REJECTED交监督退避/熔断”修订为此两种明确分支。修改期望后是否需显式重启Failed服务遵从原管理器，不宣称无限自动恢复。

native_tests.c是实际daemon/helper/SDK，只有raw syscall模型。tools/network/manual_config_apply_acceptance.py --out-dir target/network-manual-apply/<新目录>的netd-r5为1813检查/5指定对照。manual_config_apply_ring3.py另验默认卷，不能用模型替代。
