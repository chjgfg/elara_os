# 手工配置切换时的有界真实持有句柄探针

入口mod.c。只作有界验收客户端，不改默认发行生产程序，不创建Runtime或netd，不获得op15。通过控制台原继承文件权限保存期望，由原受管netd应用；只用原query/UDP53/TCP80授权。完整范围和状态以[网络账本](../../../../docs/network.md)为准。

每次先由原netcfg/ip把42/24、DNS3、route7的metric321真正建立并读回，再进入同一Ring3进程：

1. 原DNS publication取得精确ticket，实际DNS往返，原TCP54000双向传输，持有backlog1监听54001和TCP dup。
2. 保存新期望：same仅metric322、address换43/metric322、clear回新DHCP15；不把Saved当Applied。
3. 等待op9新完整身份/来源/实际地址，再要求旧ticket查询Stale、旧TCP原/dup四种操作BadHandle、旧UDP收发Stale且已Closed、原监听accept BadHandle。
4. 旧DNS绑定锁存首次撤销原因。活动TCP强制PendingManual，原refresh_bindings观察到Disabled，故精确要求Unavailable/detail1/Closed；不是一概要求最终原因Stale。独立旧身份查询仍要求Stale。
5. 关闭原TCP一个引用后，dup仍BadHandle；关闭监听后再次connect54001必须Invalid。原Service lifetime端口历史不能清空，之后使用既有默认授权54000..54015中的54002建新TCP，双向传输/FIN确认，同时旧dup不能复活。新ticket重新绑定UDP并实际DNS往返，最后关闭所有句柄。

所有暂停、文件sync重试和TCP非阻塞循环沿用同一个绝对截止；倒退/中断/过早唤醒拒绝。输出沿用原renewal_output。外部peer只提供私网Ethernet，不代做来宾配置、DNS请求或TCP。原IPv6存活已有核心测试，不冒称本探针覆盖Ring3 IPv6或accepted stream。

构建入口[manual_config_live_build.py](../../../../tools/network/manual_config_live_build.py)，开发运行入口[manual_config_live_ring3.py](../../../../tools/network/manual_config_live_ring3.py)。开发r7实际ELF14848字节、W^X/无外部依赖/无未定义符号和严格编译通过；同盘3boot、6TCP/6DNS往返通过，formal=false。

补op7完整SDK到同一ELF的构建r6实际17152字节，原16KiB门拒绝，保留失败。未删SDK校验或扩容量；实际路由改由原ip独立ELF在PREPARE/LIVE完整框定窗口读回，探针内只作原幂等初始期望写。开发r7完整重跑三场景，防止把旧同址metric322当初始321；开发结果不作主线交付依据。

正式矩阵入口[manual_config_live_formal.py](../../../../tools/network/manual_config_live_formal.py)，独立复审/往返入口[manual_config_live_verify.py](../../../../tools/network/manual_config_live_verify.py)，必要门、精确边界与交付顺序见[冻结合同](../../../../docs/network-manual-live-contract.md)。只有完整矩阵、独立复审和重新导入全语义复审均通过的正式回执才可作为交付依据；各批次实测结果与失败修订统一读网络账本，不在此复制动态状态。
