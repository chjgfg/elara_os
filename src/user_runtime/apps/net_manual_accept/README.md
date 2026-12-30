# 手工 IPv4 配置切换中的真实入站及 accepted stream

本探针复用原默认发行内核、Runtime、SDK、授权和 net_manual_live/support.h；只写原受保护期望文件，不取得 op15。正式范围见 [冻结合同](../../../../docs/network-manual-accepted-contract.md)，当前状态只读 [网络唯一账本](../../../../docs/network.md)。

同一进程实际打开 backlog1 监听54001，由独立私网 peer 从10.0.2.80:80主动发送SYN，真实握手后accept并核peer地址、端口及reserved。accepted原引用完成第一轮双向payload；先证明原8句柄容量的TooManyFiles，释放主动TCP的一个原引用（保留其dup），再dup accepted、关闭accepted原引用，由dup完成第二轮双向payload。两轮是同一连接，不重复计流。

same/address/clear分别只改metric、改42→43、清除后重新DHCP15。持有accepted dup、旧主动TCP dup及DNS-bound UDP跨变更；Ready后旧accepted四操作BadHandle、旧listener accept BadHandle、旧ticket Stale、UDP收发Stale及首次Disabled/Closed。原两个TCP缓冲对仍由旧描述符持有，先证明新建连接TooManyFiles，再关闭旧主动dup但一直保留旧accepted dup；新54002恢复双向收发、DNS和FIN/quiescence，不复活旧accepted。

原54001 lifetime端口历史关闭后仍Invalid；不清位图、不扩原54000..54015默认CLI权限。每boot3条TCP流、3次DNS往返，其中accepted一条流内2轮payload。无新增公网/HTTPS、IPv6 sibling或断电/长运行证据。

工具入口均在 tools/network/：manual_config_live_accept_build.py、manual_config_live_accept_ring3.py、manual_config_live_accept_controls.py、manual_config_live_accept_necessity.py、manual_config_live_accept_formal.py、manual_config_live_accept_verify.py。build/ring3单跑仅开发证据；六个真实Ring3源码变体对照是观察器/引用生命周期必要性，不声称摘除了内核权限。完整原始串口、peer、编译命令、实际ELF和复制盘必须纳入独立审计及安全导出再导入。
