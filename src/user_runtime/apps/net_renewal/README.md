# netd 租约生命周期真实来宾探针

`mod.c` 是仅供受控验收的独立 Ring3 用户程序。Shell 执行 `/bin/net_renewal t1|t2|nak|expiry`，程序通过原 `el_spawn` 启动真正的 `/bin/netd --for-ticks 2300`；子进程沿原 Runtime、继承权限和输出句柄运行。探针自己只观察 applied DNS 和调用原 DNS/UDP 接口，不代替 netd 推进 DHCP。成功或失败均等待 netd 的原绝对截止退出，避免遗留驱动进程干扰后续 Shell 与资源回收。

初次获取后解析 `www.baidu.com`，保留绑定原 publication 的 UDP53001 句柄。T1/T2 更新、NAK 或到期后，旧查询身份必须 Stale、旧 send 必须 `EL_STALE`、旧 socket 必须闭合或显式退休；恢复后使用当前 DNS 查询 `www.youtube.com`，原旧句柄仍不能发送。NAK/到期必须先观察 Unavailable，分别核对损失细节 `0x202`/`0x201`，不能只证明最终重新获得租约。

验收入口为 `tools/network/netd_renewal_acceptance.py`，独立报文判据位于 `netd_renewal_wire.py`，保存证据的独立重放与导出位于 `netd_renewal_evidence.py`。入口仅使用 QEMU 私有 Ethernet socket backend 的 `127.0.0.1` 对端；实际原始 Ethernet 帧由独立夹具记录，并逐方向逐字节与内核网卡 UART 比对。两个域名的回答都是夹具 `10.0.2.80`，不接触公网，不能作为百度或 YouTube 公网访问证据。

四个正例使用真实 wire 租约 10 秒、T1 3 秒、T2 6 秒，后续租约 40 秒、T1 25 秒、T2 35 秒；不缩放生产时钟、不缩短内核到期/重试参数、不扩大原预算或 16KiB ELF 门。第五次真实必要性控制仅在 target 私有 netd ELF 中把 Bound Poll 换 Status，要求应用实际返回215而同一个完整内核仍正常完成；不修改生产策略文件。

受控续租/重绑定及 DNS UDP 撤销恢复不代表长时间常驻服务、独立监督、租约落盘、文件 NSS 自动发布、IPv4 TCP 退休/恢复或 HTTPS 已完成。正式结果及下一批接续以 `docs/network-resume.md` 和网络能力账本为准；开发记录不能冒充已经合入 main 或双远端交付。

`output.h` 复用原raw写入门：单次不超过256字节，正返回仅推进实际提交前缀，Again睡原tick，固定启动锚点的输出截止不被重试延长，零写/其他错误/时钟倒退/成功早醒均失败。失败先等原daemon，避免探针输出问题遗留驱动进程。实际实现的native检查与3个先编译后断言失败的摘门由 `netd_renewal_output.py` 执行，模型不冒充来宾；正式expiry的原UART另记录一次实际Again恢复。
