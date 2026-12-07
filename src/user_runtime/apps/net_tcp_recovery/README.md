# Ring3 TCP4 DHCP 失址恢复探针

入口为 `mod.c`，只由独立验收工具装入启动卷，不改变默认 Shell 行为。探针启动真正独立的生产 `/bin/netd --for-ticks 2300`，通过只读 DHCP DNS 配置查询观察地址身份；没有 UDP/DNS 发包权限。

四种场景为 `nak-same`、`nak-change`、`expiry-same`、`expiry-change`。初租地址为 `10.0.2.15`，换址为 `10.0.2.16`，私有 TCP 对端为 `10.0.2.80:80`。探针保持 local54000 旧连接，完成真实双向数据后等待 NAK 或原租约到期，逐一要求旧 send、receive、shutdown、quiescence 返回原 TCP ABI 的 `BadHandle(9)`。重新获取地址后，旧 DNS 票据仍须为 `Stale`，旧 TCP 引用仍须失效；local54001 新连接必须完成双向数据、双方 FIN、最终 ACK 和引用关闭。

初租使用原始 10 秒租约、3 秒 T1、6 秒 T2，恢复租约为 40/25/35 秒。用户探针和 netd 均使用原绝对截止点，不改内核时钟或缩短 DHCP 秒数。必要性对照在隔离的完整源码副本中仅去掉 DHCP 对已退休 TCP 的重应用豁免门，要求编译和 Clippy 成功，旧连接及真实 NAK 正常发生，服务器交付恢复 DORA 后 netd 明确 `ApplyBlocked`，探针精确返回 206，Shell 返回 206，完整内核仍正常 exit33。

复现命令（从仓库根执行）：

```powershell
python -X utf8 -B -u tools/network/tcp_dhcp_recovery_acceptance.py --output-dir target/network-tcp-recovery-current
python -X utf8 -B -u tools/network/tcp_dhcp_recovery_acceptance.py --verify-receipt target/network-tcp-recovery-current/receipt.json
```

工具入口：[完整运行与重验](../../../../tools/network/tcp_dhcp_recovery_acceptance.py)、[独立原始帧判据](../../../../tools/network/tcp_dhcp_recovery_wire.py)、[私有 Ethernet 对端](../../../../tools/network/tcp_dhcp_recovery_fixture.py)。

全部通信只走 QEMU socket Ethernet backend 与 `127.0.0.1` 私有夹具；不更改 Windows 网卡、DNS、地址、路由、代理、防火墙、服务或驱动。该验收证明限定的真实 TCP4 失址恢复，不证明公网、HTTPS、IPv6 来宾恢复或完整网络模块完成。首轮诊断曾错误要求旧 TCP 返回 UDP 的 `Stale`，应用返回 219 且完整内核 exit33；读原 `tcp_ready` 和 `tcp_errno` 后就地修正为原 ABI `BadHandle`，该诊断不计成功验收。
