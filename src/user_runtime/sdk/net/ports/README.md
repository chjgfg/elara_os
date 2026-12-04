# 有界 TCP 本地端口选择

网络能力与交付状态的单一权威是 [网络账本](../../../../../docs/network.md)。
本目录只说明 syscall49 op12 和 C SDK 的契约，不将本机模型测试等同于来宾或公网验收。

`el_tcp_connect_ports(first,last,ipv4,peer,rights,cloexec)` 在原 Service 的原 Pool 内选择端口。
区间必须包含 1～32 个非零端口，全部候选必须落在调用者同一条完整 TCP Policy 内。
本地端口之外的远端地址、前缀、远端端口、读写方向、进程及完整实例/代际检查都保留。
用户程序的参数不能新增授权。

返回 `el_tcp_port_connection`，其 `state` 区分 `EL_TCP_PORT_CONNECTED`、
`EL_TCP_PORT_EXHAUSTED` 和 `EL_TCP_PORT_FAILED`。成功时 `handle>0`；
耗尽时 `handle=-1, system_error=-99`；其他失败保留原始负 errno。
请求布局为 8 个 64 位字：`[1, first|(last<<16), IPv4, peer, rights, cloexec, 0, 0]`。
原显式连接 API 和 `local_port=0` 拒绝契约不变，没有旧 API 回退。

释放连接不会清除原 TCP 传输实例的端口使用历史；同一端口不重用。
因此这次是有界连续访问，并不是无限制 ephemeral-port/TIME_WAIT 回收。
当前可信 CLI profile 是 `[54000,54015]`，原传输实例内累计至多成功使用 16 个不同端口；
区间耗尽后返回 typed `Exhausted`。当前同源交付状态须以网络账本的正式回执及独立复验为准；旧分支三次来宾请求只证实旧源码，不能外推为长期连续访问。
安全端口回收仍须另行实现和验收 TIME-WAIT、代际、延迟旧报文与熵的配合，本轮没有完成它。
字段、usercopy、身份、句柄/描述符/Pool 容量、原 Policy 和端口耗尽都在原 IoShaper 入账前预检。
预检拒绝不占端口、不发布句柄、不收费；入账后的最终失败保留原 metadata 费用，不退款。
预留句柄失败会撤销占位，不对 object0 调用 close。

`el_net_http_get_ports` 复用同一 HTTP 状态机、句柄清退和绝对截止时间。
`EL_NET_PORT_EXHAUSTED` 是显式 HTTP 结果；`report.transfer.handle` 保留 close 失败后的句柄所有权。
HTTP/1.0 和 HTTP/1.1 共用该入口，`/lib/net-http` 的七参数 exec 协议不变。

可信 CLI profile 的唯一端口范围声明是
`src/network_runtime/sockets/tcp_ports/mod.rs` 中的 `CLI_TCP_PORTS`。
`tools/network/tcp_port_profile.py` 严格读取该声明，生成 helper 的 `FIRST/LAST` 编译参数。
`cli.freestanding`、`nss_cli_image` 的参数 `tcp_port_profile=None`（默认）或 `True`
选择该可信区间；`False` 显式选择单端口兼容/反例镜像。对应可信内核授权必须引用同一常量。
`compiler_memory.build` 的普通助手镜像也绑定该声明，不能出现只在测试镜像生效的宽区间。

真实连续验收入口为 `tools/network/tcp_ports_ring3_acceptance.py`。
它通过来宾 hosts 将 `www.baidu.com` 映射到 `10.0.2.100`，使用私有 QEMU Ethernet socket backend；宿主夹具只绑定 `127.0.0.1`，
使用正式 CLI/helper，在同次完整启动执行三组 `getent/curl`，再检查窄区间耗尽和越权零报文拒绝。
另保留原单端口和无授权来宾；不修改 Windows 网卡、DNS、路由、防火墙、代理、服务、驱动或注册表。
私有映射验收不代表真实公网百度或 HTTPS。
