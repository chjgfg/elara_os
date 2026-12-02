# Ring3 Shell 网络命令

`arguments.c` 负责有界参数解析，`mod.c` 通过原用户态 NET SDK 与 syscall49 发起 DNS/HTTP。`getent` 和 `curl` 使用同一个 multicall ELF，由真实 `argv[0]` 区分，原 Shell fork/exec、输出句柄、退出码和预算不变。

```text
/bin/getent hosts www.baidu.com
/bin/curl -i http://www.baidu.com/robots.txt
/bin/getent hosts www.youtube.com
/bin/curl -i http://www.youtube.com/robots.txt
status
```

构建及运行入口是 `python -X utf8 -B -u tools/network/shell_acceptance.py --host www.baidu.com --mode intx`。`network-shell-probe` 镜像为 Shell 显式授予原 UDP53/TCP80 能力，命令继承授权。`network-shell-denied-control` 真镜像移除此授权，两命令必须失败且 NIC 收发帧为零。只使用 QEMU 进程内 user backend，不修改 Windows 网络配置。

本增量沿用 QEMU 静态 IPv4 `10.0.2.15/24`、网关 `10.0.2.2`、DNS `10.0.2.3:53`；DNS 本地端口53000、HTTP本地端口54000，单TCP池。DNS 与 HTTP 共用当前 tick+8000 的绝对截止，响应最多8192字节。DNS 仍为原 UDP-only解析器；HTTP仅GET/80，默认只输出body，`-i`输出完整response。HTTP状态码不强行改成传输错误，正式公网门要求实际200至399响应。

HTTPS、userinfo、显式端口、fragment和危险路径明确返回2且不联网。传输错误返回1，DNS无地址6，输出失败23，超时28，响应超界63。尚无NSS、TLS、重定向跟随、通用POSIX选项、并发HTTP、ip/ping/ss或配置服务。DNS/NSS另一个开发分支的结果须统一集成后另验。

标准编译器内存ABI通过SDK中 `compiler_memory/mod.h` 的hidden weak aliases复用原el_mem*，没有第二套实现，兼容原Shell contract委托给el_mem*的strong包装。保留C聚合清零触发路径；移除该include的真实构建会重现compiler_rt扩张和原16KiB装载上限失败。独立 `/bin/compiler_memory` 及链接原contract的 `/bin/compiler_memory_override` 在Ring3各执行聚合清零、四种标准内存ABI、双向重叠和无符号比较，原16KiB门不变。

正式范围、回执及未完成项仅以 [网络唯一账本](../../../../docs/network.md#ring3-shell-getent与有限curl2026-12-02) 为准。
