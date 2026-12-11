# HTTPS SDK 外层传输契约

`mod.c` 提供一个有界的 HTTPS/1.1 GET 外层：调用者传入已经解析好的 IPv4、
TCP 本地端口、熵 capability、时间 capability 和同一条绝对 deadline。函数只连接
TCP 443，配置 SNI/hostname，使用固定根库验证配置，驱动 Mbed TLS 的
`WANT_READ`/`WANT_WRITE` 重试，再交给生产 HTTP/1.1 解码器处理
`Content-Length`、chunked 和认证 TLS EOF。它没有明文回退，也不解析 URL、DNS
或改变 capability。

el_net_https_get_ports 在同一配置的 local_port 到显式 last 之间，复用
原 syscall49 op12 选择 1～32 个候选端口；整个区间须落在同一条原 TCP grant。
HTTPS exec helper 与内核引用同一可信 CLI profile [54000,54015]，累计用完
16 个端口后返回 EL_NET_HTTPS_PORT_EXHAUSTED（17，原始 errno=-99）。
端口历史、原 Pool、缓冲和绝对 deadline 均不重置，也没有旧显式连接回退。
原 el_net_https_get 继续提供显式单端口连接契约。这里并未交付长期端口安全回收。

成功关闭的顺序固定为：发送 TLS `close_notify`、TCP 半关闭写端、读取对端
`close_notify`/EOF、等待 `FIN` ACK/quiescence，最后关闭 TCP。任一关闭步骤失败时，
报告保留失败句柄和原始错误；provider、PSA、根库和 TLS 对象的清退状态写入
`el_net_https_report`，不能把未清零的分配报告为成功。

本目录的 `tests.c` 使用同一生产 HTTP 解码器和 TCP transport，并对 TLS 调用
做脚本注入，只证明客户端编排和故障边界，不证明真实证书握手、Ring3 网络或公网。
当前共 57 项编排检查，其中 10 项覆盖有界端口与拒绝分支。
复现命令：

```text
python -X utf8 -B -u tools/network/https_client.py --output target/network-https-client/<new-run>
```

当前开发回执会明确写入 `actual_tls_handshake=false`、`ring3=false` 和
`public_https=false`。真实 TLS 端点、443 授权、Shell 接线和公网请求必须另行验收。
