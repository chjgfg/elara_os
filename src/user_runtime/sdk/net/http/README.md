# 有界用户态 HTTP

`mod.c` 保留原 HTTP/1.0 request/head API，另提供显式 HTTP/1.1 request、
caller-owned streaming decoder 和有界客户端。传输只走原 syscall49。

新解码器接受单 Content-Length、EOF 或单一 chunked framing；跨任意
切片解码 chunk 正文，输出保留原 header，正文不含 chunk 元数据。默认
`curl` 发送 HTTP/1.0 请求，`--http1.1` 显式选择 HTTP/1.1；命令层
两者共用有界端口HTTP入口，原显式HTTP/1.0 SDK入口保持兼容。

配置上限：header 8192 字节，body 32768 字节，单 chunk 不超过 body，
chunk 数至多1024，chunk metadata 至多16384，hex size 行至多64字符。
调用者缓冲16至40960字节；命令助手进一步限制 body/chunk 4096、
chunk数128、metadata4096、输出缓冲8192。边界耗尽即显式失败。

拒绝 TE+CL、重复 TE/CL、非 chunked coding、坏 CRLF、溢出、超限及
截断；暂不支持1xx、chunk extension、非空 trailer、重定向跟随、
压缩、HTTP keep-alive 或 TLS。收到200至599状态不等于 HTTPS可用。

新客户端复用原权限/预算/Socket，单次<=1472字节，共享绝对deadline，
解码完成后还须shutdown-write、读到EOF并确认本端FIN已获确认；
任何额外字节均失败，close后再核对截止。失败不发布部分成功输出；report单列传输结果、
syscall错误、close错误和未关闭句柄，close失败可显式重试。

对端先FIN的正常关闭，由原TCP引擎在单个有效非RST ACK上保存
原descriptor/代际/完整tuple的LastAck→Closed证明。仅Closed、RST、
错误ACK或超时不等于FIN被确认；证明不跨连接复用。主动关闭原门保留。

原生验收与摘门反例：`tools/network/user_http11_acceptance.py`。原生
模型不计为Ring3或wire证据。真实来宾验收由独立HTTP11 runner负责；
完整能力以[网络唯一账本](../../../../../docs/network.md)为准。

命令助手可信构建从同一Rust声明取得16个不重用候选端口。释放连接
不清历史；耗尽显式返回EL_NET_PORT_EXHAUSTED。长期安全复用尚未完成。
连续请求及完整FIN/ACK的当前同源交付状态须以网络账本的正式回执及独立复验为准，不借用旧分支结果。
