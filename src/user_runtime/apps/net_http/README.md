# HTTP 执行助手

生产镜像路径 `/lib/net-http`，由 `compiler_memory.build` 严格编译为
独立<=16KiB的W^X ELF，Shell和NSS镜像入口均安装同一助手。
`getent/curl` 前端完成原NSS解析后，以原任务exec助手，保持Runtime、
预算和非CLOEXEC输出句柄。原TCP syscall49授权仍决定能否发包。

精确7个argv：固定助手路径、host、path、十进制IPv4、原绝对deadline、
是否输出headers的0/1、选择HTTP1.1的0/1。环境只接受唯一且非零的
`ELARA_STDOUT`、`ELARA_STDERR`。未知/重复环境、坏参数和超过当前
tick+8000的截止返回2；助手不重算截止、不做DNS、不授予网络权限。
前端执行助手时处理原exec ABI的 `-EL_AGAIN`，沿原截止等待1tick后
重试；权限错误不重试，等待被中断时显式失败，不把暂时等待报成IO。

协议0发送HTTP/1.0请求，协议1发送HTTP/1.1请求；两者复用显式有界端口
连接、同一响应解码器和关闭流程。输出/退出码
沿用前端原契约：普通传输错误1、输出失败23、超时28、超界63；
成功时默认body，`-i`保留原header及解码后的正文。close失败由任务
退出路径清退残留资源；SDK report不将该句柄谎报已关闭。

`tests.c` 验证真实助手的62项参数、协议和环境边界，SDK传输为模型。
源码与回执入口见 `tools/network/user_http11_acceptance.py`；原HTTP1.0
27项命令和原36项NSS链必须继续通过。私有Ring3夹具使用
来宾hosts将 `www.baidu.com` 映射私有地址，绝不冒充公网百度响应。

可信镜像从唯一 Rust CLI_TCP_PORTS 声明取得54000至54015共16个候选，
每次连接仍须通过原进程完整授权；argv/env不携带权限。默认镜像构建
选用可信profile，显式 tcp_port_profile=False 的兼容/反例镜像仍请求
单端口。关闭不会清除传输实例历史；区间耗尽返回显式错误，尚不提供
长期端口复用或TIME-WAIT回收。

成功不止意味着正文已解码：助手沿原绝对deadline发出shutdown-write，
读到对端EOF，确认本端FIN已获确认，才close并发布stdout；完成后仍有
额外字节即失败。关闭失败不丢失SDK report中的句柄所有权。

同次启动连续请求和完整FIN/ACK的当前同源交付状态，由网络账本的
正式回执及独立复验判定；未通过时保持开发状态。私有Ring3夹具不代表公网或HTTPS交付。
