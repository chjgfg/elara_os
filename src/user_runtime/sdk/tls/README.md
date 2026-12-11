# Freestanding TLS provider 前置

此目录把未修改的 Mbed TLS 4.1.2（内含 TF-PSA-Crypto 1.1.2）接到原用户 ABI。
调用方包括 apps/tls_provider_probe/mod.c 和 apps/net_https/mod.c；
各自的运行证据及限制以 docs/network.md 为准。

上游来源是 Mbed-TLS/mbedtls 官方 release mbedtls-4.1.2 的
mbedtls-4.1.2.tar.bz2；SHA256 为
392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126。
构建器逐件比对解包源码和归档原字节，不修改上游。许可证原件保留在归档内，
provider 采用上游双许可中的 Apache-2.0 选项；TF-PSA-Crypto 及第三方文件按
各自原始许可证分发。正式证据保留完整来源归档，不能只保存静态二进制。

平台适配只支持一个同步 PID/TID owner；它不是可跨 fork 或并行共享的会话 API。
分配复用原 el_calloc/el_free 申请一次会话工作区，最多192个存活分配、
128 KiB live bytes；16字节对齐余量使 backing 为134144字节（SDK映射33页），
计入原进程及物理内存额度。固定槽记录分配范围，释放立即清零，空洞可重用；
碎片不能容纳时显式失败，不扩容。会话结束擦除整个工作区并回收 backing；
backing 回收失败保留失败状态，禁止开始下一会话。
熵复用原 syscall50 和 ERS1 解码，一次绝对 deadline、最多4次源调用，无隐式回退；
来源 instance/generation/object、virtualized 标记、调用后 owner/deadline 都核对。
支持长度的失败输出、局部 seed/packet/info 均清零。virtualized 是可信组合输入，
环境变量中的数值本身不授任何权；实际 capability 仍由内核授权和显式继承。

probe 用真实 psa_crypto_init/psa_generate_random 生成417字节后擦除，
VERIFY_REQUIRED 与主机名 www.baidu.com 配置保持，但只把 ClientHello 写入计数回调，
接收回调始终 WANT_READ。没有连接到对端，没有成功握手。根库专用probe另外将
固定NSS服务器根、CA候选回调、ServerAuth用途及证书时间回调接到Mbed TLS验证器，
离线验证固定百度/YouTube服务器链，并执行合成链拒绝矩阵；详见 roots/README.md。
普通启动归档已携带固定生产根库，HTTPS helper 已有真实 Ring3 TLS fixture 与百度/Chinaz 公网 HTTPS 验收；
时间仍来自显式fixture批准，生产可信墙钟和公网联网闭环继续待办。
MBEDTLS_TEST_SW_INET_PTON 选择上游已有软件 IP parser，13个原始向量在来宾执行。

开发入口为 tools/network/tls_provider.py；默认仅构建，--native 为同源C边界和
五项编译成功后业务失败的摘门；--ring3 为完整统一内核的额外provider场景。
正式入口 tools/network/tls_provider_acceptance.py 运行同源矩阵，
tools/network/tls_provider_verify.py 只读核对及导出再导入。正式通过、Git交付和
尚未完成的P1/P2范围只在 docs/network.md 统一记账。
