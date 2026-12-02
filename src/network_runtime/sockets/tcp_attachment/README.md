# TCP Pool 挂接的显式失败所有权

入口为 [typed API](mod.rs)，原兼容 API 在 [Service](../mod.rs)，
实际测试在 [tests.rs](tests.rs)，复现入口为
[tcp_attachment_acceptance.py](../../../../tools/network/tcp_attachment_acceptance.py)。
本文件仅说明这一增量，不代替系统网络总账。

Service::try_attach_tcp_pool(interface, pool) 返回 TcpAttachment：

- Attached：原 Pool 已移动到同一个 Service 的空槽。
- Rejected { pool, reason }：将原 Pool 归还调用者，携带 TcpAttachError；
  不关闭、不 poll、不发送、不改原 transport 或授权。

错误按原 attach 顺序细分为 Interface(Error)、Pool(TcpFailure)、
InterfaceMismatch { requested, actual }、AlreadyAttached { interface } 和 NoMemory。
完整 Network 实例／InterfaceId／transport epoch 校验继续由原 Pool::interface_id
及原 Network 门执行；不能用同槽或相同地址代替完整身份。

TcpAttachError::errno() 保留原映射：关闭 Pool 的 Closed 仍为 BadHandle，
接口错误仍按原 errno 映射，接口不匹配／重复挂接为 Invalid，满槽为 NoMemory。
旧 Service::attach_tcp_pool 签名不变，内部调用同一个预检并保持失败消费 Pool 的旧语义。
需要恢复或重试的可信调用者应使用新枚举并处理返回的 Pool；显式丢弃枚举仍会放弃
所有权，must_use 只是编译诊断，不能代替调用者处理。没有新增自动 Drop 关闭行为。

拒绝只经过只读预检，返回的仍是原 Pool，原 buffer、channel／listener 身份、
传输代际、队列和累计统计保持。foreign 或 stale 错误不吞成 None、AlreadyRemoved
或控制流量。调用者可把 Pool 交回原 Network 的 Service，或用已有 Pool API 显式
shutdown；外来 Network 不能关闭原池。旧 NIC 已发布副本的完成和回收仍由设备门负责。

本增量没有创建／重建／detach Pool，没有新 Runtime、默认 grant、用户 ABI、SDK、
DHCP、DNS 发布或裸机接线，也没有让挂接成功成为任何用户网络权限。

复现命令：

    python -X utf8 -B -u tools/network/tcp_attachment_acceptance.py --out-dir target/network-tcp-attachment-final

runner 从实际 Cargo JSON 唯一 artifact 验证锁定 smoltcp 身份、features 与 rlib，
冻结共享源码闭包，执行原生真实 Network/Service/Runtime 测试、全共享测试、no_std
及七个生产门摘除反例。每个反例要求编译成功并在指定断言失败；源码仅驻内存，
产物和不可覆盖正式回执只写入指定 target。--quick 不产生正式回执。

测试中的固定 Box 存储仅用于宿主 fixture；生产路径没有分配或复制缓冲区。
真实 TCP 握手和 64 字节原缓冲收发用于验证失败重试后原 transport 仍工作；原 Runtime
共同预算、无 grant 默认拒绝和零 Budget 不调用后端另行断言。已有关闭池槽及满槽状态
通过原 Pool::shutdown／Network::remove_interface 构造，不伪造 Pool 身份。

全流程不改宿主 Windows 网卡、DNS、路由、代理、防火墙、服务、驱动或注册表。
