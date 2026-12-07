# DNS 只读 syscall49 op9

[mod.rs](mod.rs) 定义固定128字节输出、非零完整身份类型和显式查询状态，复用原 syscall49 请求复制、provider 绑定、用户写权限、pin 及 Runtime/IoShaper 结算门。原 query grant 的实际接口选择和 applied publication 在 [Service 模块](../../../network_runtime/sockets/dns_query/README.md) 完成；[tests.rs](tests.rs) 检查真实 provider 进入次数、失败费用、跨页及原身份门。完整 ABI、验收入口及未接线边界统一见 Service 模块入口。
