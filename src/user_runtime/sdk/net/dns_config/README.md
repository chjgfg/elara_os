# Applied DHCP DNS C SDK

[dns_config.h](dns_config.h) 是固定请求和128字节响应布局定义；[mod.c](mod.c) 只发 syscall49 op9，保留负 errno，严格验证状态、reserved、身份、DNS presence 和租约绝对时间。`el_dns_config_query` 返回0后仍须检查显式状态；`el_dns_config_identity` 仅允许 Ready 提取原 display index 和四元组，Exact Ready 必须逐项等于请求。SDK 在 syscall 前拒绝另一接口的票据，raw ABI 也独立携带 selected/expected 两个 index 并由 Service 复核。

[native_tests.c](native_tests.c) 通过实际 SDK 和 modeled syscall 检查畸形输出及权限边界，不产生 host 网络操作。源码、runner 和系统集成限制见 [Service 入口](../../../../network_runtime/sockets/dns_query/README.md)。

已应用配置到用户态UDP/A查询的独立开发适配器见 [resolver入口](resolver/README.md)。op10 现通过原 Runtime/Service 把 query grant、UDP Policy、完整 InterfaceId 与 applied publication 原子绑定到 socket；op11 可读取 publication 撤销状态。该适配器仍不安装系统NSS，也没有真实 Ring3/NIC 端到端验收。
