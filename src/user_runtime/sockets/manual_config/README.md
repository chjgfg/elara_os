# 手工 IPv4 配置 ABI 合同（开发中）

能力及正式验收状态只以 [网络账本](../../../../docs/network.md) 为准。本文说明现有实现的字节合同。[C控制SDK](../../sdk/net/manual_config/manual_config.h)和[netcfg manual](../../apps/net_dhcp/README.md)已实现并通过开发态原生模型及freestanding构建；默认发行已仅向精确受管 netd 根进程接线授权，并通过真实来宾Read协调smoke；不代表手工Apply、文件I/O、持久化或正式验收。独立受保护期望文件的[192字节记录合同](../../sdk/net/manual_config/request/README.md)另行说明。

## 入口、身份与副作用

- syscall49 op15 沿用原 64 字节请求拷贝入口。所有 u64 和 metric 使用小端；IPv4 地址四字节保持网络顺序。
- 请求 8 个 u64：`[1, action, output, 256, input, input_bytes, 0, 0]`。
- action：Read0、Apply1、Clear2。Apply 的 input_bytes 必须为160；Read/Clear 的 input 和 input_bytes 必须同时为0。
- 不接收显示接口索引、InterfaceId 或调用者时钟。可信接线通过原 Runtime 为精确 Pid 授予一个完整 InterfaceId；每次调用重新验证实例、槽位和代际。
- 配置权限独立于 query、UDP/TCP、DHCP 和 DHCP policy；fork/spawn 不继承，退出清除授权但不擅自撤销系统配置。再次授予必须走可信接线，不能由用户传入一个索引取得。
- 输入先复制为固定类型；原完整256字节输出检查、全部页的写 pin、原 Service 实例匹配和原256字节 I/O 准入，全部先于 provider 副作用。准入后的 provider 错误保留请求成本，完成量为0；成功完成量256。
- 非法参数/容量不足由核心预检拒绝，不撤销当前配置。等待 TCP 退休是成功的显式进度，不是配置已应用；只允许重试同一请求。

## 输入配置（160字节）

| 偏移 | 长度 | 字面含义 |
| --- | --- | --- |
| 0 | 8 | version=1 |
| 8 | 8 | bytes=160 |
| 16 | 4 | IPv4 地址 |
| 20 | 1 | prefix，0..32 |
| 21 | 1 | DNS presence bits，仅bit0/bit1 |
| 22 | 2 | 零 |
| 24 | 4 | DNS0，不存在时全零 |
| 28 | 4 | DNS1，不存在时全零 |
| 32 | 128 | 8个16字节路由槽；保留稀疏位置与输入顺序 |

每路由槽相对偏移：network[4]0、prefix[1]4、flags[1]5、metric[2]6、gateway[4]8、zero[4]12。flags只能为0（整槽全零）、1（存在且无gateway）或3（存在且有gateway）。prefix、DNS存在位、所有保留字节均先于 provider 校验；实际地址合法性、网络规范形式、网关可达性、重复地址/路由及容量仍由原核心事务校验。

## 输出状态（256字节）

| 偏移 | 长度 | 字面含义 |
| --- | --- | --- |
| 0 | 8 | version=1 |
| 8 | 8 | bytes=256 |
| 16 | 8 | 显示接口索引1..4；不是授权或跨boot身份 |
| 24 | 8 | 原Service now_ms |
| 32 | 8 | state：Inactive0、Applied1、RetiringApply2、RetiringClear3 |
| 40 | 8 | 本次progress：Read0、Applied1、RetiringTcp2 |
| 48 | 8 | 原IPv4配置代际；未曾配置时可能为0 |
| 56 | 40 | 全零 |
| 96 | 160 | Applied为已提交配置；RetiringApply为尚未生效的完整请求；其他state全零 |

Inactive只表示没有手工配置，不表示接口没有DHCP地址。RetiringApply的payload不能用于DNS发布、路由选择或套接字创建。读取不能推进时钟或替代原Pool poll。导出配置后的重新导入必须重过当次授权、接口代际、核心预检和退休门，不能恢复旧句柄或发布身份。

## DNS只读投影兼容

原op9仍为128字节、仍使用原query授权和publisher/Network/interface/publication完整身份。byte94现在是source-kind：DHCP0、Manual1，byte95仍为0。Manual必须为stable detail0且96..127期限全零；不把手工来源伪造成无限DHCP租约。未更新的SDK遇到该新来源会拒绝，不能据此跳过格式/身份校验。
