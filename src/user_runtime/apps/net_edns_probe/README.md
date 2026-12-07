# 用户态显式 EDNS 的 Ring3 验收入口

本目录是生产用户态 DNS SDK 的独立来宾验收程序；协议实现仍在
`../../sdk/net/dns/`、`../../sdk/net/resolver/` 和
`../../sdk/net/pipeline/`。不复制 SDK，不替换原 Runtime、权限门、预算、
用户内存拷贝、16 KiB ELF 装载门或网卡资源回收门。

## 复现

在仓库根执行以下命令，输出目录必须尚不存在：

```powershell
python -X utf8 -B -u tools/network/user_edns_ring3_acceptance.py --run-guests --kind resolver --variant all --build-cache D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache --output-dir target/network-edns-resolver-formal-r2
python -X utf8 -B -u tools/network/user_edns_ring3_acceptance.py --run-guests --kind pipeline --variant all --build-cache D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache --output-dir target/network-edns-pipeline-formal-r2
python -X utf8 -B -u tools/network/user_edns_ring3_acceptance.py --verify-receipt docs/network-user-edns-ring3-resolver-acceptance-2026-12-04.json
python -X utf8 -B -u tools/network/user_edns_ring3_acceptance.py --verify-receipt docs/network-user-edns-ring3-pipeline-acceptance-2026-12-04.json
```

每个 API 批次分别编译有权、拒权镜像，每个镜像完整启动与原盘重启各一次；
四次实际启动通过才记为该批次 `milestone_passed`。省略 `--run-guests`
仅执行 native 模型、必要性反例与严格 ELF 链接，绝不计真实启动。
`--verify-receipt` 只读原始证据，不启动虚拟机。

## 证据与边界

- `wire.c` 独立构造私有应答；`mod.c` 通过真实 Ring3 socket 调用解析器，
  覆盖超 512 字节 UDP、兼容无 OPT、合法 TC、BADVERS、版本不支持、
  畸形或重复 OPT、原绝对期限、普通 DNS 兼容与保留 OPT 的 TCP 回退。
- `pipeline.c` 在一条真实 TCP53 连接上分批发送五个问题，验证逆序应答、
  一字节长度前缀切分、调用者配置已复制、无 OPT 应答、跨批复用及失败时
  已就绪结果保留和逐槽元数据。
- 正常流水线夹具每次最多发送 257 字节，仍由实际网卡验证分段；原始
  73 字节压力配置在第三批耗满 32 个发送历史槽、先于原期限超时，
  单独保留为有界资源失败证据，不记成功。原 30 秒防复用期限、队列、
  容量和费用门均未放宽，也未提前遗忘存活历史。
- 拒权镜像由原 Service 权限门返回 `-13`，用户 socket 阶段不得产生
  `SOCKET_NIC_TX`；整机启动原有的网卡 IRQ 控制帧另行验收。
- Python 报文 oracle 独立核对真实 Ethernet/IP/UDP/TCP 校验和、元组、
  完整字节流、ARP 私网身份、逐帧 Runtime 计费和零悬挂引用，不以成功日志代替报文。
- 原始启动 JSON 在 oracle 运行前独占创建并 fsync；回执绑定完整源、
  实际执行 native EXE、ELF、内核、启动归档和原始 JSON 的 SHA-256。
  独立复核重新解析启动归档，确认实际装入的 `/bin/network`。
- 编译并运行 47 个生产必要性反例；真实报文反例与 9 个内存回执反例
  分开记录，不冒充额外启动或额外协议能力。

虚拟机仅使用私有双 VirtIO hubport，回环 socket 仅用于原 UART 控制台。
不修改 Windows 网卡、DNS、路由、代理、防火墙、服务或驱动。问题名使用
`www.baidu.com` 与 `www.youtube.com`，应答地址 `203.0.113.7`
来自私有夹具；本批不证明公网 DNS、公网出网或 DNSSEC 验签。
DO/AD 与 OPT 元数据不能充当 DNSSEC 验签结果，也不表示 NSS 默认启用 EDNS。
