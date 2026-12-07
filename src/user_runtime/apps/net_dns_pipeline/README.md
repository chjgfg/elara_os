# 独立用户态 DNS 流水线启动夹具

本目录的 mod.c 是单独用户程序，构建后仍映射为启动归档的 /bin/network。
它不向原 net_dns 或 NSS 探针叠加代码，不提高原 16384 字节 ELF 装载门。
生产 API、连接状态机与 native 开发入口见 ../../sdk/net/pipeline/README.md。
本目录 tests.c 分别验证夹具生成器/诊断输出及生产server的有界生命周期；
syscall明确建模，这些检查不能代替实际 Ring3 启动。

## 对照场景

允许镜像中两个真实用户进程复用原 Runtime、Service、TCP pool、VirtIO DMA
与本地继承管道。服务端先 listen，再经本地管道发布 ready；客户端显式打开 TCP53。
第一批为 www.baidu.com / www.youtube.com，ID 0x1234 / 0x1235。服务端必须收到并
验证两个完整问题后才能生成响应，然后以 0x1235、0x1234 逆序发送。首帧长度前缀
第一个字节独立发送并等待两 tick，余下两个完整 DNS 帧尾部合在一次发送中。
客户端取完两结果后提交第二批 0x1236，仍使用相同 fd 与同一 TCP tuple/握手。
第三个结果取完后仅排队 0x1237，随后 cancel，必须终止本地能力且该查询不出线。
预期地址 203.0.113.7 / .8 / .9 全部是明确私有夹具，不是公共网站响应。

拒绝镜像复用原独立授权：UDP53 允许，但 TCP 仅授 HTTP80。pipeline_open 必须
经原 TCP53 门返回 EL_NET_PERMISSION/-13，fd 保持 -1、零 TCP 读写、线上零 TCP。
随后显式标记 UDP_CONTROL_BEGIN，才执行独立 160 字节 UDP 原服务往返，验证
原 wire 费用与最终回收；这条对照不能被记为被拒绝 pipeline 已经查询成功。
UDP send成功只代表入队，服务端必须等客户端经原继承管道确认收到回复后再close。
首轮真实拒绝启动曾因过早close撤销未出线回复而失败；不能通过sleep、加大deadline
或改变原Service撤销语义掩盖。新增四场景/502项生产server建模检查，恢复原关闭顺序
须编译成功并在delivered/dropped/done_reads断言失败；此反例不计真实启动。
两个镜像最终都要求进程退出 80、actors/sockets/references 全零、原物理页回收、
原完整 Shell、块 IRQ、原始双网卡 IRQ、重启持久化与最终 USER_ACCEPTANCE_OK。

所有用户诊断都先在 256 字节 record 内生成带换行的完整记录，再单次调用原
el_write_wait；不以多次 write 拼一行。超界、缺换行、partial 和 AGAIN 会令诊断
失败，不重试尾部。native 检查真实 emitter 的单次 syscall、256 字节边界、最大
u64 十进制、partial/AGAIN 等；把生产 emitter 改回两次写必须在指定断言失败。
这遵循原 syscall.rs 的 stdout 256 字节门，不修改 UART 或内核网络日志规则。

## 工具与当前证据

tools/network/user_dns_pipeline_ring3_acceptance.py 是入口；默认只跑 native、
夹具检查、合成解码器自测和严格应用链接。--build-only 额外编译两权限镜像，
每个镜像运行原 Rust build/Clippy；仅 --run-guests 才会启动 QEMU。

~~~powershell
python -X utf8 -B -u tools/network/user_dns_pipeline_ring3_acceptance.py --build-only
python -X utf8 -B -u tools/network/user_dns_pipeline_ring3_acceptance.py --run-guests
python -X utf8 -B -u tools/network/user_dns_pipeline_ring3_acceptance.py --verify-receipt target/network-user-dns-pipeline-ring3/intx.json
~~~

每个 interrupt 模式的实际运行计划为允许/拒绝各 fresh/reboot，共四次完整启动。
--mode msix 单独运行另一 interrupt 模式。独立开发回执尚未启动这些镜像，
prepared_not_booted 与 fresh_boots=0 必须保留，不能用合成 trace 或旧启动冒充。
统一集成由主 agent 独占QEMU；正式入口为 tools/network/user_dns_pipeline_integration.py，
准确范围、源码冻结、历史回执保护与四启动完整门见 docs/network.md 的
“用户态DNS持久连接与四槽流水线”。只有正式JSON及独立verify通过才认领交付，
不能把上面的可运行入口当作已执行回执。

用户程序使用 --no-undefined 严格链接，工具独立核对 ELF64、ET_DYN、入口映射、
W^X、零 DT_NEEDED/PT_INTERP、零有名字的未定义动态符号与原 16 KiB 文件门。
ELF 容量、入口和 W^X 篡改必须被拒绝。所有 C 仍通过原 SDK，无额外 ABI 实现。

在独立开发分支尚未合入共享 compiler-memory ABI 时，允许仅以 --runtime-source
指定主树现有 runtime.c 作尺寸/链接开发。开发实跑来源为已验证存在的
D:/develop/workspace/rust_workspace/elara_os/src/user_runtime/sdk/runtime.c，工具同时
冻结它实际引用的 elara.h、compiler_memory/mod.h 三个文件哈希，external=true。
没有复制这些文件或修改本分支原 runtime.c；统一集成后应使用默认本树来源重跑。

原 API 的 78 项、8 个必要性反例，旧 one-shot 20 项、UDP/HTTP/parser 5 组与
8192 恶意输入在同轮重跑。夹具 native 26 项，独立日志必要性反例 1 项；
另有上述4场景/502项生产server生命周期检查与1项旧关闭顺序反例，分开计数。
user_dns_pipeline_wire.py 按实际 NIC 字节独立解 IPv4/TCP 校验和、连接 tuple、
双向握手、连续流、DNS 帧与完整问题/RR、两批顺序、逆序、分段前缀、跨 DNS
边界的 TCP payload、取消未发送、每帧原 Runtime 费用与最终引用。允许/拒绝
分别有 8/5 个 trace 篡改反例，包括修复 checksum 后篡改问题/响应 ID，不能
只凭校验和错误失败。合成 trace 自测明确标 synthetic_only，不计 wire/boot。

JSON 回执记录完整来源、原始命令/输出和外部 runtime 身份，写后回读往返；
正式集成runner还在每次capture返回后立即保存完整结果及source/kernel/app身份；
后续启动失败不丢弃已完成记录。capture抛异常时仅保存已收UART和异常，明确退出码
及完整性未知，不把片段冒充完整raw日志。正式四启动必须来自修复后同一份冻结源码。
verify-receipt 只读复核源码冻结、真实 ELF、记录证据与独立 wire，不重新启动。
本夹具仅使用 QEMU 进程内私有 hub；不配置 Windows 网卡、路由、DNS、代理、
防火墙、服务或驱动，不连接公网，不证明 HTTPS 或完整 DNS/NSS 完成。
