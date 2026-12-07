# Ring3 Shell 网络命令

## 2026-12-05 开发中：公共 DNS 受权种子接线

本批为公共 dispatcher 的 fixed/DHCP helper 增加 lazy seeded NSS API，只有实际
选择 DNS source 时才经 syscall50 请求完整 16B，原 ERS1 校验全部通过后取 LE16
事务 ID。literal/hosts 不读取种子；完整 VFS 配置加载仍先执行。失败不回退至
时钟/PID或固定 nonce，AGAIN 重试沿最初的绝对 deadline，源端口仍为53000。
环境变量 ELARA_ENTROPY 只携带 token 数据，能力必须实际继承；不把变量存在当授权。
原显式 nonce SDK API 继续保留，通用 exec 仍可能保留 token，不能宣称自动撤权。

当前开发包含 C/SDK 测试和公共 Ring3 验收工具，正式状态以
[网络账本](../../../../docs/network.md) 顶部契约及唯一正式回执为准。未生成正式
回执并通过独立复验前不算交付；也不证明公网、随机源端口、DNSSEC 或 TLS。


`arguments.c` 负责有界参数解析。`getent` 和 `curl` 使用同一个
multicall dispatcher，由真实 `argv[0]` 区分；它严格读取只读启动卷
`/etc/nss-dns.conf`，再将命令交给固定 NSS 或 DHCP NSS helper。两者沿用
原 Shell fork/exec、输出句柄、退出码和同一个 Runtime。固定 helper 保留原
NSS/VFS 和 UDP-only 路径；DHCP helper 通过 selected NSS 查询 applied DNS。
两者最后都使用原用户态 NET SDK 和 syscall49 发起 DNS/HTTP。
HTTP传输由同任务exec的固定模式 `/lib/net-http` 或DHCP模式
`/lib/net-http-dhcp` 承接。两个镜像共享同一生产源码和SDK。默认仍调用原HTTP1.0
API；显式 `--http1.1` 选择有界chunked/Content-Length/EOF解码。前端
将原绝对deadline和已解析peer作为数据传入，不新增权限或预算。
原exec ABI允许暂时返回 `-EL_AGAIN`；前端沿同一绝对截止等待1tick
后重试，权限等其他错误不重试，等待失败显式返回错误。

```text
/bin/getent hosts www.baidu.com
/bin/curl -i http://www.baidu.com/robots.txt
/bin/curl --http1.1 -i http://www.baidu.com/robots.txt
/bin/getent hosts www.youtube.com
/bin/curl -i http://www.youtube.com/robots.txt
status
```

生产构建分别链接 dispatcher、固定 NSS、DHCP NSS、成功结果和两个 HTTP，共六个 NET executable；镜像必须安装
`/etc/nss-dns.conf`、原 NSS 配置、`/lib/net-cli-fixed`、`/lib/net-cli-dhcp`、
`/lib/net-cli-result`、`/lib/net-http` 及 `/lib/net-http-dhcp`。selector 只能明确写 `fixed` 或 `dhcp IF SLOT`（接口 1..4、slot 0..1）；
缺失、畸形、读取或关闭错误均失败，没有默认模式，也不在 DHCP 查询失败时转向固定 DNS。
dispatcher 把初始 tick+8000 的绝对 deadline 传给所选 helper；DHCP helper 每次 DNS source
查询都重新取 applied publication，使用3次尝试和10tick重试窗口（旧未交付候选为100tick）。
显式无效的stderr句柄在公共入口读取任何配置前拒绝；未提供stderr时沿原约定回落stdout。
DHCP helper 在 DNS 前验证 host、path、flags、
句柄环境和原 deadline；DNS 失败就地输出诊断，成功才 exec result helper，
由后者输出 getent 结果或同任务 exec HTTP helper，exec 重试不重置 deadline。
本轮真实 Ring3 入口为 `dhcp_shell_nss_fixed.py`（公共 fixed dispatcher）和
`dhcp_shell_nss_acceptance.py`（DHCP 生命周期下的真实 Shell 命令）；
`dhcp_shell_nss_mainline.py` 聚合同源 native 与两组 Ring3 回执并独立复验。
历史 `shell_nss_ring3_acceptance.py` 保留原 fixed ELF 接口，不能证明本轮 dispatcher。
DHCP专用验收盘含协调程序，保持原BootArchive的32普通文件上限，只安装窄版
`/lib/net-http-dhcp`；宽版仍严格构建并保留profile/ELF证据，在fixed盘实际执行。
两类验收盘的安装清单不同，不能把构建成功说成DHCP盘也安装或执行了宽版。
旧 HTTP11 有独立原生和私有 Ring3 验收。旧回执只证明其冻结源码，
不自动适用于本轮改动。所有测试均不修改Windows网络配置。

固定 helper 先经原路径规范化与 `el_open` 授权门读取 `/etc/nsswitch.conf`，
按 `hosts:` 顺序读取 `/etc/hosts`、`/etc/resolv.conf`。配置中的单个
`nameserver` 决定 DNS 对端，不再在命令中写死 `10.0.2.3`。只有
`NO_ADDRESS` 可以继续下一个源；权限、配置、超时等错误立即停止。
即使查询字面 IP 或 hosts 命中，也必须先成功加载完整所需配置。
getent 的这两种命中不联网；curl 不发 DNS 帧，HTTP 仍须原 TCP80 授权。

DNS本地端口53000；固定HTTP助手仅请求原54000至54015候选区间，
DHCP助手仅请求原54000至54001区间，从中选择仍未使用的TCP源端口。
两者均须完整落在原授权内，没有失败后缩范围回退。selector读取、helper exec、NSS配置读取、DNS与HTTP共用初始tick+8000绝对截止，
配置末次close返回后额外检查截止。原
8192字节响应缓冲串行复用为4096字节配置 scratch、解析 scratch 和
HTTP前端解析；exec后由助手的8192字节缓冲承接HTTP响应。默认仍为原普通 DNS、UDP-only，不启用 EDNS、DNSSEC 或
TCP fallback。固定 helper 显式调用 `el_net_nss_resolve_udp_only_seeded`，其策略门在
literal/files/DNS 之前拒绝 `TCP_ON_TC`；直接 UDP-only resolver 也先
拒绝该策略。通用 NSS/resolver API 仍保留原 TCP fallback 与显式 EDNS
能力。HTTP 仍仅 GET/80，默认 body，`-i` 输出完整 response。
HTTP 状态码不强行改成传输错误，正式公网门要求实际200至399响应。
同一次启动fixed可使用至多16个不同HTTP源端口，DHCP最多2个；每次仍经过
原完整TCP授权。耗尽后明确失败，当前不清除端口历史，也不做TIME-WAIT
回收或长期安全复用。私有来宾验收的连续请求次数以正式回执为准。

HTTPS、userinfo、显式端口、fragment和危险路径返回2，且不读取配置
或联网。传输错误返回1，DNS无地址6，成功结果输出失败23，超时28，响应超界63。
dispatcher及原fixed诊断输出短写仍保留原业务错误码。
本 multicall 不提供 TLS、重定向跟随、通用 POSIX 选项、并发 HTTP、
ip/ping/ss 或配置服务；其他独立命令和服务能力以网络全局账本为准。
NSS 的显式 EDNS API 另有独立验收，未改变本命令默认协议。

本轮原生开发检查与同源集成入口：

```text
python -X utf8 -B -u src/user_runtime/apps/net_cli/bridge_native.py
python -X utf8 -B -u tools/network/dhcp_shell_nss_mainline.py --help
python -X utf8 -B -u tools/network/dhcp_shell_nss_fixed.py --help
python -X utf8 -B -u tools/network/dhcp_shell_nss_acceptance.py --help
```

bridge 直接编译生产 dispatcher/DHCP/result 和真实 DNS encoder，
selected load/lookup 仍为模型。原开发运行 73 场景、33162 次断言；
真实 selected SDK 原生运行 104 场景、2273 次断言，保留原 adapter
58 场景、1076 次断言。八个必要性对照均须先严格编译，再命中各自指定业务断言，
不能用编译失败或无关 mock 失败冒充机制必要性。
这些数值仅为 native/build 证据；正式交付必须另有当前同源 Ring3 与汇总回执。

生产 DHCP 使用 `el_net_nss_selected_load_dhcp`，复用 NSS sources 核心，
在读取 sources 前拒绝 fixed selector，不链接不适用的静态 resolv.conf parser。
`compiler_memory.py` 仅对 DHCP image 省去 frame chain，
仅对 `net/dns_config/` translation units 禁止普通内联并保留 inline hints；
未删除参数、权限、身份、错误或期限门，也未放宽 16 KiB、W^X 和链接检查。
当前开发构建八个 ELF 字节数依次为 dispatcher 7600、fixed 14832、
DHCP 16264、result 6000、固定HTTP 11504、DHCP HTTP 11504、compiler_memory 4816、
compiler_memory_override 4848；全部通过无未定义符号、无 NEEDED/INTERP、
W^X、入口和容量检查，以及容量/入口/W^X 三项 ELF 篡改拒绝。
固定HTTP镜像字节保持，DHCP镜像仅改变固定可信路径和端口范围。
八个镜像逐一接受容量、入口和W^X共24项篡改拒绝。上述仅为开发构建结果，
仍须当前同源Ring3及聚合回执；旧七镜像回执不代替本轮验收。

历史 HTTP11 native 入口（只证明该入口所列 HTTP/fixed 边界）：

```text
python -X utf8 -B -u tools/network/user_http11_acceptance.py --output-dir target/network-http11-native-r1 --compiler-cache D:/develop/workspace/rust_workspace/elara_os/target/network-guest-build-cache/native
```

该命令使用同一工作区的原共享runtime和compiler-memory ABI。输出目录
必须是 `target/` 下的新目录，重跑须换目录名。

runner 要求27项命令边界、36项完整生产链场景及2236次断言，另有
16项 UDP-only API 限制场景。11项控制由8项原摘门、真实旧 CLI
历史对照及2项 UDP-only 策略摘门组成。每项必须先编译成功，再由
指定业务断言退出1；原生模型结果不计为 Ring3、wire 或公网证据。
历史 CLI 和4项原应用/API容量回归都保留原16 KiB、W^X、无未定义符号、
无 NEEDED/INTERP 门及3项 ELF 反例，并绑定实际源码、共享 runtime
和产物 SHA；新增HTTP助手亦须通过相同ELF门。历史HTTP11前端实测14424字节，
助手初测11872字节，最终字节数以同源回执为准；历史原 NSS 应用16248、
原 pipeline 应用15040、显式 EDNS NSS APIs 14032、显式 EDNS pipeline
APIs 10016。原 NSS 应用只将既有 trace helper 设为 noinline 以共享
诊断分支；没有放宽容量门。历史NSS回执有18项独立篡改拒绝；
本轮HTTP原生回执独立验证11类篡改，并对前端和助手逐一核对ELF。
回执经fsync和JSON往返；`--verify-receipt` 只回放证据，不产生新启动。

标准编译器内存 ABI 与共享 runtime 的身份、16 KiB 装载边界由链接
审计绑定；本 native runner 不声称执行 `/bin/compiler_memory` 或
`/bin/compiler_memory_override`。

本目录 README 只记录上述命令接线与 native 证据；网络全局范围由
[网络唯一账本](../../../../docs/network.md) 管理，Ring3、公网、TLS 和
通用 POSIX 能力须分别验收。
