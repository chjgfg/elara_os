# 可信种子获取入口

入口为本目录 `mod.rs`，硬件操作位于 `../device/baremetal/entropy/mod.rs`，
用户适配器位于 `../user_runtime/entropy/mod.rs`，C SDK 位于
`../user_runtime/sdk/entropy/entropy.h`。网络总能力以 `../../docs/network.md` 为权威；
本模块为显式授权的可信内核提供器和用户态种子服务；不表示 TLS、HTTPS 或系统默认密码随机数服务已完成。
共享的真实平台提供器位于 `../user_runtime/baremetal/platform_entropy.rs`，原独立熵 probe
仍保留自己的启动及验收流程。公共 getent/curl 的 DNS-only 受权种子接线与独立 provider
共存验收以网络总账本顶部及本批正式回执为准；缺少正式回执时仍是开发中的增量，不能用
原独立熵回执替代公共 DNS 的 wire 证据。
共享策略由用户适配器装载一次，库和用户内核仅重导出同一模块；独立及动态生成的
Runtime 根无需额外定义全局熵模块，也不会产生第二份身份计数器。

## 契约

- 仅 CPU RDSEED；先读 CPUID.7.0:EBX[18]，每次在实际执行 CPU 上重查。
- 默认未批准；可信内核必须显式选择 `Approval::TrustCpuRdseed`。CPUID 只表示指令
  可用，不能证明硬件或虚拟机提供者可信。虚拟化位随来源质量写入用户包。
- 单请求 1..208 字节种子，每 8 字节最多 16 次尝试，无 RDRAND/时钟/PID/固定种子
  回退，无自制 DRBG。全部失败均有类型化错误，不用 Option 隐藏降级。
- 实例与 object 用不复用原子 ID，原始 ID 域严格小于 bit62，耗尽后永久拒绝分配，
  不允许 OR 标签产生别名；object 带独立高位域；替换源必须变更 object 和
  generation 并重新批准；撤销后旧源不可重新批准。
- syscall50(handle, writable_packet, packet_bytes) 只接受显式授予且有读取权限的 External
  capability，沿原 Runtime 权限、地址检查、pin/usercopy、共享 I/O 准入及费用完成门。
  普通 read 不获得熵能力。
- 每请求先保留最坏采样成本：48 + ceil(seed_bytes/8) * 16 * 8。
  即使源暂不可用仍保留准入费用；外部进度另计，不能通过失败反复免费重试。
- 包为 48 字节 LE 头加种子：ERS1、版本1、头长48、source1、quality1、flags(bit0=
  virtualized)、instance、generation、object、payload_len、6字节零保留区。
- 源部分失败或后端错误/短成功均不向用户发布种子。SDK 先验证完整包，再更新输出
  和 provenance；错误时应用缓冲区保持原样。不声称编译器保证栈密钥清零。

## 验收入口

`python -X utf8 -B -u tools/network/entropy_acceptance.py native --output target/network-entropy-mainline-r1/native`

`python -X utf8 -B -u tools/network/entropy_acceptance.py ring3 --output target/network-entropy-mainline-r1/ring3`

`python -X utf8 -B -u tools/network/entropy_acceptance.py verify --output target/network-entropy-mainline-r1/native`

`python -X utf8 -B -u tools/network/entropy_acceptance.py tamper --output target/network-entropy-mainline-r1/ring3`

原生门覆盖核心与 syscall50 测试、既有用户运行时回归、37 项 SDK 检查、no_std 和
严格 Clippy；6 个摘门副本必须编译成功并命中对应业务断言才计通过。独立回读校验
绑定源码快照、命令、二进制摘要及启动完整性；篡改控制只在内存副本中运行。
控制使用逐次 rustc 编译及独立二进制，不复用同名 Cargo 控制测试缓存；smoltcp 来自
Cargo JSON 明确返回的唯一固定版本产物，拒绝宿主联网功能。兼容检查包含旧配置、
Runtime、DMA 动态生成根，以及固定 no_std 和内核根。旧独立 NIC 内核的共享 IPv6
编译检查显式传入 smoltcp/proto-ipv6，不把它写成默认特性已修复或真实 NIC 启动。

验收使用真实 CPU provider 和实际 Ring3 syscall。未批准、CPUID禁用、真实取到一个
word 后的部分失败分别是独立控制镜像，全部继续完成既有用户态启动与 Shell 验收。
QEMU 仅证明选定 provider、权限和错误路径；不能证明物理熵强度。
虚拟机 `-net none`，不添加 TAP，不修改 Windows 网络配置。

规范依据：Intel SDM 的 RDSEED/CPUID 指令说明及 Rust core::arch::x86_64::_rdseed64_step。
