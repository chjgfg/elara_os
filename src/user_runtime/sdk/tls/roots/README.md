# TLS 根证书来源

server-auth-roots.pem 和 server-auth-roots.idx 由 tools/network/tls_roots.py 从 Mozilla NSS 的
NSS_3_135_RTM certdata.txt 确定性生成。唯一纳入条件是 NSS 明确标记
CKA_TRUST_SERVER_AUTH=CKT_NSS_TRUSTED_DELEGATOR；仅要求额外验证的条目不作为
本库的信任锚。manifest.json 记录源文件 SHA-256、每张证书的 DER SHA-256、
NSS 标签和 CKA_NSS_SERVER_DISTRUST_AFTER 日期。idx 为 ETR1、u16 数量及
按 DER SHA-256 排序的 40 字节记录（32 字节指纹、8 字节 UTC cutoff；零表示无 cutoff）。

复现命令：

    python -X utf8 -B -u tools/network/tls_roots.py --export src/user_runtime/sdk/tls/roots

生成器只接受固定版本和固定 SHA-256 的 NSS 源文件；缺少缓存文件时显式加
--fetch 下载。更新根证书必须审查新的 NSS 版本、源哈希、信任变化和
distrust-after 策略，再随受审查的系统镜像发布。运行时只读 boot archive
权限；/data 不参与 TLS 信任。根库文件尚未接入默认发行启动镜像。

server-auth-roots.bin 是运行时读取的 ETB1 格式：4字节标识、u16数量，随后为
32字节DER摘要、8字节distrust-after、u16 DER长度及DER。固定113张根、124718字节；
完整SHA256为76096577343d7bdc6ea6d7476e207a70e04a5a14bddcf54079a30014804e9f8d。
CA callback 完整读取并验证整库摘要后才发布候选；缺失、摘要不符或中途错误均
释放临时证书链并清空候选计数和元数据。单条DER摘要不能替代整库信任元数据校验。

开发验收已在真实Ring3中验证固定百度和YouTube服务器证书链，由生产NSS候选
直接参与Mbed TLS验证；合成测试CA仅用于独立的拒绝矩阵，不加入生产库。
fixtures/public-2026-12-09 保存固定DER，身份由 tls_root_store.py 的SHA256常量核对。
日期回调覆盖12月、合法闰日及非法日期，时间仍显式标记fixture_operator_assertion。
这些 -net none 离线结果不构成公网握手、HTTPS或生产可信时间证据。
正式入口为 tools/network/tls_root_store_acceptance.py，独立复核与证据往返入口为
tools/network/tls_root_store_verify.py；正式状态只在 docs/network.md 统一记账。

源 certdata.txt 按 Mozilla Public License 2.0 发布。证书主体是各自证书内
标识的签发者；本目录只保存 NSS 发布的服务器认证信任集合及来源元数据。
