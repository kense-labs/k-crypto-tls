# 有限域契约验证

- 实现提交 `1b531beb952c98ca3d1f983d975619d5812c01af`，工具 `k v0.9.3-3-g3b7fb1f-dirty (runtime 2cc3ef25422c)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为实验性 TLS 1.3 客户端。支持实时 X25519、Ed25519 直接签发的单 DNS SAN 证书、P-256/SHA-256 服务端证书链与多 SAN、CertificateVerify、双方 Finished、ChaCha20-Poly1305 双向记录和发送关闭通知。保留离线接收接口。仅支持空会话 ID、单条 ServerHello、空扩展、SNI 回执、supported_groups 及专用接口的 h2 ALPN，支持服务器请求单张 Ed25519 或 P-256 客户端证书并核对签名密钥，未支持完整 PKIX、票据或密钥更新。未证明侧信道安全、任意输入正确性或网络活性。禁止用于生产。 EncryptedExtensions 允许单个 supported_groups 列表，仍严格核对 ALPN。
- [独立判据及枚举](model.k) 生成 992 个观察值，期望为真的有 214 个，为假的有 778 个。
- 输入边界为保留离线握手 16 项和 RFC 7748 密钥交换 72 项。增加两种扩展顺序的 ServerHello 原文及逐字节翻转最低位 182 项，另有接收序号、密钥、密文及标签变化的 16 项组合，检查失败时输出与会话状态。保留以上 286 项，新增 64 项 CertificateRequest 输入、8 项 RFC 8032 签名及错误密钥和缓冲区检查，保留前 358 项，新增 64 组服务端证书列表的中间证书、根证书、扩展、尾部、签名算法及名称组合，保留以上 422 项，增加 32 项签名方案协商和 32 项 P-256 客户端证明检查，覆盖私有标量、曲线标识、公钥、长度及证书截断组合，失败保留转录和发送缓冲区，共 486 项。实时网络互通单独实测，不在 TLC 枚举内。 保留 486 项，增加 442 项 EncryptedExtensions 判定。两种模式、七种报文、全部前缀及逐字节最低位翻转，检查输入不变。 新增 64 项组列表、重复扩展和 h2 模式组合，检查长度、组标识重复和输入保持。
- 契约文件 SHA-256 为 `9da70203d43218b63b95786acdcbfbb563454c43307f5b4de910591303590a1b`。

## 结果

```text
states: 1983 generated, 992 distinct, 0 left on queue, depth 2
actions (times enabled): Done=991 Evaluate=991
VERDICT: PASS
states: 1985 generated, 993 distinct, 0 left on queue, depth 2
actions (times enabled): Done=992 Evaluate=992
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `kind == 10 && !groups` 改为 `kind == 10 && groups` 后，第 928 号观察值出现反例。预期 1，实际 0，后置条件 1。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
