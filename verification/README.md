# 有限域契约验证

- 实现提交 `56df81447ffc1201018f757358db8bbd4cf890ad`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为实验性 TLS 1.3 客户端。支持实时 X25519、Ed25519 直接签发的单 DNS SAN 证书、CertificateVerify、双方 Finished、ChaCha20-Poly1305 双向记录和发送关闭通知。保留离线接收接口。仅支持空会话 ID、单条 ServerHello、空扩展或 SNI 回执，支持服务器请求单张 Ed25519 客户端证书并核对签名密钥，未支持完整 PKIX、票据或密钥更新。未证明侧信道安全、任意输入正确性或网络活性。禁止用于生产。
- [独立判据及枚举](model.k) 生成 358 个观察值，期望为真的有 198 个，为假的有 160 个。
- 输入边界为保留离线握手 16 项和 RFC 7748 密钥交换 72 项。增加两种扩展顺序的 ServerHello 原文及逐字节翻转最低位 182 项，另有接收序号、密钥、密文及标签变化的 16 项组合，检查失败时输出与会话状态。保留以上 286 项，新增 64 项 CertificateRequest 输入、8 项 RFC 8032 签名及错误密钥和缓冲区检查，共 358 项。实时网络互通单独实测，不在 TLC 枚举内。
- 契约文件 SHA-256 为 `58f242ba31554d9d8c58fca93c07dc271d7f24c28d614de87571ff3dbe9b5a77`。

## 结果

```text
states: 715 generated, 358 distinct, 0 left on queue, depth 2
actions (times enabled): Done=357 Evaluate=357
VERDICT: PASS
states: 717 generated, 359 distinct, 0 left on queue, depth 2
actions (times enabled): Done=358 Evaluate=358
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `            if !has { return false; }` 改为 `            if !has && size == 0 { return false; }` 后，第 287 号观察值出现反例。预期 0，实际 1，后置条件 1。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
