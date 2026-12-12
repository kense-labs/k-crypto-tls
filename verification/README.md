# 有限域契约验证

- 实现提交 `175e8774c34c082b4f26ddeaa4a1bd3feb1eaf06`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为TLS 1.3 客户端接收子集。调用方提供 Hello 转录和协商后的共享秘密。检查单条加密服务端握手、Ed25519 直接签发证书、主机名、CertificateVerify、Finished 及 ChaCha20-Poly1305 应用记录。只支持空 EncryptedExtensions 与空会话 ID。没有实时协商、客户端发送、重分片或完整 PKIX，禁止用于生产。 独立提供 X25519 密钥交换，拒绝全零结果和尺寸错误。未证明常数时间、内存擦除或任意输入的数学正确性。
- [独立判据及枚举](model.k) 生成 88 个观察值，期望为真的有 65 个，为假的有 23 个。
- 输入边界为固定独立握手记录及 16 组主机名、信任根、记录篡改和共享秘密组合。只检查离线接收状态。 保留原 16 项，新增 RFC 7748 §6.1 Alice 和 Bob 公钥交换向量的 64 种被屏蔽位组合，另检查 u=0、1 与三个参数各自 31、33 字节失败时输出不变，共 88 项。
- 契约文件 SHA-256 为 `480414b8a84f96131efe7c550e43a1a647f230e443c9f3481103ef81c1444f64`。

## 结果

```text
states: 175 generated, 88 distinct, 0 left on queue, depth 2
actions (times enabled): Done=87 Evaluate=87
VERDICT: PASS
states: 177 generated, 89 distinct, 0 left on queue, depth 2
actions (times enabled): Done=88 Evaluate=88
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if bits == 0 { return false; }` 改为 `    if bits < 0 { return false; }` 后，第 80 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
