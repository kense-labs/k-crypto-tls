# k-crypto-tls

K 语言的传输安全后端库。**实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

TLS 1.3 客户端接收子集。调用方提供 Hello 转录和协商后的共享秘密。检查单条加密服务端握手、Ed25519 直接签发证书、主机名、CertificateVerify、Finished 及 ChaCha20-Poly1305 应用记录。只支持空 EncryptedExtensions 与空会话 ID。没有实时协商、客户端发送、重分片或完整 PKIX，禁止用于生产。 独立提供 X25519 密钥交换，拒绝全零结果和尺寸错误。未证明常数时间、内存擦除或任意输入的数学正确性。

## 使用

```k
import crypto_tls from "kense-labs/k-crypto-tls@main";
```

[实际接口](crypto_tls.k) · [端到端调用示例](tests/e2e.k) · [有限域验证与反例](verification/README.md)

```sh
k run tests/e2e.k
k run verification/model.k
```

验证域为固定独立握手记录及 16 组主机名、信任根、记录篡改和共享秘密组合。只检查离线接收状态。 [原始设计](DESIGN.md)、[接口提案](API.md)与[验收规划](ACCEPTANCE.md)用于追踪后续工作，未覆盖的能力不计为已实现。
