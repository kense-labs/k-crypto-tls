# k-crypto-tls

K 语言的传输安全后端库。**实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

实验性 TLS 1.3 客户端。支持实时 X25519、Ed25519 直接签发的单 DNS SAN 证书、P-256/SHA-256 服务端证书链与多 SAN、CertificateVerify、双方 Finished、ChaCha20-Poly1305 双向记录和发送关闭通知。保留离线接收接口。仅支持空会话 ID、单条 ServerHello、空扩展或 SNI 回执，支持服务器请求单张 Ed25519 或 P-256 客户端证书并核对签名密钥，未支持完整 PKIX、票据或密钥更新。未证明侧信道安全、任意输入正确性或网络活性。禁止用于生产。

## 使用

```k
import crypto_tls from "kense-labs/k-crypto-tls@main";
```

[实际接口](crypto_tls.k) · [端到端调用示例](tests/e2e.k) · [有限域验证与反例](verification/README.md)

```sh
k run tests/e2e.k
k run verification/model.k
```

保留离线握手 16 项和 RFC 7748 密钥交换 72 项。增加两种扩展顺序的 ServerHello 原文及逐字节翻转最低位 182 项，另有接收序号、密钥、密文及标签变化的 16 项组合，检查失败时输出与会话状态。保留以上 286 项，新增 64 项 CertificateRequest 输入、8 项 RFC 8032 签名及错误密钥和缓冲区检查，保留前 358 项，新增 64 组服务端证书列表的中间证书、根证书、扩展、尾部、签名算法及名称组合，保留以上 422 项，增加 32 项签名方案协商和 32 项 P-256 客户端证明检查，覆盖私有标量、曲线标识、公钥、长度及证书截断组合，失败保留转录和发送缓冲区，共 486 项。实时网络互通单独实测，不在 TLC 枚举内。 [在线接口](API.md) · [原始设计](DESIGN.md) · [验收规划](ACCEPTANCE.md)
