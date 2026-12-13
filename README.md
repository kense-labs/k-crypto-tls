# k-crypto-tls

K0321 · 传输安全后端 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

实验性 TLS 1.3 客户端。支持实时 X25519、Ed25519 直接签发的单 DNS SAN 证书、P-256/SHA-256 服务端证书链与多 SAN、CertificateVerify、双方 Finished、ChaCha20-Poly1305 双向记录和发送关闭通知。保留离线接收接口。仅支持空会话 ID、单条 ServerHello、空扩展、SNI 回执、supported_groups 及专用接口的 h2 ALPN，支持服务器请求单张 Ed25519 或 P-256 客户端证书并核对签名密钥，未支持完整 PKIX、票据或密钥更新。未证明侧信道安全、任意输入正确性或网络活性。禁止用于生产。 EncryptedExtensions 允许单个 supported_groups 列表，仍严格核对 ALPN。

## 使用与验证

在消费项目运行 `k add kense-labs/k-crypto-tls` 和 `k lock`，然后在源码中使用 `import crypto_tls;`。

[实现](crypto_tls.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

保留离线握手 16 项和 RFC 7748 密钥交换 72 项。增加两种扩展顺序的 ServerHello 原文及逐字节翻转最低位 182 项，另有接收序号、密钥、密文及标签变化的 16 项组合，检查失败时输出与会话状态。保留以上 286 项，新增 64 项 CertificateRequest 输入、8 项 RFC 8032 签名及错误密钥和缓冲区检查，保留前 358 项，新增 64 组服务端证书列表的中间证书、根证书、扩展、尾部、签名算法及名称组合，保留以上 422 项，增加 32 项签名方案协商和 32 项 P-256 客户端证明检查，覆盖私有标量、曲线标识、公钥、长度及证书截断组合，失败保留转录和发送缓冲区，共 486 项。实时网络互通单独实测，不在 TLC 枚举内。 保留 486 项，增加 442 项 EncryptedExtensions 判定。两种模式、七种报文、全部前缀及逐字节最低位翻转，检查输入不变。 新增 64 项组列表、重复扩展和 h2 模式组合，检查长度、组标识重复和输入保持。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
