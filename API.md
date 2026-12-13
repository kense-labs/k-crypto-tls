# 传输安全后端接口草案

建议导入名为 `crypto_tls`。以下为讨论用伪签名，未承诺 K ABI。

```text
connect(stream, server_name, trust)
read(buf)
close()
```

| 契约 | 含义 |
| --- | --- |
| 输入 | 后端句柄与请求，首个夹具使用「本地信任根签发 localhost 证书，分别用 localhost 和 example.invalid 连接」 |
| 成功 | 返回校验状态或资源句柄，可按[验收用例](ACCEPTANCE.md)复核 |
| 失败 | 保留错误分类和出错上下文。未通过验证时不交付受保护结果 |
| 生命周期 | 调用方持有输入。跨调用保存的数据须显式复制或转移所有权 |

## 已实现的 X25519

`crypto_tls::x25519(scalar, peer, out) -> bool` 接受三个 32 字节切片。使用 [RFC 7748 §5–6.1](https://www.rfc-editor.org/rfc/rfc7748#section-5) 的小端编码。传入首字节为 9、其余为零的基点可导出公钥。传入对端公钥可导出共享秘密。长度不符或计算结果全零时返回 false，保持输出原样。调用方负责提供新鲜随机标量和验证对端身份。离线 connect 接收外部握手转录及共享秘密。实时协商使用 handshake。仅供测试，未验证侧信道防护。

## 实时客户端

- 调用方持有已连接的 TCP 句柄并设置读写超时。用新建的 `Channel` 调用 `handshake(fd, host, trust, now, channel)`。host 是与证书唯一 DNS SAN 完全匹配的小写名称，trust 为直接签发叶证书的 Ed25519 公钥原始 32 字节，now 为调用方提供的可信 UTC 时间整数 YYYYMMDDhhmmss。此为 Ed25519 信任模式，仅支持 UTCTime 与仅含 SAN 扩展的叶证书。
- 客户端从 K 标准库读取 64 字节系统随机数，分别用于 ClientHello 和临时标量。协商 X25519、Ed25519 或 ECDSA P-256 签名和 TLS_CHACHA20_POLY1305_SHA256。单条 ServerHello 后最多读取 32 条记录，含可选兼容 CCS，握手明文合计最多 65536 字节。只在服务端认证通过且客户端 Finished 发出后返回 true。
- `send(fd, channel, data)` 每次最多 16384 字节。`receive(fd, channel, out)` 成功追加一条应用记录。禁止复制或并发使用通道。任何失败均须关闭该连接，握手及收发失败会重置双向状态。接收失败保留已有输出，当前不区分对端关闭通知和异常断开，调用方必须另行校验应用消息完整性。
- `shutdown(fd, channel)` 发送加密 close_notify 并重置通道，`reset(channel)` 仅重置状态。两者都不关闭句柄。未覆盖安全擦除、吊销和会话恢复。协议依据见 [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)。

## 双向认证

`mutual(fd, host, trust, now, leaf, seed, channel)` 在上述实时接口基础上要求服务端发出握手期 CertificateRequest 并允许所选签名算法。传入单张 DER 客户端证书（不超过 16000 字节）及匹配的 32 字节 Ed25519 种子或 P-256 SEC1 DER。签名前检查服务端证书、CertificateVerify 和 Finished，并核对本地公钥。客户端证书和签名纳入客户端 Finished 的转录，应用密钥仍由服务端 Finished 处的转录派生。证书颁发者列表仅做结构检查，调用方负责为该端点选择证书。服务端独立决定客户端身份及授权，调用方必须检查应用响应。无会话恢复或握手后认证。Ed25519 签名按 [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.6) 实现，未证明常数时间或安全擦除，限实验环境。

## P-256 服务端身份

实时 handshake、mutual 和离线 connect 也可接收 P-256 DER 根证书作为 trust。客户端核对叶证书、可选的一层中间证书与本地根，允许对端在末尾附带与本地根完全相同的证书。拒绝额外条目、非空条目扩展或不匹配的 CertificateVerify 签名方案。叶证书须允许服务端认证和数字签名，名称支持多 SAN 中精确小写 DNS 名或 IPv4。IPv4 不发送 SNI。完整限制见[证书库](https://github.com/kense-labs/k-crypto-x509/blob/23fb36cfdc86215fb0d1b1c3ab2c4ca6accafff8/API.md)。

## P-256 客户端身份

mutual 的 seed 参数也接受 121 字节 [RFC 5915](https://www.rfc-editor.org/rfc/rfc5915) ECPrivateKey DER，须含 P-256 命名曲线和未压缩公钥。此格式与原始 32 字节 Ed25519 种子分开处理。仅支持与签名密钥算法相同的证书签名方案协商。先核对证书中的公钥、密钥文件公钥与标量派生公钥，再生成 ECDSA P-256 SHA-256 CertificateVerify。服务器负责判定客户端证书有效性与权限。无 PEM、PKCS#8 自动识别或证书自动续签。实现使用可变时间密码运算，限隔离实验。

## HTTP/2 双向认证

mutual_h2(fd, host, trust, now, leaf, seed, channel) 使用 mutual 的参数和身份校验，额外按 RFC 7301 只提供 h2。对端须在 EncryptedExtensions 选中 h2，可同时带空的 SNI 回执。未选择、重复、未知或格式不完整时失败并重置通道，调用方关闭连接。成功后由调用方实现 HTTP/2 帧处理。原有接口不提供 ALPN。

TLS 1.3 客户端允许服务端在 EncryptedExtensions 中返回一次 supported_groups。列表须为非空的 16 位组编号序列，长度匹配且组编号互异。此信息不改变已协商的 X25519 密钥交换，不保存到后续连接。
