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

`crypto_tls::x25519(scalar, peer, out) -> bool` 接受三个 32 字节切片。使用 [RFC 7748 §5–6.1](https://www.rfc-editor.org/rfc/rfc7748#section-5) 的小端编码。传入首字节为 9、其余为零的基点可导出公钥。传入对端公钥可导出共享秘密。长度不符或计算结果全零时返回 false，保持输出原样。调用方负责提供新鲜随机标量和验证对端身份。当前 connect 仍接收外部握手转录及共享秘密，未集成在线协商。仅供测试，未验证侧信道防护。
