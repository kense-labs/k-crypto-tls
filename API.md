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
