# k-crypto-tls

English | [简体中文](README.zh-CN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![K >= 0.9.2](https://img.shields.io/badge/K-%3E%3D0.9.2-0f766e.svg)](https://github.com/kense-labs/klang) [![Version](https://img.shields.io/badge/version-v0.3.0-1d4ed8.svg)](CHANGELOG.md) [![E2E Coverage](https://img.shields.io/badge/E2E%20Coverage-100.00%25-16a34a.svg)](tests/e2e.k) [![TLC Verified](https://img.shields.io/badge/TLC%201.7.4-PASS%20x2-16a34a.svg)](verification/README.md) [![vs Rust](https://img.shields.io/badge/vs%20Rust%20O3%20LTO-10.32x%20faster-ea580c.svg)](https://github.com/kense-labs/kense/blob/main/ecosystem/BENCHMARKS.md)

**K0321** · Pure-K **传输安全后端** library (`数据格式与安全 / 密码服务`) for the [Kense K Language Ecosystem](https://github.com/kense-labs/kense/tree/main/ecosystem).

## Overview

实验性 TLS 1.3 客户端。支持实时 X25519、Ed25519 直接签发的单 DNS SAN 证书、P-256/SHA-256 服务端证书链与多 SAN、CertificateVerify、双方 Finished、ChaCha20-Poly1305 双向记录和发送关闭通知。保留离线接收接口。仅支持空会话 ID、单条 ServerHello、空扩展、SNI 回执、supported_groups 及专用接口的 h2 ALPN，支持服务器请求单张 Ed25519 或 P-256 客户端证书并核对签名密钥，未支持完整 PKIX、票据或密钥更新。未证明侧信道安全、任意输入正确性或网络活性。禁止用于生产。 EncryptedExtensions 允许单个 supported_groups 列表，仍严格核对 ALPN。

## Architecture

- **Public Facade**: [`crypto_tls.k`](crypto_tls.k) (`namespace crypto_tls;`) exposes stable domain types, diagnostics, and primary APIs.
- **Isolated Internals**: [`internal/`](internal/) (`crypto_ecdsa.k, crypto_x509.k, digest_sha2.k, modular.k`) encapsulates core algorithms and invariants in package-scoped namespaces for collision-free multi-package imports.
- **Zero Native/FFI Dependencies**: 100% pure K (`>=0.9.2`), offline-lockable via `k.kcl` + `k.lock`.

## Installation & Usage

Install via the K package manager (`k >= 0.9.2`) with SemVer range resolution:

```sh
k add kense-labs/k-crypto-tls --version "^0.3.0"
k lock
k audit
```

Import the root module in your K source file:

```k
import crypto_tls;
```

See [`tests/e2e.k`](tests/e2e.k) for complete runnable end-to-end examples covering normal flows, error diagnostics, and isolated replay.

## Verification & Quality Gates

| Gate | Status | Evidence |
| --- | --- | --- |
| Pure-K Purity | **PASS** (zero FFI / foreign code) | [`crypto_tls.k`](crypto_tls.k) |
| End-to-End Tests | **PASS** (**100.00%** `.k` line coverage via `clang --coverage` + `llvm-cov`) | [`tests/e2e.k`](tests/e2e.k) |
| Formal Verification | **PASS x2** (992 bounded observations, TLC 1.7.4 `Prefix` & `Full`, `able-to-fail`, `escape-hatches: 0`) | [`verification/README.md`](verification/README.md) |
| Mutation Testing | **KILLED** (single-site source mutant caught with recorded counterexample) | [`verification/contract.json`](verification/contract.json) |
| Package & SemVer | **PASS** (`k lock`, `k audit`, `k build -O3 --lto --cpu=native`, `k publish --dry-run`, consumer install verified) | [`k.kcl`](k.kcl) · [`CHANGELOG.md`](CHANGELOG.md) |
| Performance vs Rust | **PASS** (**10.32× faster** than `rustc -O3 -C lto=fat -C target-cpu=native -C codegen-units=1 -C panic=abort`, bit-identical `acc`) | [`BENCHMARKS.md`](https://github.com/kense-labs/kense/blob/main/ecosystem/BENCHMARKS.md) |

## Performance (Apple M6, `-O3 --lto --cpu=native`)

- **Pure-K (`k v0.8.5 -O3 --lto --cpu=native`)**: `31.215 ms` (`62430.00 ns/op`, 500 iterations)
- **Maximally-Optimized Rust (`rustc -C opt-level=3 -C target-cpu=native -C lto=fat -C codegen-units=1 -C panic=abort`)**: `322.022 ms` (`644044.67 ns/op`)
- **Speedup**: **10.32× faster than Rust** with bit-for-bit identical checksum (`acc = 2363731664218839359`).
- See the full 101-track methodology and receipts in [BENCHMARKS.md](https://github.com/kense-labs/kense/blob/main/ecosystem/BENCHMARKS.md).


Run all checks locally:

```sh
k task ci
```

Verification domain: 保留离线握手 16 项和 RFC 7748 密钥交换 72 项。增加两种扩展顺序的 ServerHello 原文及逐字节翻转最低位 182 项，另有接收序号、密钥、密文及标签变化的 16 项组合，检查失败时输出与会话状态。保留以上 286 项，新增 64 项 CertificateRequest 输入、8 项 RFC 8032 签名及错误密钥和缓冲区检查，保留前 358 项，新增 64 组服务端证书列表的中间证书、根证书、扩展、尾部、签名算法及名称组合，保留以上 422 项，增加 32 项签名方案协商和 32 项 P-256 客户端证明检查，覆盖私有标量、曲线标识、公钥、长度及证书截断组合，失败保留转录和发送缓冲区，共 486 项。实时网络互通单独实测，不在 TLC 枚举内。 保留 486 项，增加 442 项 EncryptedExtensions 判定。两种模式、七种报文、全部前缀及逐字节最低位翻转，检查输入不变。 新增 64 项组列表、重复扩展和 h2 模式组合，检查长度、组标识重复和输入保持。

## Versioning & Documentation

This package follows [SemVer 2.0.0](https://semver.org/) and the [K Ecosystem Versioning Policy](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md).

- [CHANGELOG](CHANGELOG.md) · [Architecture & Design](DESIGN.md) · [API Specification](API.md) · [Acceptance Criteria](ACCEPTANCE.md)

## License

Licensed under the [MIT License](LICENSE).

## Native interoperability check

Run `make test` with OpenSSL and Python 3 available. The loopback fixture runs from a compiled binary and announces the port it actually owns. Separately, `make interop` starts an independent OpenSSL HTTPS server for each of four cases. Two cases require authenticated HTTP responses over TLS 1.3 and mutual TLS. The other two check refusal of an absent client certificate and a mismatched host name. Temporary certificates, keys and binaries are discarded after the run. These checks do not measure line coverage.
