# P-256 coordinate multiplication

On 2026-12-23 we compared bf13eac with f6e674d using the unchanged tests/p256_bench.k at -O2. The input is a public test fixture. Each sample signs 256 messages, accepts 256 signatures and rejects 256 message substitutions. Each run also checks the SHA-256 of the deterministic signature stream. Trials 59 and 60 use five ABBA cycles. Trial 58 uses ABBA followed by BAAB. Other tests ran on the same hosts. Results below are median nanoseconds per operation.

| Host and trial | Change | Sign before | Sign after | Verify before | Verify after |
|---|---|---:|---:|---:|---:|
| ECS x86_64 CPU 3, 58 | Select modulus at run time | 1156589.5 | 1239327 | 801382.5 | 866045.5 |
| ECS x86_64 CPU 3, 59 | Borrow operands | 1189789.5 | 1136498 | 800799 | 787683 |
| ECS x86_64 CPU 3, 60 | Inline the prime into coordinate products | 1120187 | 995007 | 755836.5 | 656331.5 |
| macOS ARM64, 60 | Same specialization | 553874.5 | 520689 | 392183 | 333220.5 |

Only trial 60 was selected. Linux used K 0.9.2, macOS used K 0.9.3-3-g3b7fb1f-dirty, both runtime 2cc3ef25422c. The scalar order uses the generic path. Coordinate products and generic products share the original arithmetic body. In the Linux benchmark the coordinate routine contained 8 integer multiply instructions in its loop body compared with 17 in the original generic routine.

The three frozen builtin checks cover table offsets, verification bit positions and certificate time bounds (10 obligations, no cache). Five Z3 checks cover selectors and final reduction. The native contracts do not model 256-bit multiplication over Num structs. The independent integer oracle checked 4,096 field and 4,096 order products, including limb boundaries. Each field result also matched the specialized code limb for limb. The 960 OpenSSL points and 256 deterministic signatures matched. TLS, mTLS, missing client and wrong host interoperability tests passed. See verification/README.md for the 992 bounded observations. These checks do not establish constant-time behavior of an entire handshake or an end-to-end performance gain.
