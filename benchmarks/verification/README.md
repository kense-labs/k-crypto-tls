# P-256 signature verification

The same tests/p256_bench.k driver ran five ABBA cycles per host, taking 256 signatures and 512 verification calls per sample. The verification batch contains 256 accepted signatures and 256 rejected message substitutions. The input key is a test fixture. Builds used the 8b8f1ef and 9f81edd implementations with -O2. OpenSSL checked the public table. Both binaries produced identical deterministic signature bytes.

| Platform | Median sign before / after (ns) | Median verify before / after (ns) |
|---|---:|---:|
| Linux x86_64 ECS, CPU 5, K 0.9.2 | 1285679.5 / 1182510.5 | 898137 / 784422 |
| macOS ARM64, development K 0.9.3 | 375435 / 344439 | 272454.5 / 240013.5 |

Other test processes ran concurrently. This microbenchmark covers signature operations only. The builtin proof checks traversal order and bounds. It does not establish end-to-end constant time or the correctness of all field operations.
