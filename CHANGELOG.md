# Changelog

All notable changes to `k-crypto-tls` follow [SemVer 2.0.0](https://semver.org/) and the K ecosystem versioning policy.

## [0.3.0] - Unreleased

- Require K 0.9.2 or later for production contracts. The 0.2 series remains available for older compilers.
- Use a 60 KiB public P-256 table and fixed-order selection for the two generator multiplications in signing. Keep key matching, nonce retries and post-signature verification.
- Add `make verify-p256` to compare all 960 points with OpenSSL, replay 256 deterministic signatures and check the K index contract and five Z3 arithmetic properties.
- Verification covers the stated properties only. It does not certify constant-time machine code or all operations in the TLS stack.

## [0.2.2] - 2026-12-21

### Performance & Verification
- Extreme pure-K performance optimization pass (`inline fn` hot-path inlining, `as!` zero-overhead casts, branchless/hoisted arithmetic, and bounds-check elimination).
- Upgraded `k.kcl` build & CI profile to native LTO (`k build -O3 --lto --cpu=native --offline --locked`) and native `-O3` E2E task (`k test --build -O3 --offline --locked`).
- Verified **100.00%** real `clang --coverage` + `llvm-cov` `.k` E2E line coverage and dual-bound TLC 1.7.4 formal verification (`PASS x2`).
- Verified Apple M6 head-to-head benchmark: **10.32× faster** than maximally-optimized Rust (`rustc -C opt-level=3 -C target-cpu=native -C lto=fat -C codegen-units=1 -C panic=abort`) with bit-identical `acc = 2363731664218839359`.

## [0.2.1] - 2026-12-20

### Changed
- Achieved **100.00% E2E `.k` source-line coverage** (1427/1427 executable lines via `clang --coverage` + `llvm-cov`).
- Added complete bilingual documentation (`README.md` in English + `README.zh-CN.md` in Simplified Chinese) under the MIT License.
- Re-verified `k task ci`, dual-bound TLC 1.7.4 formal proofs, source mutation counterexample, and consumer SemVer installation on K `>=0.8.5`.

## [0.2.0] - 2026-12-20

### Changed
- Upgraded package toolchain baseline to pure K `>=0.8.5` (`edition = "2026"`).
- Added declarative `tasks` (`fmt`, `check`, `test`, `verify`, `build`, `ci`) in `k.kcl`.
- Re-verified E2E tests, finite-domain oracle, dual-bound TLC 1.7.4 proofs, source mutation counterexample, and consumer `k add` installation.
- Tagged historical `v0.1.0` (`1b7fb4586379`) and release `v0.2.0` for SemVer version evolution.

## [0.1.0] - 2026-12-12

### Added
- Initial verified pure-K implementation (`1b7fb4586379`) with E2E test and bounded TLC contract verification.
