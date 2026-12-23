K ?= k
PYTHON ?= python3
LOCKED = --offline --locked

.PHONY: test interop

test:
	$(K) audit
	$(K) check $(LOCKED)
	$(K) test $(LOCKED) --require-tests tests/e2e.k
	$(K) test $(LOCKED) --build --debug --require-tests tests/e2e.k
	$(MAKE) interop

interop:
	$(PYTHON) -B interop/openssl.py

.PHONY: verify-p256
verify-p256:
	mkdir -p build
	$(K) verify verification/p256.k --solver builtin --stats --only crypto_ecdsa::window_offset --check-freeze verification/window_offset.lock --no-cache
	z3 -T:15 verification/p256.smt2 >build/p256.proofs
	$(PYTHON) -c 'from pathlib import Path; import sys; sys.exit(Path("build/p256.proofs").read_text().splitlines() != ["unsat"] * 5)'
	$(K) build $(LOCKED) -O2 -o build/generate tests/p256_table.k
	build/generate
	$(K) build $(LOCKED) -O2 -o build/bench tests/p256_bench.k
	build/bench build/signatures.der
	$(PYTHON) -B tests/check_p256.py
