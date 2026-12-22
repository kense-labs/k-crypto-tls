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
