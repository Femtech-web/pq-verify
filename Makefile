export GOCACHE := $(CURDIR)/.cache/go-build

.PHONY: setup build verify reproduce verify-zama verify-lifecycle
setup:
	npm ci --ignore-scripts
build:
	forge build
	cd signer && go build -o pq-lms ./cmd/pq-lms
	npm run build
verify: build
	forge fmt --check
	forge test
	cd signer && go test -race ./...
	npm run typecheck
	npm test
	python3 examiner/check.py --out examiner/results.json
	python3 examiner/mutations.py
reproduce: setup verify
	python3 scripts/reproduce.py

verify-zama:
	cd examples/zama && npm ci --ignore-scripts --no-audit --no-fund && npm test && npm run typecheck

verify-lifecycle: build
	python3 scripts/lifecycle.py
