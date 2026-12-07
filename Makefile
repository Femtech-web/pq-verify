export GOCACHE := $(CURDIR)/.cache/go-build

.PHONY: setup build verify reproduce verify-zama verify-lifecycle setup-mldsa verify-mldsa verify-analysis verify-framework verify-memory verify-extended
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
	python3 examiner/coverage.py
	python3 examiner/mutations.py
reproduce: setup verify
	python3 scripts/reproduce.py

verify-zama:
	cd examples/zama && npm ci --ignore-scripts --no-audit --no-fund && npm test && npm run typecheck

verify-lifecycle: build
	python3 scripts/lifecycle.py

setup-mldsa:
	python3 -m venv .cache/mldsa-venv
	.cache/mldsa-venv/bin/python -m pip install --cache-dir .cache/pip -r algorithms/mldsa44/requirements.txt

verify-mldsa: build
	.cache/mldsa-venv/bin/python algorithms/mldsa44/tools/build_f1600_batch.py --check
	.cache/mldsa-venv/bin/python scripts/mldsa-vectors.py --check
	forge test --root algorithms/mldsa44
	python3 scripts/mldsa.py

verify-analysis:
	python3 scripts/static-analysis.py --controls
	python3 scripts/static-analysis.py --mldsa

verify-framework: build
	mkdir -p .cache/releases/extended
	npm pack --pack-destination .cache/releases/extended --silent
	node examples/openzeppelin/reproduce.mjs $(CURDIR)/.cache/releases/extended/pq-verify-0.1.0.tgz

verify-memory: build
	forge build --force --silent
	forge build --root algorithms/mldsa44 --silent
	python3 scripts/memory.py
	python3 scripts/mldsa-memory.py

# Run without -j: Foundry/static-analysis steps share compiler output directories.
verify-extended: verify verify-analysis verify-mldsa verify-framework verify-memory
	.cache/mldsa-venv/bin/python scripts/package-mldsa.py .cache/releases/extended/pq-verify-0.1.0.tgz
