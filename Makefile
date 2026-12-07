export GOCACHE := $(CURDIR)/.cache/go-build

.PHONY: setup build verify pack verify-package verify-registry verify-standalone verify-demo reproduce verify-zama verify-lifecycle setup-mldsa verify-mldsa verify-analysis verify-framework verify-memory verify-extended
setup:
	npm ci --ignore-scripts
build:
	forge build
	cd signer && go build -o pq-lms ./cmd/pq-lms
	npm run build
verify: build
	forge fmt --check
	npm run format:check
	forge test
	cd signer && go test -race ./...
	npm run typecheck
	npm test
	python3 examiner/check.py --out examiner/results.json
	python3 examiner/coverage.py
	python3 examiner/mutations.py
# Reproducible npm tarball shared by the examples and the package check.
pack:
	mkdir -p .cache/releases
	npm pack --pack-destination .cache/releases --silent

# Installs the packed tarball into a fresh project outside this repository.
verify-package: pack
	node scripts/release/check-package.mjs .cache/releases/pq-verify-$(shell node -p "require('./package.json').version").tgz

# After publishing: the registry artifact must equal the tested tarball.
verify-registry:
	node scripts/release/check-package.mjs .cache/releases/pq-verify-$(shell node -p "require('./package.json').version").tgz --registry $(shell node -p "require('./package.json').version")

verify-standalone: pack
	node examples/standalone/reproduce.mjs

# The web demo installs the packed tarball like any outside consumer.
verify-demo: pack
	cd demo && npm install --no-audit --no-fund && npm test && npm run build

reproduce: setup verify
	python3 scripts/demo/reproduce.py

verify-zama:
	cd examples/zama && npm ci --ignore-scripts --no-audit --no-fund && npm test && npm run typecheck

verify-lifecycle: build
	python3 scripts/lifecycle/lifecycle.py

setup-mldsa:
	python3 -m venv .cache/mldsa-venv
	.cache/mldsa-venv/bin/python -m pip install --cache-dir .cache/pip -r algorithms/mldsa44/requirements.txt

verify-mldsa: build
	.cache/mldsa-venv/bin/python algorithms/mldsa44/tools/build_f1600_batch.py --check
	.cache/mldsa-venv/bin/python scripts/mldsa/mldsa-vectors.py --check
	forge test --root algorithms/mldsa44
	python3 scripts/mldsa/mldsa.py

verify-analysis:
	python3 scripts/analysis/static-analysis.py --controls
	python3 scripts/analysis/static-analysis.py --mldsa

verify-framework: build pack
	node examples/openzeppelin/reproduce.mjs

verify-memory: build
	forge build --force --silent
	forge build --root algorithms/mldsa44 --silent
	python3 scripts/analysis/memory.py
	python3 scripts/mldsa/mldsa-memory.py

# Run without -j: Foundry/static-analysis steps share compiler output directories.
verify-extended: verify verify-analysis verify-mldsa verify-framework verify-memory verify-package
