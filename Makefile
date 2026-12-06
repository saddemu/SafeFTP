SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c

VERSION ?= dev
FUZZTIME ?= 30s

TOOLS := go tool -modfile=tools/go.mod
# golangci-lint lives in its own modfile: its dependencies conflict with gitleaks and actionlint.
GOLANGCI := go tool -modfile=tools/golangci/go.mod golangci-lint
RESOLVE_PKG := github.com/saddemu/safeftp/internal/resolve
SEARCH_PKG := github.com/saddemu/safeftp/internal/search

.PHONY: all tools fmt lint test fuzz scan build bench bench-load bench-idle web lint-web web-repro e2e lhci image image-check image-repro lint-docker print-buildkit-image

all: lint test build

tools:
	cd tools && go mod download
	cd tools/golangci && go mod download

fmt:
	$(GOLANGCI) fmt

lint:
	$(GOLANGCI) run
	@if compgen -G '.github/workflows/*.y*ml' >/dev/null; then \
		$(TOOLS) actionlint; \
	else \
		echo "actionlint skipped: no workflows yet"; \
	fi
	bash scripts/check-ignores.sh

node_modules: package-lock.json
	npm ci --ignore-scripts
	@touch node_modules

web: node_modules
	npm run build

e2e: build web
	npx playwright test

# Lighthouse drives Playwright's chromium; reports stay on disk under .lighthouseci/.
lhci: build
	@set -euo pipefail; \
	chrome="$$(node -e "import('playwright-core').then(m=>console.log(m.chromium.executablePath()))")"; \
	test -n "$$chrome" || { echo "lhci: could not resolve the Playwright chromium path" >&2; exit 1; }; \
	CHROME_PATH="$$chrome" npx lhci autorun

lint-web: node_modules
	npm run lint
	npm run typecheck

# Builds twice into scratch dirs under .cache (git-ignored) and diffs them: the build must be reproducible.
web-repro: node_modules
	@set -euo pipefail; \
	for d in a b; do \
		mkdir -p ".cache/web-repro/$$d"; \
		touch ".cache/web-repro/$$d/.keep"; \
		WEB_OUTDIR=".cache/web-repro/$$d" node web/build.mjs; \
	done; \
	diff -r .cache/web-repro/a .cache/web-repro/b; \
	echo "web-repro: OK"

test: web
	go test -race -coverprofile=coverage.out ./...
	@if compgen -G 'internal/resolve/*.go' >/dev/null; then \
		bash scripts/coverage-gate.sh coverage.out $(RESOLVE_PKG) 90; \
	else \
		echo "coverage gate skipped: internal/resolve has no Go files yet"; \
	fi
	bash scripts/coverage-gate.sh coverage.out $(SEARCH_PKG) 90

fuzz:
	@set -euo pipefail; \
	pkgs="$$(go list ./...)"; \
	for pkg in $$pkgs; do \
		listing="$$(go test -list '^Fuzz' "$$pkg")"; \
		targets="$$(grep '^Fuzz' <<<"$$listing" || true)"; \
		for target in $$targets; do \
			echo "fuzz $$pkg $$target"; \
			go test "$$pkg" -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME); \
		done; \
	done

scan:
	$(TOOLS) govulncheck ./...
	$(TOOLS) gitleaks git --redact --no-banner $$([ -f .gitleaks.toml ] && echo --config .gitleaks.toml)

build: web
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid= -X 'main.version=$(VERSION)'" -o bin/safeftp ./cmd/safeftp

bench:
	@if [ -d internal ]; then \
		go test -run=^$$ -bench=. -benchmem ./internal/...; \
	else \
		echo "bench skipped: no internal packages yet"; \
	fi

# Manual measurement scripts (see test/load/README.md); never run in CI.
bench-load:
	bash test/load/throughput.sh

bench-idle:
	bash test/load/idle.sh

# v2.15.1-alpine
HADOLINT_IMAGE :=hadolint/hadolint@sha256:a1d49ae1a4e83c1dbad26b8c1ad7588c8bd1e04f4866b34ad3cac50335198552
IMAGE := safeftp:dev

lint-docker:
	@set -euo pipefail; \
	if ! docker info >/dev/null 2>&1; then \
		if [ "$${CI:-}" = "true" ]; then echo "lint-docker: Docker is required in CI" >&2; exit 1; fi; \
		echo "lint-docker skipped: Docker is not available"; exit 0; \
	fi; \
	verbose="$$(docker run --rm -i -v "$$PWD/.hadolint.yaml:/hl.yaml:ro" $(HADOLINT_IMAGE) hadolint --verbose --config /hl.yaml - <Dockerfile 2>&1 || true)"; \
	grep -q 'Configuration file used: /hl.yaml' <<<"$$verbose" || { echo "lint-docker: .hadolint.yaml was not loaded" >&2; exit 1; }; \
	docker run --rm -i -v "$$PWD/.hadolint.yaml:/hl.yaml:ro" $(HADOLINT_IMAGE) hadolint --config /hl.yaml - <Dockerfile; \
	echo "lint-docker: OK"

# Skips without Docker locally; fails when CI=true and Docker is missing.
image:
	@set -euo pipefail; \
	if ! docker info >/dev/null 2>&1; then \
		if [ "$${CI:-}" = "true" ]; then echo "image: Docker is required in CI" >&2; exit 1; fi; \
		echo "image skipped: Docker is not available"; exit 0; \
	fi; \
	docker buildx build --load --build-arg VERSION=$(VERSION) --build-arg SOURCE_DATE_EPOCH=$$(git log -1 --format=%ct) -t $(IMAGE) .

image-check:
	bash scripts/image-check.sh $(IMAGE)

# moby/buildkit v0.35.1 (multi-arch index digest). The OCI exporter needs the docker-container driver, which the
# default docker driver on a stock runner lacks. Dependabot's docker ecosystem only reads Dockerfiles, so bump by hand.
BUILDKIT_IMAGE := moby/buildkit@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c

# Prints the pinned BuildKit image so the release workflow shares one source of truth.
print-buildkit-image:
	@echo $(BUILDKIT_IMAGE)

# Gate: builds linux/amd64 twice with the same SOURCE_DATE_EPOCH and requires identical image config digests.
# Skips without Docker locally; fails when CI=true and Docker is missing.
image-repro:
	@set -euo pipefail; \
	if ! docker info >/dev/null 2>&1; then \
		if [ "$${CI:-}" = "true" ]; then echo "image-repro: Docker is required in CI" >&2; exit 1; fi; \
		echo "image-repro skipped: Docker is not available"; exit 0; \
	fi; \
	epoch="$$(git log -1 --format=%ct)"; \
	mkdir -p .cache/image-repro; \
	builder="safeftp-repro-$$$$"; \
	trap 'rm -f .cache/image-repro/1.tar .cache/image-repro/2.tar; docker buildx rm -f "$$builder" >/dev/null 2>&1 || true' EXIT; \
	docker buildx create --name "$$builder" --driver docker-container --driver-opt image=$(BUILDKIT_IMAGE) >/dev/null; \
	for n in 1 2; do \
		docker buildx build --builder "$$builder" --no-cache --platform linux/amd64 --build-arg VERSION=$(VERSION) --build-arg SOURCE_DATE_EPOCH="$$epoch" \
			--output "type=oci,dest=.cache/image-repro/$$n.tar,rewrite-timestamp=true" . ; \
	done; \
	a="$$(bash scripts/oci-config-digest.sh .cache/image-repro/1.tar)"; b="$$(bash scripts/oci-config-digest.sh .cache/image-repro/2.tar)"; \
	echo "run1 config: $$a"; echo "run2 config: $$b"; \
	if [ "$$a" = "$$b" ]; then echo "image-repro: OK (identical)"; else echo "image-repro: DIFFERENT" >&2; exit 1; fi
