SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c

VERSION ?= dev
FUZZTIME ?= 30s

TOOLS := go tool -modfile=tools/go.mod
# golangci-lint lives in its own modfile: its dependencies conflict with gitleaks and actionlint.
GOLANGCI := go tool -modfile=tools/golangci/go.mod golangci-lint
RESOLVE_PKG := github.com/saddemu/safeftp/internal/resolve
SEARCH_PKG := github.com/saddemu/safeftp/internal/search

.PHONY: all tools fmt lint test fuzz scan build bench web lint-web web-repro e2e lhci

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
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid= -X main.version=$(VERSION)" -o bin/safeftp ./cmd/safeftp

bench:
	@if [ -d internal ]; then \
		go test -run=^$$ -bench=. -benchmem ./internal/...; \
	else \
		echo "bench skipped: no internal packages yet"; \
	fi
