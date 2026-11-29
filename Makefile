SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c

VERSION ?= dev
FUZZTIME ?= 30s

TOOLS := go tool -modfile=tools/go.mod
# golangci-lint lives in its own modfile: its dependencies conflict with gitleaks and actionlint.
GOLANGCI := go tool -modfile=tools/golangci/go.mod golangci-lint
RESOLVE_PKG := github.com/saddemu/safeftp/internal/resolve

.PHONY: all tools fmt lint test fuzz scan build bench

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

test:
	go test -race -coverprofile=coverage.out ./...
	@if compgen -G 'internal/resolve/*.go' >/dev/null; then \
		bash scripts/coverage-gate.sh coverage.out $(RESOLVE_PKG) 90; \
	else \
		echo "coverage gate skipped: internal/resolve has no Go files yet"; \
	fi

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

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid= -X main.version=$(VERSION)" -o bin/safeftp ./cmd/safeftp

bench:
	@if [ -d internal ]; then \
		go test -run=^$$ -bench=. -benchmem ./internal/...; \
	else \
		echo "bench skipped: no internal packages yet"; \
	fi
