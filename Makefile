# CloudVertex Warden — developer commands. Run `make help`.
# CI runs the same checks directly (see .github/workflows/ci.yml).

GO        ?= go
GOBIN     := $(shell $(GO) env GOPATH 2>/dev/null)/bin
HAS_GO    := $(shell git ls-files '*.go' 2>/dev/null | head -n 1)
FUZZTIME  ?= 30s

# Tests, vet, lint and scanners see the test-only files behind the
# wardentest build tag (rootfile.ForTest, issue #74). The release build
# clears it, and no-test-hooks checks the shipped executor has no hook.
export GOFLAGS ?= -tags=wardentest

# Pinned tool versions. Keep in sync with .github/workflows/ci.yml.
GOLANGCI_LINT_VERSION := v2.14.0
GOSEC_VERSION         := v2.28.0
GOVULNCHECK_VERSION   := v1.9.0
GITLEAKS_VERSION      := v8.30.1

.DEFAULT_GOAL := help
.PHONY: help tools rules exec-ast hooks-test admin-deps executor-net executor-lines executor-cover no-test-hooks fmt lint sec vuln test fuzz-short ci build clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-12s %s\n", $$1, $$2}'

tools: ## Install lint and security tools (golangci-lint, gosec, govulncheck, gitleaks)
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	$(GO) install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)
	$(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	$(GO) install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION)

rules: ## Warden rule checker: no shell, no secrets, os/exec only where allowed
	python3 .github/scripts/test_check_rules.py
	python3 .github/scripts/check_rules.py

exec-ast: ## exec programs are allow-listed constants (round 6 item 24), and self-test
	$(GO) vet ./.github/scripts/execcheck
	$(GO) test -count=1 ./.github/scripts/execcheck
	$(GO) run ./.github/scripts/execcheck

hooks-test: ## Self-test the Claude Code guard hooks
	python3 .claude/hooks/test_hooks.py

admin-deps: ## agent-packaging AC2: warden-admin links no os/exec and no os/user
	python3 .github/scripts/test_check_admin_deps.py
	python3 .github/scripts/check_admin_deps.py

executor-net: ## executor-ipc AC2a: executor has no network deps, dials, resolvers or extra listeners
	python3 .github/scripts/test_check_executor_net.py
	python3 .github/scripts/check_executor_net.py

executor-lines: ## Decision 0014 gate 4: executor at most 3,300 and the 4.4 store at most 700 non-test, non-generated lines
	python3 .github/scripts/test_check_executor_lines.py
	python3 .github/scripts/check_executor_lines.py
	python3 .github/scripts/check_executor_lines.py --store

executor-cover: ## Decision 0014 gate 4: executor and 4.4 store coverage each >= 90% (exact -coverpkg commands)
	python3 .github/scripts/executor_coverage_gate.py
	python3 .github/scripts/executor_coverage_gate.py --store

HAS_EXECUTOR := $(shell git ls-files 'cmd/warden-executor/*.go' 2>/dev/null | head -n 1)

no-test-hooks: ## The release executor binary contains no wardentest hook
ifneq ($(HAS_EXECUTOR),)
	GOFLAGS= CGO_ENABLED=0 $(GO) build -trimpath -o bin/.no-test-hooks ./cmd/warden-executor
	@if $(GO) tool nm bin/.no-test-hooks | grep -q 'rootfile\.ForTest'; then echo "no-test-hooks: test hook linked into the release executor"; rm -f bin/.no-test-hooks; exit 1; fi
	@rm -f bin/.no-test-hooks; echo "no-test-hooks: ok"
else
	@echo "no-test-hooks: no executor yet"
endif

fmt: ## Format Go code
ifneq ($(HAS_GO),)
	gofmt -w $$(git ls-files '*.go')
endif

lint: ## gofmt check, go vet, golangci-lint
ifneq ($(HAS_GO),)
	@out=$$(gofmt -l $$(git ls-files '*.go')); if [ -n "$$out" ]; then echo "Not gofmt-ed:"; echo "$$out"; exit 1; fi
	$(GO) list ./... >/dev/null
	$(GO) vet ./...
	$(GOBIN)/golangci-lint run ./...
else
	@echo "lint: no Go packages yet"
endif

sec: ## gosec static security scan and gitleaks secret scan
ifneq ($(HAS_GO),)
	$(GOBIN)/gosec -quiet -exclude-generated ./...
endif
	$(GOBIN)/gitleaks detect --source . --redact --no-banner

vuln: ## govulncheck: known vulnerabilities in dependencies
ifneq ($(HAS_GO),)
	$(GOBIN)/govulncheck ./...
else
	@echo "vuln: no Go packages yet"
endif

# The race detector needs cgo, so only this test step sets CGO_ENABLED=1.
# Binaries are always built CGO_ENABLED=0 (static; see build).
test: ## Tests with race detector, coverage and coverage gate
ifneq ($(HAS_GO),)
	CGO_ENABLED=1 $(GO) test -race -count=1 -coverprofile=coverage.out ./...
	WARDEN_REQUIRE_WALLCLOCK=1 $(GO) test -count=1 -run '^(TestWorstCaseTime|TestRedactPassCapFailsFast)$$' ./redact/
	python3 .github/scripts/coverage_gate.py coverage.out
else
	@echo "test: no Go packages yet"
endif

fuzz-short: ## Run every Go fuzz test for FUZZTIME each (default 30s)
	@found=0; \
	for f in $$(git ls-files '*_test.go'); do \
	  for fn in $$(grep -oE '^func (Fuzz[A-Za-z0-9_]+)' $$f | awk '{print $$2}'); do \
	    found=1; pkg=./$$(dirname $$f); \
	    echo "== $$fn in $$pkg ($(FUZZTIME))"; \
	    $(GO) test -run='^$$' -fuzz="^$$fn$$" -fuzztime=$(FUZZTIME) $$pkg || exit 1; \
	  done; \
	done; \
	if [ $$found = 0 ]; then echo "fuzz-short: no fuzz tests yet"; fi

ci: rules exec-ast hooks-test admin-deps executor-net executor-lines lint sec vuln test executor-cover no-test-hooks ## Everything CI runs, locally

build: ## Build binaries into ./bin
ifneq ($(HAS_GO),)
	@if [ -d cmd ]; then GOFLAGS= CGO_ENABLED=0 $(GO) build -trimpath -o bin/ ./cmd/...; else echo "build: no cmd/ yet"; fi
endif

clean: ## Remove build output
	rm -rf bin coverage.out cover.out
