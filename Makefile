# probectl — developer & CI tooling. Run `make help` for the target list.
# See docs/development.md for details. No business logic lives here (S0).

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

# ---- configuration -------------------------------------------------------
MODULE   := github.com/ctlplne/probectl
GO       ?= go
PYTHON   ?= python3
BIN_DIR  := bin
BINARIES := probectl-control probectl-agent probectl-ebpf-agent probectl-endpoint probectl-flow-agent probectl-device-agent probectl-cloud-metrics terraform-provider-probectl probectl probectl-bmp-listener
# FIPS artifacts cover every customer-shipped binary plus security-sensitive
# local/router tools that use probectl crypto but are not customer images.
FIPS_BINARIES := $(BINARIES) probectl-license

# FIPS 140-3 validated Go Cryptographic Module version (S-EE1). Selected at
# build time via GOFIPS140 — see docs/hardening.md for the validated boundary.
FIPS_MODULE ?= v1.0.0

# Go modules in the workspace (each has its own go.mod).
GO_MODULE_DIRS := . test

# Build metadata, injected into internal/version via -ldflags.
# OPS-008: the repo-root VERSION file is the single source of version truth
# (binary == chart appVersion == compose image pin). A tagged release overrides
# it via `git describe` (the tag is authoritative on release); otherwise the
# VERSION file is stamped into the binary so dev/compose/chart all agree.
PROBECTL_VERSION_ORIGIN := $(origin VERSION)
PROBECTL_REQUESTED_VERSION := $(strip $(VERSION))
PROBECTL_EXACT_TAG    ?= $(strip $(shell git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null))
PROBECTL_VERSION_FILE ?= $(strip $(shell cat VERSION 2>/dev/null))
PROBECTL_UNTAGGED_VERSION := $(if $(filter undefined,$(PROBECTL_VERSION_ORIGIN)),$(PROBECTL_VERSION_FILE),$(PROBECTL_REQUESTED_VERSION))
override VERSION := $(strip $(if $(PROBECTL_EXACT_TAG),$(patsubst v%,%,$(PROBECTL_EXACT_TAG)),$(PROBECTL_UNTAGGED_VERSION)))
VERSION_IS_SEMVER := $(shell printf '%s\n' '$(VERSION)' | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$$' && printf valid)
ifneq ($(VERSION_IS_SEMVER),valid)
$(error VERSION resolved to '$(VERSION)'; expected a non-empty semantic version (for example 0.6.0 or 0.6.0-rc.1))
endif
# DPR-148: a build from a MODIFIED tree must say so. The commit is baked into
# the binary, reported on /metrics as probectl_build_info, and asserted in the
# SIGNED auditor bundle, which tells the reader to fetch the SBOM for that
# build. A bare SHA from a dirty tree makes all three describe an artifact that
# does not exist. The `-dirty` suffix is the universal convention and every
# consumer of this value treats it as "not a released build".
GIT_DIRTY := $(shell test -n "$$(git status --porcelain 2>/dev/null)" && echo "-dirty")
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")$(GIT_DIRTY)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X $(MODULE)/internal/version.Version=$(VERSION) \
	-X $(MODULE)/internal/version.Commit=$(COMMIT) \
	-X $(MODULE)/internal/version.Date=$(DATE)

# DPR-001: link-time license trust anchors (comma-separated base64 PEMs) on
# top of the committed internal/license/trusted_keys/*.pub anchors. Empty is
# the normal dev case; vendor pipelines and lab builds that mint their own
# licenses set it (docs/editions.md, "Trust anchor: build-time only").
PROBECTL_LICENSE_PUBKEYS_B64 ?=
ifneq ($(strip $(PROBECTL_LICENSE_PUBKEYS_B64)),)
LDFLAGS += -X $(MODULE)/internal/license.builtinPubKeysB64=$(PROBECTL_LICENSE_PUBKEYS_B64)
endif

# Container / dev-stack settings.
IMAGE_REGISTRY ?= ghcr.io/ctlplne
IMAGE_TAG      ?= $(VERSION)
PLATFORMS      ?= linux/amd64,linux/arm64
DOCKERFILE     := deploy/docker/Dockerfile
COMPOSE_DEV    := deploy/compose/dev.yml

# Pinned tool versions.
GOLANGCI_LINT_VERSION ?= v2.12.2
# Codegen + scanner pins (U-059): match the committed internal/gen headers —
# bump these together with a regenerated tree; floating versions are banned.
BUF_VERSION ?= v1.50.0
PROTOC_GEN_GO_VERSION ?= v1.36.11
PROTOC_GEN_GO_GRPC_VERSION ?= v1.6.2
GOVULNCHECK_VERSION ?= v1.8.0

# ---- meta ----------------------------------------------------------------
.PHONY: help
help: ## Show this help.
	@awk 'BEGIN{FS=":.*##"; print "probectl make targets:"} /^[a-zA-Z0-9_-]+:.*##/ {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: print-version
print-version: ## Print the validated version this Make invocation will stamp.
	@printf '%s\n' "$(VERSION)"

# ---- build ---------------------------------------------------------------
.PHONY: build
build: ## Build all Go binaries into ./bin.
	@mkdir -p $(BIN_DIR)
	@for b in $(BINARIES); do \
		echo ">> building $$b"; \
		CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$$b ./cmd/$$b || exit 1; \
	done

.PHONY: build-fips
build-fips: ## Build FIPS 140-3 artifacts (S-EE1): validated Go Cryptographic Module (GOFIPS140) + probectl_fips marker tag. The artifact is the gate — no runtime license check.
	@mkdir -p $(BIN_DIR)
	@for b in $(FIPS_BINARIES); do \
		echo ">> building $$b (FIPS 140-3, GOFIPS140=$(FIPS_MODULE), GOTOOLCHAIN=local)"; \
		GOTOOLCHAIN=local GOFIPS140=$(FIPS_MODULE) CGO_ENABLED=0 $(GO) build -trimpath -tags probectl_fips \
			-ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$$b-fips ./cmd/$$b || exit 1; \
	done
	@echo "FIPS build OK -> $(BIN_DIR)/*-fips"

.PHONY: fips-gate
fips-gate: ## S-EE1 gate: the FIPS artifact builds AND its power-on self-test passes with the validated module active (proves the build is real, not just tagged), and every use of internal/crypto works with fips140=only.
	GOFIPS140=$(FIPS_MODULE) $(GO) test -tags probectl_fips -count=1 \
		-run '^TestPowerOnSelfTest$$|^TestTransparentSwap$$|^TestStatusReflectsBuild$$' ./internal/crypto/
	GOFIPS140=$(FIPS_MODULE) GODEBUG=fips140=only $(GO) test -tags probectl_fips -count=1 ./internal/crypto/
	$(GO) test -count=1 -run '^TestFIPSArtifactsCoverPOSTEntrypoints$$' ./internal/cipolicy/
	@echo "fips-gate: OK (validated module active, KATs pass, swap transparent)"

.PHONY: build-cross
build-cross: ## Cross-compile every binary for linux amd64 + arm64 (smoke test).
	@for arch in amd64 arm64; do \
		for b in $(BINARIES); do \
			echo ">> $$b linux/$$arch"; \
			GOOS=linux GOARCH=$$arch CGO_ENABLED=0 $(GO) build -o /dev/null ./cmd/$$b || exit 1; \
		done; \
	done
	@echo "cross-compile OK (linux/amd64, linux/arm64)"

.PHONY: endpoint-build
endpoint-build: ## Cross-OS build smoke for the endpoint/DEM agent (Linux/macOS/Windows × amd64/arm64).
	@for os in linux darwin windows; do \
		for arch in amd64 arm64; do \
			echo ">> probectl-endpoint $$os/$$arch"; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build -o /dev/null ./cmd/probectl-endpoint || exit 1; \
		done; \
	done
	@echo "endpoint cross-OS build OK (linux, darwin, windows × amd64, arm64)"

.PHONY: run
run: ## Run the control-plane server locally.
	$(GO) run ./cmd/probectl-control

.PHONY: ebpf-agent
ebpf-agent: ## Build probectl-ebpf-agent WITH the live CO-RE loader (-tags ebpf; Linux + clang + bpftool + BTF).
	@command -v clang   >/dev/null 2>&1 || { echo "ebpf-agent: clang required (e.g. apt install clang llvm)"; exit 1; }  # libbpf headers are vendored under internal/ebpf/bpf/headers
	@command -v bpftool >/dev/null 2>&1 || { echo "ebpf-agent: bpftool required (e.g. apt install linux-tools-common)"; exit 1; }
	@mkdir -p $(BIN_DIR)
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/ebpf/bpf/vmlinux.h
	cd internal/ebpf && GO=$(GO) bash gen_bpf.sh all   # bpf2go for l4flow + sslsniff (single source of truth)
	cd internal/ebpf && $(GO) run ./gendigests .   # U-014: SHA-256 manifest of the objects, verified before kernel load
	CGO_ENABLED=0 $(GO) build -tags ebpf -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/probectl-ebpf-agent ./cmd/probectl-ebpf-agent
	@echo "built $(BIN_DIR)/probectl-ebpf-agent (eBPF loader enabled)"

.PHONY: ebpf-kernel-lane
ebpf-kernel-lane: ## Reproduce an ebpf-kernel-matrix row locally WITHOUT KVM (QEMU TCG in Docker; works on macOS): make ebpf-kernel-lane KERNEL=5.15 [RUN=TestLive].
	bash scripts/ebpf-kernel-lane.sh "$(or $(KERNEL),5.15)" "$(or $(RUN),TestLive)"

# ---- test ----------------------------------------------------------------
.PHONY: test
test: ## Run unit tests across all workspace modules.
	@# DPR-256: name the budget instead of inheriting Go's implicit 10m default.
	@# This is the only long-running target here that did not, and its slowest
	@# package is `internal/deliveryaudit`, which clones the repository and reruns
	@# the completeness validator under -race: 267s in CI, but 298s -> 483s -> over
	@# 600s across three runs on one developer laptop, where it then panicked as a
	@# timeout rather than failing as a defect. 30m is ~6.7x the CI time, so a real
	@# hang still surfaces (Go names the running tests when the alarm fires) while a
	@# slow machine stops being reported as a broken test.
	@for d in $(GO_MODULE_DIRS); do \
		echo ">> go test ($$d)"; \
		( cd $$d && $(GO) test -race -count=1 -timeout 30m ./... ) || exit 1; \
	done
	@$(MAKE) --no-print-directory test-performance

.PHONY: test-performance
test-performance: ## Enforce wall-clock smoke budgets without race instrumentation or package contention.
	@echo ">> go test (uninstrumented performance smoke)"
	$(GO) test -count=1 ./internal/perf
	$(GO) test -count=1 -run '^TestAgentOverheadReport$$' ./internal/ebpf
	$(GO) test -count=1 -run '^TestHighVolumeDecode$$' ./internal/flow
	$(GO) test -count=1 -run '^TestIndexedStoreXLScaleWhatIf$$' ./internal/topology

.PHONY: test-isolation
test-isolation: ## Run the cross-tenant isolation gate (docs/guardrails.md G7-1).
	$(GO) test -tags=isolation -race -count=1 -timeout 60m ./...

.PHONY: test-integration
test-integration: ## Run integration tests across modules (needs a database / dev stack).
	@PROBECTL_DATABASE_URL="$(or $(PROBECTL_DATABASE_URL),postgres://probectl:probectl@localhost:5432/probectl?sslmode=disable)" \
		PROBECTL_TEST_KAFKA="$(or $(PROBECTL_TEST_KAFKA),localhost:9092)" \
		PROBECTL_PROM_URL="$(or $(PROBECTL_PROM_URL),http://localhost:9090)" \
		PROBECTL_FLOWSTORE_URL="$(or $(PROBECTL_FLOWSTORE_URL),http://probectl:probectl@localhost:8123)" \
		PROBECTL_PATHSTORE_URL="$(or $(PROBECTL_PATHSTORE_URL),http://probectl:probectl@localhost:8123)" \
		PROBECTL_OTELSTORE_URL="$(or $(PROBECTL_OTELSTORE_URL),http://probectl:probectl@localhost:8123)" \
		PROBECTL_EBPFSTORE_URL="$(or $(PROBECTL_EBPFSTORE_URL),http://probectl:probectl@localhost:8123)" \
		PROBECTL_TEST_CLICKHOUSE_URL="$(or $(PROBECTL_TEST_CLICKHOUSE_URL),http://probectl:probectl@localhost:8123)" \
		PROBECTL_TEST_NATS="$(or $(PROBECTL_TEST_NATS),nats://localhost:4222)" \
		./scripts/with_integration_stack_lock.sh test-integration bash -c 'set -euo pipefail; inventory_script="$$PWD/scripts/ci_integration_events.py"; \
		if [[ -n "$${PROBECTL_INTEGRATION_LANE:-}" ]]; then python3 scripts/ci_integration_shards.py run --lane "$$PROBECTL_INTEGRATION_LANE" --event-dir "$${PROBECTL_INTEGRATION_EVENT_DIR:?a lane records its inventory}"; exit $$?; fi; \
		for d in $(GO_MODULE_DIRS); do \
		echo ">> integration tests ($$d)"; \
		( cd "$$d" || exit 1; options=(); \
		  if [[ "$$d" == "." && -n "$${PROBECTL_INTEGRATION_COVERPROFILE:-}" ]]; then \
		    packages="$$(bash scripts/check_integration_coverage.sh PACKAGES)" || exit 1; \
		    options=(-coverpkg "$$packages" -coverprofile "$$PROBECTL_INTEGRATION_COVERPROFILE"); \
		  fi; \
		  if [[ -n "$${PROBECTL_INTEGRATION_SKIP:-}" ]]; then \
		    expected_skip="$$(python3 "$${inventory_script%/*}/ci_integration_proof_duplicates.py" skip-pattern)" || exit 1; \
		    [[ "$$PROBECTL_INTEGRATION_SKIP" == "$$expected_skip" ]] || { echo "integration skip pattern is not the exact receipt inventory" >&2; exit 1; }; \
		    options+=(-skip "$$PROBECTL_INTEGRATION_SKIP"); \
		  fi; \
		  if [[ -n "$${PROBECTL_INTEGRATION_EVENT_DIR:-}" ]]; then \
		    label=main; [[ "$$d" == "." ]] || label="$$d"; \
		    python3 "$$inventory_script" record \
		      --events "$$PROBECTL_INTEGRATION_EVENT_DIR/$$label.jsonl.gz" \
		      --summary "$$PROBECTL_INTEGRATION_EVENT_DIR/$$label-summary.json" -- \
		      $(GO) test -json -p=1 -tags=integration -count=1 -timeout 60m "$${options[@]}" ./...; \
		  else \
		    $(GO) test -p=1 -tags=integration -count=1 -timeout 60m "$${options[@]}" ./...; \
		  fi ) || exit 1; \
	done'

.PHONY: test-integration-isolated
test-integration-isolated: ## Run the integration suite in a unique disposable Compose project; shared dev volumes are never targeted.
	./scripts/run_isolated_integration.sh $(MAKE) --no-print-directory test-integration

.PHONY: test-python
test-python: ## Run the Python analyzer test suite with the coverage floor (U-094).
	cd analyzer && $(PYTHON) -m pytest --cov=probectl_analyzer --cov-report=term

.PHONY: cover
cover: ## Run unit tests with a coverage profile.
	$(GO) test -race -count=1 -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

# Packages the coverage gate floors: pure-logic / parser / probe code that needs
# no external services. Stateful DB/transport packages are gated for correctness
# by the integration + cross-tenant-isolation jobs instead (see check_coverage.sh).
COVER_PKGS := ./internal/apierror/... ./internal/otel/... ./internal/otel/otlp/... ./internal/version/... \
	./internal/config/... ./internal/a2a/... ./internal/canary/... ./internal/path/... \
	./internal/bgp/... ./internal/bus/... ./internal/pipeline/... ./internal/crypto/... \
	./internal/deliveryaudit/... \
	./internal/cli/... ./internal/opendata/... ./internal/alert/... ./internal/incident/... \
	./internal/auth/... ./internal/perf/... ./internal/ebpf ./internal/ebpf/l7/... ./internal/topology/... ./internal/ai/... ./internal/ai/mcp/... ./internal/ai/author/... ./internal/testspec/... ./internal/threat/... ./internal/change/... ./internal/scim/... ./internal/siem/... ./internal/notify/... ./internal/lifecycle/... ./internal/browser/... ./internal/objectstore/... ./internal/endpoint/... \
	./internal/flow/... ./internal/store/flowstore/... ./internal/device/... \
	./internal/promapi/... ./internal/cmdb/... ./internal/secrets/... ./internal/cost/... ./internal/slo/... ./internal/compliance/... ./internal/outage/... ./internal/rum/... ./internal/chaos/... ./internal/carbon/... ./internal/license/... \
	./internal/store/pathstore/... ./internal/store/tsdb/... ./internal/store/migrate/... \
	./ee/provider/... ./ee/silo/... ./ee/billing/... ./ee/tenantkeys/... ./ee/remediation/... ./internal/branding/... ./internal/cluster/... ./internal/fairness/... ./internal/govern/... ./internal/support/... ./internal/tenantcrypto/... ./internal/tenantlife/... ./internal/remediation/...

.PHONY: cover-gate
cover-gate: ## Coverage profile (integration tag, service-free) + per-package floor gate.
	$(GO) test -tags=integration -covermode=atomic -coverprofile=coverage.out -count=1 $(COVER_PKGS)
	$(GO) tool cover -func=coverage.out | tail -1
	bash scripts/check_coverage.sh coverage.out

.PHONY: openapi-gate
openapi-gate: ## OpenAPI completeness gate (S19): valid 3.1 specs + no undocumented core/provider routes.
	GO=$(GO) bash scripts/check_openapi.sh

.PHONY: completeness-gate completeness-release-gate
completeness-gate: ## Capability wiring-spine gate: validate registry and render deterministic HTML+JSON ledgers.
	@mkdir -p dist/completeness
	$(GO) test -count=1 ./internal/completeness ./cmd/probectl-completeness
	$(GO) run ./cmd/probectl-completeness -selftest
	$(GO) run ./cmd/probectl-completeness \
		-ledger-json dist/completeness/ledger.json \
		-ledger-html dist/completeness/ledger.html
	@# D-15: the release's own reading of this gate's verdict — which tags a
	@# declared gap may publish under and which it refuses — is decided by
	@# scripts/release_completeness_verdict.sh. Its planted self-test runs here,
	@# with a stubbed gate, so a loosened release rule fails on every push
	@# rather than at the next tag.
	SELFTEST=1 bash scripts/release_completeness_verdict.sh

completeness-release-gate: ## Strict final-release variant: reject every acknowledged evidence gap.
	$(GO) run ./cmd/probectl-completeness -require-complete

.PHONY: delivery-audit-gate delivery-audit
delivery-audit-gate: ## Offline delivery-not-tests policy: receipt semantics, signer trust, and planted fixture-only rejection.
	bash scripts/run_completeness_audit.sh static
	$(GO) test -count=1 ./internal/deliveryaudit ./cmd/probectl-delivery-audit
	$(GO) test -count=1 -run '^TestDeliveryAuditToolIsRepositoryOnly$$' ./internal/cipolicy
	$(GO) run ./cmd/probectl-delivery-audit selftest

delivery-audit: ## Run the exact-SHA, real-stack CLI + rendered-browser delivery audit (requires Docker).
	bash scripts/run_completeness_audit.sh

.PHONY: migration-gate
migration-gate: ## Migration gate (S34/SCHEMA-001/003): reject destructive, locking, or non-idempotent Postgres DDL AND destructive ClickHouse DDL.
	$(GO) test -run 'TestMigrationsExpandContractCompat|TestCheckSQL' ./internal/store/migrate/...
	$(GO) test -run 'TestCheckMigrations|TestCheckMigrationsAllowsAdditive' ./internal/store/chmigrate/...
	$(GO) test -run 'TestClickHouseMigrationGate' ./internal/store/

.PHONY: helm-gate
helm-gate: ## Helm chart lint + secure-by-default hardening assertions (S35). Needs helm.
	bash scripts/check_helm_hardening.sh
	bash scripts/check_standalone_backup_tls.sh
	bash scripts/check_helm_audit_maintenance.sh
	bash scripts/check_helm_key_online.sh
	bash scripts/check_helm_migration_credentials.sh
	@# RTO-09: the copy-paste install command in docs/install.md must satisfy
	@# values.schema.json and render — the hardening gate above uses its own value
	@# set, so it never exercised the exact flags the docs tell operators to run.
	bash scripts/check_install_docs_helm.sh
	bash scripts/check_airgap_docs_helm.sh
	@# DPR-258: the release publishes this chart as an OCI artifact and reads the
	@# digest back out of helm's output. helm writes it to STDERR, which cost
	@# v0.6.5 a chart that published and then failed. The planted self-test runs
	@# here, with a stubbed helm, so the stream can never quietly change back.
	SELFTEST=1 bash scripts/helm_push_digest.sh

.PHONY: gitops-gate
gitops-gate: ## GitOps (ArgoCD/Flux) manifest structural validation (S35) + the Argo CD Kyverno health checks (RTO-12, SELFTEST). Uses the existing Go YAML dependency.
	bash scripts/check_gitops_manifests.sh SELFTEST
	bash scripts/check_gitops_manifests.sh
	$(GO) test ./scripts -run 'Test(Flux|Argo)ChartSource' -count=1

.PHONY: terraform-gate
terraform-gate: ## Check formatting, deployment roots, and tenant-owned vantage plans. Needs Terraform.
	terraform -chdir=deploy/terraform fmt -recursive -check
	bash scripts/check_terraform_resource_argv.sh
	@set -e; for root in examples/kubernetes examples/two-region examples/vantage-aws examples/vantage-azure examples/vantage-gcp modules/vantage-aws modules/vantage-azure modules/vantage-gcp; do \
		git ls-files --error-unmatch "deploy/terraform/$$root/.terraform.lock.hcl" >/dev/null || { echo "missing tracked provider lock for $$root" >&2; exit 1; }; \
	done
	cd deploy/terraform/examples/kubernetes && terraform init -backend=false -input=false -lockfile=readonly >/dev/null && terraform validate
	cd deploy/terraform/examples/two-region && terraform init -backend=false -input=false -lockfile=readonly >/dev/null && terraform validate
	@set -e; for module in bootstrap aws azure gcp; do \
		( cd "deploy/terraform/modules/vantage-$$module" && \
		  terraform init -backend=false -input=false -lockfile=readonly >/dev/null && terraform test ); \
	done

.PHONY: browser-worker-check
browser-worker-check: ## Syntax-check the Playwright browser-worker (S36). Needs node. (Real-browser smoke runs in CI's Playwright container.)
	cd browser-worker && node --check worker.mjs && node --check smoke.mjs

.PHONY: web-rendered-a11y web-journey-e2e
web-rendered-a11y: ## Run rendered a11y, canonical J1-J6 browser E2E, LCP/INP, and bundle budgets in pinned Chromium.
	bash scripts/web_rendered_a11y_container.sh

web-journey-e2e: web-rendered-a11y ## Alias for the pinned-Chromium canonical J1-J6 journey gate.

.PHONY: journey-e2e
journey-e2e: test-integration-isolated e2e editions-gate web-journey-e2e fips-gate evidence-receipt-gate release-claim-gate backup-restore-drill-isolated failover-drill-isolated chaos-dependency-drill ## Canonical J1-J6 browser plus real-system release journey proof.

.PHONY: trial
trial: ## Try probectl on this computer: a console you can sign in to, two test agents and sample traffic (LOCAL ONLY).
	./scripts/trial.sh

.PHONY: first-data
first-data: ## One command from a clean checkout to a real measurement through the real pipeline (EVAL ONLY — dev auth, loopback).
	./scripts/first_data.sh

.PHONY: editions-gate third-party third-party-gate
third-party: ## SUPPLY-009: regenerate the third-party license inventory (NOTICE + docs/third-party-licenses.md) from the module graph.
	./scripts/gen_third_party.sh

third-party-gate: third-party ## SUPPLY-009 gate: regenerate the inventory and fail on drift (mirrors the proto drift gate).
	./scripts/check_vendored_asset_inventory.sh
	SELFTEST=1 ./scripts/check_dependency_license_policy.sh
	./scripts/check_dependency_license_policy.sh
	git diff --exit-code -- NOTICE docs/third-party-licenses.md || { echo "third-party license inventory is stale — commit NOTICE + docs/third-party-licenses.md"; exit 1; }

.PHONY: strength-gate
strength-gate: ## PROTECT strength-controls regression guard.
	bash scripts/check_strength_controls.sh

.PHONY: drill-evidence-gate
drill-evidence-gate: ## RUNOPS gate: representative restore/failover rows are fresh, non-placeholder, and backed by archived logs.
	bash scripts/check_drill_evidence.sh

.PHONY: audit-verify-gate
audit-verify-gate: ## Validate repaired probectl-audit VERIFY appendices and citation summary. Set PROBECTL_AUDIT_OUTPUTS to override the sibling audit output directory.
	node scripts/check_audit_verify_outputs.mjs --repo . --outputs "$${PROBECTL_AUDIT_OUTPUTS:-../probectl-audit/outputs}"

editions-gate: ## Editions import + commercial-header guards (self-tested), then core-only build/test with zero ee/ code linked.
	SELFTEST=1 ./scripts/check_editions_imports.sh
	core_pkgs="$$( $(GO) list -tags probectl_core -f '{{if .GoFiles}}{{.ImportPath}}{{end}}' ./... | grep -v '^github.com/ctlplne/probectl/ee' | grep . )"; \
	$(GO) build -tags probectl_core $$core_pkgs; \
	$(GO) test -tags probectl_core -count=1 $$core_pkgs

.PHONY: scale-gate
scale-gate: ## The S48 L/XL/XXL scale gate at FULL scale (reference hardware): make scale-gate TIER=L
	PROBECTL_SCALE=1 PROBECTL_SCALE_TIER=$(or $(TIER),L) \
		$(GO) test -count=1 -v -timeout 180m -run '^TestScaleGate' ./internal/perf/

.PHONY: scale-gate-m
scale-gate-m: ## Sprint 17 nightly regression guard: the M profile (results + flow planes) at CI scale — fails on any SLO/materiality violation.
	PROBECTL_SCALE_TIER=M \
		$(GO) test -count=1 -v -timeout 15m -run '^TestScaleGate' ./internal/perf/

.PHONY: load-test-smoke
load-test-smoke: ## U-005/SCALE-001 S-tier FULL-STACK load smoke (real Kafka + Prometheus + ClickHouse; make compose-up first or the ci load-smoke job).
	PROBECTL_TEST_KAFKA=$(or $(PROBECTL_TEST_KAFKA),localhost:9092) \
	PROBECTL_PROM_URL=$(or $(PROBECTL_PROM_URL),http://localhost:9090) \
	PROBECTL_FLOWSTORE_URL=$(or $(PROBECTL_FLOWSTORE_URL),http://probectl:probectl@localhost:8123) \
	PROBECTL_RUN_FULLSTACK_LOAD=1 \
	PROBECTL_SCALE_TIER=S \
		$(GO) test -tags=integration -count=1 -v -timeout 12m -run '^TestFullStack(Load|Flow)Gate$$' ./internal/perf/

.PHONY: load-test
load-test: ## U-005/SCALE-001 full-stack L/XL/XXL load gate on reference hardware: make load-test TIER=L (commit the result rows to docs/scale-gate.md).
	PROBECTL_TEST_KAFKA=$(or $(PROBECTL_TEST_KAFKA),localhost:9092) \
	PROBECTL_PROM_URL=$(or $(PROBECTL_PROM_URL),http://localhost:9090) \
	PROBECTL_FLOWSTORE_URL=$(or $(PROBECTL_FLOWSTORE_URL),http://probectl:probectl@localhost:8123) \
	PROBECTL_RUN_FULLSTACK_LOAD=1 \
	PROBECTL_SCALE=1 PROBECTL_SCALE_TIER=$(or $(TIER),L) \
		$(GO) test -tags=integration -count=1 -v -timeout 180m -run '^TestFullStack(Load|Flow)Gate$$' ./internal/perf/

.PHONY: scale-fullstack
scale-fullstack: ## EXC-GATE-01: the full reference-hardware scale gate — in-process scale gate + full-stack load gates at TIER (L|XL|XXL) end to end through real Kafka + Prometheus + ClickHouse. Run on reference HW, then record the result rows in docs/scale-gate.md and promote the PROVISIONAL SLOs. See the "Reference-hardware full run + 72h soak" runbook there.
	@echo ">> scale-fullstack TIER=$(or $(TIER),L) — armed absolute SLOs (PROBECTL_SCALE=1)"
	@echo ">> step 1/3: in-process scale gate (bus -> pipeline -> store, both planes)"
	PROBECTL_SCALE=1 PROBECTL_SCALE_TIER=$(or $(TIER),L) \
		$(GO) test -count=1 -v -timeout 180m -run '^TestScaleGate' ./internal/perf/
	@echo ">> step 2/3: full-stack result load gate (real Kafka + Prometheus, end to end)"
	PROBECTL_TEST_KAFKA=$(or $(PROBECTL_TEST_KAFKA),localhost:9092) \
	PROBECTL_PROM_URL=$(or $(PROBECTL_PROM_URL),http://localhost:9090) \
	PROBECTL_RUN_FULLSTACK_LOAD=1 \
	PROBECTL_SCALE=1 PROBECTL_SCALE_TIER=$(or $(TIER),L) \
		$(GO) test -tags=integration -count=1 -v -timeout 240m -run '^TestFullStackLoadGate$$' ./internal/perf/
	@echo ">> step 3/3: full-stack flow load gate (real Kafka + ClickHouse, end to end)"
	PROBECTL_TEST_KAFKA=$(or $(PROBECTL_TEST_KAFKA),localhost:9092) \
	PROBECTL_FLOWSTORE_URL=$(or $(PROBECTL_FLOWSTORE_URL),http://probectl:probectl@localhost:8123) \
	PROBECTL_RUN_FULLSTACK_LOAD=1 \
	PROBECTL_SCALE=1 PROBECTL_SCALE_TIER=$(or $(TIER),L) \
		$(GO) test -tags=integration -count=1 -v -timeout 240m -run '^TestFullStackFlowGate$$' ./internal/perf/
	@echo ">> scale-fullstack TIER=$(or $(TIER),L) PASSED — record the RESULT ROW lines in docs/scale-gate.md and promote the SLOs (they stay UNVERIFIED until recorded)."

.PHONY: perf-smoke
perf-smoke: ## Load/perf smoke (S18a): ingest baseline (no DB) + pooled multi-tenant (needs Postgres).
	# Run without -race: this measures throughput/latency, and race instrumentation
	# distorts timing. The ingest baseline needs no services; the pooled
	# multi-tenant smoke uses PROBECTL_DATABASE_URL (skips if absent).
	$(GO) test -count=1 -v -run '^TestIngestBaseline$$' ./internal/perf/
	$(GO) test -tags=integration -count=1 -v -run '^TestPooledMultiTenant$$' ./internal/perf/

.PHONY: fuzz-smoke
fuzz-smoke: ## Run each fuzz target briefly to catch crashers (CI smoke; crasher-artifact-aware).
	GO=$(GO) bash scripts/fuzz_smoke.sh

.PHONY: interop-offline
interop-offline: ## Hermetic offline protocol-fixture replay gate for OTLP, remote-write, flow, device, and BGP protocols.
	python3 scripts/check_interop_offline.py SELFTEST
	GO=$(GO) python3 scripts/check_interop_offline.py --manifest test/interop/manifest.json --run-replays

.PHONY: interop-stock-offline
interop-stock-offline: ## Strict stock-client proof gate: requires pinned stock executable or stock-emitted artifact provenance.
	python3 scripts/check_interop_offline.py SELFTEST
	GO=$(GO) python3 scripts/check_interop_offline.py --manifest test/interop/manifest.json --require-stock-proof --run-replays

.PHONY: fuzz-policy
fuzz-policy: ## Verify fuzz target discovery, PR smoke coverage, and nightly budget math.
	bash scripts/check_fuzz_policy.sh

.PHONY: secret-scan
secret-scan: ## Run gitleaks across the full git history, including deleted files.
	bash scripts/check_secret_scan_history.sh

.PHONY: workflow-permissions-gate
workflow-permissions-gate: ## Self-test + enforce least-privilege boundaries for write-capable CI jobs.
	$(GO) test -count=1 -run '^TestMainCIQueueKeepsRunningWorkAndNarrowAuthority$$' ./internal/cipolicy
	bash scripts/check_workflow_permissions.sh SELFTEST
	bash scripts/check_workflow_permissions.sh
	bash scripts/check_release_permissions.sh SELFTEST
	bash scripts/check_release_permissions.sh

# ---- lint / format -------------------------------------------------------
.PHONY: lint
lint: license-header-gate lint-go lint-python web-supply-policy-gate workflow-permissions-gate evidence-receipt-gate release-claim-gate ## Run all linters and offline policy guards.

.PHONY: evidence-receipt-gate
evidence-receipt-gate: ## Require exact-source receipt sealing, stale-SHA demotion, and artifact-integrity checks.
	python3 scripts/evidence_receipt.py selftest

.PHONY: release-claim-gate
release-claim-gate: ## Require one owner and one strict-status catalog entry for every audited capability, need, backlog row, and governed claim.
	python3 scripts/test_release_claim_catalog.py
	python3 scripts/check_release_claim_catalog.py

.PHONY: web-supply-policy-gate
web-supply-policy-gate: ## Offline self-tests + applicability proof for exact advisory/range/version exceptions.
	node scripts/check_npm_audit_policy.mjs --selftest
	node scripts/check_web_router_mode.mjs --selftest
	node scripts/check_web_router_mode.mjs --root .

.PHONY: license-header-gate
license-header-gate: ## Require MPL-2.0 SPDX + Exhibit A on hand-maintained core Go/TS/TSX/Python source.
	./scripts/apply_license_headers.sh --check

# G3/D-58: machine-readable per-file licensing (REUSE.toml + LICENSES/). Needs
# docker (the digest-pinned fsfe/reuse image) and python3 >= 3.11.
.PHONY: reuse-gate
reuse-gate: ## REUSE layout: LICENSES/ copies byte-identical to LICENSE + ee/LICENSE, pinned `reuse lint`, every file under its tree's license (self-tested).
	./scripts/check_reuse_licensing.sh SELFTEST
	./scripts/check_reuse_licensing.sh

# The gofmt scope excludes generated code (*/gen/*). (The throwaway spike/
# tree was removed from main in U-080 — git history preserves it.)
.PHONY: lint-go
lint-go: ## gofmt + vet + golangci-lint + crypto-import/editions/no-stringbuilt-sql/unified-TLS guards.
	@files=$$(find . -name '*.go' -not -path '*/gen/*' -not -path '*/node_modules/*'); \
		bad=$$(gofmt -l $$files); \
		test -z "$$bad" || { echo "gofmt needed on:"; echo "$$bad"; exit 1; }
	@for d in $(GO_MODULE_DIRS); do ( cd $$d && $(GO) vet ./... ) || exit 1; done
	@# DPR-097: integration-tagged tests (the chaos self-test, the store suite) must at least compile on every change.
	@for d in $(GO_MODULE_DIRS); do ( cd $$d && $(GO) vet -tags integration ./... ) || exit 1; done
	golangci-lint run --timeout=12m
	./scripts/check_crypto_imports.sh
	./scripts/check_repo_hygiene.sh SELFTEST && ./scripts/check_repo_hygiene.sh
	./scripts/check_docs_claims.sh SELFTEST && ./scripts/check_docs_claims.sh
	./scripts/check_contract_links.sh SELFTEST && ./scripts/check_contract_links.sh
	python3 scripts/check_docs_local_links.py --selftest && python3 scripts/check_docs_local_links.py
	./scripts/check_layout_map.sh SELFTEST && ./scripts/check_layout_map.sh
	./scripts/check_package_docs.sh SELFTEST && ./scripts/check_package_docs.sh
	./scripts/check_package_license.sh SELFTEST && ./scripts/check_package_license.sh
	PROBECTL_DRILL_ALLOW_HISTORICAL=1 bash scripts/check_drill_evidence.sh
	SELFTEST=1 ./scripts/check_editions_imports.sh
	./scripts/check_swallowed_errors.sh
	./scripts/check_http_clients.sh
	SELFTEST=1 ./scripts/check_stringbuilt_sql.sh
	SELFTEST=1 ./scripts/check_tls_configs.sh
	SELFTEST=1 ./scripts/check_enrollment_scoping.sh
	./scripts/check_dead_seams.sh SELFTEST && ./scripts/check_dead_seams.sh
	./scripts/check_authz_chokepoint.sh SELFTEST && ./scripts/check_authz_chokepoint.sh
	./scripts/check_wire_bounds.sh SELFTEST && ./scripts/check_wire_bounds.sh
	./scripts/check_authz_test_coverage.sh SELFTEST && ./scripts/check_authz_test_coverage.sh
	./scripts/check_domain_errors.sh SELFTEST && ./scripts/check_domain_errors.sh
	PROBECTL_A11Y_THEMES= SELFTEST=1 bash scripts/web_rendered_a11y_container.sh
	PROBECTL_A11Y_THEMES=dark SELFTEST=1 bash scripts/web_rendered_a11y_container.sh

.PHONY: lint-python
lint-python: ## Lint the Python analyzer (ruff + black --check).
	ruff check analyzer
	black --check analyzer

.PHONY: docs-claims-gate
docs-claims-gate: ## Claim register + honest-claim properties, self-tested in both directions (docs/claims/register.json).
	./scripts/check_docs_claims.sh SELFTEST && ./scripts/check_docs_claims.sh
	python3 scripts/check_docs_local_links.py --selftest && python3 scripts/check_docs_local_links.py

.PHONY: verify-all
verify-all: ## Sprint 25 umbrella: build + lint + race tests + scans + eBPF compile, every output tee'd to receipts/ (executed verification, not static claims). Load+attach rides the ebpf-kernel-matrix CI job.
	./scripts/verify_all.sh

.PHONY: fmt
fmt: ## Auto-format Go and Python.
	gofmt -w $$(find . -name '*.go' -not -path '*/gen/*')
	-ruff check --fix analyzer
	-black analyzer

.PHONY: tidy
tidy: ## Tidy go.mod across modules.
	@for d in $(GO_MODULE_DIRS); do ( cd $$d && $(GO) mod tidy ); done

# ---- codegen -------------------------------------------------------------
.PHONY: sdk
sdk: ## Generate Go + TypeScript REST SDKs from the committed OpenAPI spec.
	$(GO) run ./cmd/probectl-sdkgen \
		-spec internal/control/openapi.json \
		-go-out pkg/sdk/sdk.gen.go \
		-ts-out web/src/api/sdk.gen.ts

.PHONY: sdk-gate
sdk-gate: sdk ## Regenerate REST SDKs, fail on drift, and compile the Go sample.
	git diff --exit-code -- pkg/sdk/sdk.gen.go web/src/api/sdk.gen.ts \
		|| { echo "REST SDKs are stale — run 'make sdk' and commit generated clients"; exit 1; }
	$(GO) test -count=1 ./cmd/probectl-sdkgen ./pkg/sdk ./examples/sdk

.PHONY: proto
proto: ## Lint and generate Go (+ gRPC) from protobuf via buf.
	@command -v buf >/dev/null 2>&1 || { echo "buf not installed — run 'make proto-tools'"; exit 1; }
	buf lint
	buf generate

.PHONY: proto-gate
proto-gate: proto ## Regenerate protobuf bindings and fail when committed Go code is stale.
	git diff --exit-code -- internal/gen \
		|| { echo "protobuf bindings are stale — run 'make proto' and commit internal/gen"; exit 1; }

.PHONY: proto-tools
proto-tools: ## Install protobuf codegen tools (buf + Go plugins) into GOPATH/bin.
	$(GO) install github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)
	$(GO) install google.golang.org/protobuf/cmd/protoc-gen-go@$(PROTOC_GEN_GO_VERSION)
	$(GO) install google.golang.org/grpc/cmd/protoc-gen-go-grpc@$(PROTOC_GEN_GO_GRPC_VERSION)

# ---- packaging / air-gap ------------------------------------------------
.PHONY: airgap-bundle
airgap-bundle: ## OPS-003: build the offline install bundle from signed dist/ inputs: make airgap-bundle VERSION=0.6.0
	VERSION=$(VERSION) ./scripts/airgap-bundle.sh

.PHONY: airgap-gate
airgap-gate: ## OPS-003: network-free complete-bundle fixture + fail-closed signature/release wiring.
	bash scripts/check_cosign_wiring.sh

.PHONY: release-notes release-notes-gate
dco-gate: ## Verify every commit on this branch that origin has not seen carries a DCO sign-off.
	@# The CI dco job only runs on pull_request, so a workflow that commits
	@# straight to main never meets it — which is exactly how seven unsigned
	@# commits reached the remote (DPR-161). This checks what is about to be
	@# pushed, on the machine that made it, before it becomes public history.
	@base=$$(git rev-parse --verify --quiet origin/$$(git rev-parse --abbrev-ref HEAD) || git rev-parse --verify --quiet origin/main); \
	if [ -z "$$base" ]; then echo "dco-gate: no origin ref to compare against; nothing to check"; exit 0; fi; \
	BASE_SHA=$$base HEAD_SHA=HEAD bash scripts/check_dco.sh

release-notes: ## What changed: grouped Conventional Commits between FROM (default: latest tag) and TO (default: HEAD).
	bash scripts/release_notes.sh $(FROM) $(TO)

release-notes-gate: ## Release-note preview accounts for every non-merge commit exactly once.
	bash scripts/check_release_notes.sh

.PHONY: compose-prod-preflight
compose-prod-preflight: ## OPS-001/DPR-007: validate .env (URL-safe password, key shapes) and fail fast with login/mirror/local-build guidance before production compose pulls.
	bash scripts/compose_env_preflight.sh
	bash scripts/compose_image_preflight.sh

.PHONY: compose-prod-up
# Extra `-f` overlays for the shipped stack, e.g. the Enterprise/MSP license
# (DPR-006): make compose-prod-up PROBECTL_COMPOSE_OVERLAYS='-f deploy/compose/license.yml'
PROBECTL_COMPOSE_OVERLAYS ?=
compose-prod-up: compose-prod-preflight ## OPS-001: start the shipped all-in-one compose stack after image preflight (PROBECTL_COMPOSE_OVERLAYS adds -f overlays).
	docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml $(PROBECTL_COMPOSE_OVERLAYS) up -d

.PHONY: compose-prod-durable-up
compose-prod-durable-up: compose-prod-preflight ## G2: start the DURABLE production compose profile (NATS JetStream, ClickHouse, Prometheus over TLS; multi-tenant) after image preflight (PROBECTL_COMPOSE_OVERLAYS adds -f overlays).
	docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml -f deploy/compose/probectl.prod.yml $(PROBECTL_COMPOSE_OVERLAYS) up -d

.PHONY: compose-prod-nats-rotate
compose-prod-nats-rotate: ## Regenerate NATS tenant ACLs from the current .env, validate them, and recreate broker/control with the new credentials.
	docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml -f deploy/compose/probectl.prod.yml $(PROBECTL_COMPOSE_OVERLAYS) run --rm --no-deps secrets-init
	docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml -f deploy/compose/probectl.prod.yml $(PROBECTL_COMPOSE_OVERLAYS) exec -T nats nats-server -t -c /etc/nats/probectl.conf
	docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml -f deploy/compose/probectl.prod.yml $(PROBECTL_COMPOSE_OVERLAYS) up -d --no-deps --force-recreate nats
	docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml -f deploy/compose/probectl.prod.yml $(PROBECTL_COMPOSE_OVERLAYS) up -d --no-deps --force-recreate control
	docker compose --env-file deploy/compose/.env -f deploy/compose/probectl.yml -f deploy/compose/probectl.prod.yml $(PROBECTL_COMPOSE_OVERLAYS) up -d --wait nats control

.PHONY: compose-image-gate
compose-image-gate: ## OPS-001: shipped compose image, preflight, GHCR auth docs, and optional anonymous-pull smoke stay in lockstep.
	bash scripts/compose_env_preflight.sh SELFTEST
	bash scripts/compose_image_preflight.sh SELFTEST
	bash scripts/check_compose_image_contract.sh SELFTEST
	bash scripts/check_compose_image_contract.sh
	bash scripts/check_compose_maintenance_secrets.sh
	bash scripts/check_clickhouse_secret_argv.sh

.PHONY: test-nats-tenant-acl
test-nats-tenant-acl: ## Exercise production NATS ACL generation and two-tenant denial on a disposable TLS broker.
	bash scripts/ci_nats_tenant_acl.sh selftest

# ---- migrate -------------------------------------------------------------
.PHONY: migrate
migrate: ## Apply DB migrations against PROBECTL_DATABASE_URL.
	$(GO) run ./cmd/probectl-control migrate

# ---- security ------------------------------------------------------------
.PHONY: vuln
vuln: ## Scan Go dependencies for known vulnerabilities (govulncheck).
	GO=$(GO) GOVULNCHECK_VERSION=$(GOVULNCHECK_VERSION) GO_MODULE_DIRS="$(GO_MODULE_DIRS)" SELFTEST=1 bash scripts/govulncheck_packages.sh
	GO=$(GO) GOVULNCHECK_VERSION=$(GOVULNCHECK_VERSION) GO_MODULE_DIRS="$(GO_MODULE_DIRS)" bash scripts/govulncheck_packages.sh

# ---- containers / dev stack ---------------------------------------------
.PHONY: images
images: ## Build multi-arch images for all components (Buildx).
	@for b in $(BINARIES); do \
		echo ">> buildx $$b ($(PLATFORMS))"; \
		docker buildx build --platform $(PLATFORMS) \
			-f $(DOCKERFILE) --build-arg COMPONENT=$$b \
			--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) \
			--build-arg LICENSE_PUBKEYS_B64=$(PROBECTL_LICENSE_PUBKEYS_B64) \
			-t $(IMAGE_REGISTRY)/$$b:$(IMAGE_TAG) -t $(IMAGE_REGISTRY)/$$b:latest \
			. || exit 1; \
	done
	@echo ">> buildx probectl-bgp-analyzer ($(PLATFORMS))"
	docker buildx build --platform $(PLATFORMS) \
		-f deploy/docker/Dockerfile.bgp-analyzer \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) \
		-t $(IMAGE_REGISTRY)/probectl-bgp-analyzer:$(IMAGE_TAG) -t $(IMAGE_REGISTRY)/probectl-bgp-analyzer:latest .
	@echo ">> buildx probectl-browser-agent ($(PLATFORMS))"
	docker buildx build --platform $(PLATFORMS) \
		-f deploy/docker/Dockerfile.browser-agent \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) \
		-t $(IMAGE_REGISTRY)/probectl-browser-agent:$(IMAGE_TAG) -t $(IMAGE_REGISTRY)/probectl-browser-agent:latest .

.PHONY: e2e
e2e: ## U-054/TQ-03 black-box e2e: the release image in session auth (real Dex), two-tenant HTTPS writes/reads, mTLS canary, flow boundary. CI (verify-all) + nightly.
	@./scripts/with_integration_stack_lock.sh e2e env PROBECTL_E2E=1 $(GO) test -count=1 -v -timeout 30m -run '^TestE2E$$' ./test/...

.PHONY: e2e-fips
e2e-fips: ## The same black-box e2e against the FIPS image with GODEBUG=fips140=only: the process stops at the first algorithm FIPS 140-3 does not approve.
	@./scripts/with_integration_stack_lock.sh e2e env PROBECTL_E2E=1 PROBECTL_E2E_FIPS=1 $(GO) test -count=1 -v -timeout 40m -run '^TestE2E$$' ./test/e2e

.PHONY: wifi-receipt
wifi-receipt: ## F46 on a Mac that is on Wi-Fi: two tenants' endpoint agents read the real wireless link, and a passing run writes its receipt. Needs the services of test-integration.
	PROBECTL_HARDWARE_RECEIPT=$(CURDIR)/test/hardware-proofs/macos-wifi.json $(GO) test -count=1 -v -tags integration -timeout 15m -run '^TestMacEndpointsReportTheirOwnWiFi$$' ./internal/endpoint

.PHONY: e2e-kubernetes
e2e-kubernetes: ## F28 on two kind clusters: a rollout verifies the image agents really run, and a control-plane restart fails no request (needs docker, kind, kubectl, helm).
	@./scripts/with_integration_stack_lock.sh e2e env PROBECTL_E2E_KIND=1 $(GO) test -count=1 -v -timeout 50m -run '^TestKubernetesRollout$$' ./test/e2e

.PHONY: soak
soak: ## The endurance test: one control plane under load for DURATION (default 2h), two busy tenants and a quiet one, judged by the rules in docs/scale-gate.md. Needs the services of test-integration and the built console. Writes soak/verdict.md.
	@./scripts/with_integration_stack_lock.sh soak env PROBECTL_SOAK=$(or $(DURATION),2h) PROBECTL_SOAK_OUT=$(or $(OUT),$(CURDIR)/soak) $(GO) test -count=1 -v -tags integration -timeout 12h -run '^TestSoakUnderLoad$$' ./internal/flow

.PHONY: ddos-lab
ddos-lab: ## FX-45 DDoS lab: replay an attack from IPFIX to a FlowSpec rule in an FRRouting RIB and time each step (docs/ddos-lab.md).
	./scripts/ddos_lab.sh

.PHONY: backup-restore-drill
backup-restore-drill: ## U-030 restore drill vs dev compose: seed -> backup -> wipe -> restore -> verify (runs in CI).
	./scripts/backup_restore_drill.sh

.PHONY: backup-restore-drill-isolated
backup-restore-drill-isolated: ## Run the destructive restore drill in a unique disposable Compose project.
	./scripts/run_isolated_drill.sh backup

.PHONY: backup-drill
backup-drill: backup-restore-drill ## Alias for the CI backup-drill job.

.PHONY: backup-restore-drill-large
backup-restore-drill-large: ## Production-shaped restore drill: require min artifact bytes + RTO budget envs, then run the same restore proof.
	@test -n "$$PROBECTL_DRILL_MIN_ARTIFACT_BYTES" || { echo "set PROBECTL_DRILL_MIN_ARTIFACT_BYTES to the minimum representative backup artifact bytes"; exit 1; }
	@test -n "$$PROBECTL_DRILL_RTO_BUDGET_SECONDS" || { echo "set PROBECTL_DRILL_RTO_BUDGET_SECONDS to the documented restore budget"; exit 1; }
	PROBECTL_DRILL_PROFILE="$${PROBECTL_DRILL_PROFILE:-production-shaped}" ./scripts/backup_restore_drill.sh

.PHONY: failover-drill
failover-drill: ## U-053 timed failover drill: kill the primary, promote the streaming replica, measure RTO/RPO (DESTRUCTIVE to the dev stack; runs in CI).
	./scripts/failover_drill.sh

.PHONY: failover-drill-isolated
failover-drill-isolated: ## Run the destructive failover drill in a unique disposable Compose project.
	./scripts/run_isolated_drill.sh failover

.PHONY: upgrade-rollback-drill-isolated
upgrade-rollback-drill-isolated: ## Rehearse v0.5.0 -> current -> v0.5.0 -> current against a disposable real PostgreSQL stack.
	./scripts/run_isolated_integration.sh ./scripts/upgrade_rollback_drill.sh

.PHONY: chaos-dependency-drill
chaos-dependency-drill: ## Dependency chaos: disk-full buffer, pod-kill, dependency outage, and recovery counters.
	$(GO) run ./cmd/probectl-chaos-dependency-drill

.PHONY: compose-up
compose-up: ## Start the local dev stack (Postgres/Kafka/ClickHouse/Prometheus).
	docker compose -f $(COMPOSE_DEV) up -d --wait

.PHONY: compose-down
compose-down: ## Stop and remove the local dev stack.
	docker compose -f $(COMPOSE_DEV) down -v

# ---- housekeeping --------------------------------------------------------
.PHONY: ui ui-clean dev-bootstrap
ui: ## Build the web UI and embed it in the next control-plane build (Node >=26 <27, npm >=11 <12). Undo with `make ui-clean`.
	npm --prefix web ci
	npm --prefix web run build
	cp -R web/dist/. internal/webui/dist/

ui-clean: ## Put the placeholder UI back in internal/webui/dist (undoes `make ui`).
	rm -rf internal/webui/dist/assets internal/webui/dist/probectl-rum.js internal/webui/dist/.vite
	git show HEAD:internal/webui/dist/index.html > internal/webui/dist/index.html

dev-bootstrap: ## LOCAL EVALUATION ONLY: envelope key, schema, least-privilege runtime login, agent CA and certificates for a from-source control plane; writes .probectl-dev/env.
	./scripts/dev_bootstrap.sh

.PHONY: build-devauth
build-devauth: ## Build probectl-control WITH dev auth compiled in (-tags devauth) — LOCAL EVALUATION ONLY (RED-001). Release targets never use this tag.
	$(GO) build -tags devauth -o $(BIN_DIR)/probectl-control-devauth ./cmd/probectl-control

.PHONY: tools
tools: ## Install pinned dev tools (golangci-lint) into GOPATH/bin.
	# U-060: installed as a Go module at a pinned version — every artifact is
	# checksum-verified against the Go module sum database (no curl-pipe from
	# a floating HEAD install script).
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

.PHONY: clean
clean: ## Remove build output.
	rm -rf $(BIN_DIR) dist coverage.out

.PHONY: ci
ci: lint test test-isolation completeness-gate delivery-audit-gate ## Run the core CI gates locally.
