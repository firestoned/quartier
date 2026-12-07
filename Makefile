# Copyright (c) 2026 Erick Bourgeois, quartier
# SPDX-License-Identifier: Apache-2.0
#
# All CI logic lives here (.claude/rules/github-workflows.md): workflows install tools
# and call these targets, and every target runs identically locally.

.PHONY: all help fmt fmt-check lint test deny audit check ci-preempt sbom crds policies cloud-init-schema fuzz build dist dist-darwin \
        dist-chmod image manifests release-assets release-assets-test set-version set-version-test \
        kind-install kind-create kind-delete kind-down kind-image kind-banlieue-crds kind-deploy kind-up kind-e2e kind-e2e-reconcile kind-e2e-admission kind-e2e-post-quantum kind-e2e-settings \
        kind-e2e-ci kind-e2e-logs ignite-tls-check grype grype-install calm-validate calm-diagrams docs docs-serve docs-clean clean

# kind: a throwaway cluster for the live tier (docs/guides/testing.md).
KIND_VERSION       ?= 0.33.0
# Digest-pinned node image.
KIND_NODE_IMAGE    ?= kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
KIND_CLUSTER_NAME  ?= quartier
KIND_BIN_DIR       ?= /usr/local/bin
KIND_DIR           := .kind
KIND_KUBECONFIG    := $(KIND_DIR)/kubeconfig
KIND_KUBECTL       := kubectl --kubeconfig $(KIND_KUBECONFIG)
# What kind-e2e-ci runs.
KIND_E2E_SUITES    ?= kind-e2e
# Empty (the default): kind-image builds dist/ first. Set (KIND_PREBUILT=1, what CI passes
# after downloading the build job's dist/): dist/ is taken as it is.
KIND_PREBUILT      ?=
KIND_IMAGE         := ghcr.io/firestoned/quartier:kind
# Images: `docker` or `podman` (kind follows KIND_EXPERIMENTAL_PROVIDER).
CONTAINER_CLI      ?= docker
MUSL_TARGET        := x86_64-unknown-linux-musl
# The cargo profile `dist` builds with. `release` is what ships; `dist-fast` (Cargo.toml)
# is the same with parallel codegen, for a kind loop on a build host.
DIST_PROFILE       ?= release
# The shipped binaries: the controller (the image's) and the author's CLI.
DIST_BINS          := quartier-controller quartier
# `make build` on a host that cannot build the Linux binaries itself (a Mac) syncs the tree
# to BUILD_HOST (an ssh destination, e.g. user@build.home.example), runs `make dist` there
# and copies dist/ back. Empty: only what this host can build natively. Set it in your
# environment, never here.
BUILD_HOST         ?=
BUILD_HOST_DIR     ?= builds/quartier
# Prepended to PATH on BUILD_HOST, for a rustup install a non-login shell does not see.
BUILD_HOST_PATH    ?= $$HOME/.cargo/bin

# cargo-cyclonedx, what `make sbom` installs when the host has none.
CARGO_CYCLONEDX_VERSION ?= 0.5.9
CARGO_FUZZ_VERSION ?= 0.13.2

# Grype: the container scan of the published image (`make grype`). Installed into
# GRYPE_DIR, checksum-verified, when no grype of this version is on PATH.
GRYPE_VERSION      ?= 0.122.1
GRYPE_DIR          := .grype
# A finding Grype knows a fix for, at or above this severity, fails the scan.
GRYPE_FAIL_ON      ?= high
GRYPE_SARIF        ?= grype.sarif
# The image to scan, by digest: ghcr.io/firestoned/quartier@sha256:<digest>.
IMAGE_REF          ?=
# The image is built for linux/amd64 alone; said explicitly so a scan from another host works.
GRYPE_PLATFORM     ?= linux/amd64

# Release assets.
RELEASE_DIR           ?= release
RELEASE_IMAGE         := ghcr.io/firestoned/quartier
VERSION_FILE          ?= Cargo.toml

# CALM (FINOS Common Architecture Language Model)
CALM_CLI_VERSION  ?= 1.37.0
CALM_ARCH          := docs/architecture/calm/architecture.json
CALM_TEMPLATES     := docs/architecture/calm/templates/mermaid
CALM_DIAGRAMS_OUT  := docs/architecture/diagrams

all: check

help: ## Show this help
	@echo 'Usage: make [target] [VAR=value ...]'
	@echo ''
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_.-]+:.*## / {printf "  %-20s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# ----- Quality gate ----------------------------------------------------------

fmt: ## Format the workspace
	cargo fmt --all

fmt-check: ## Check formatting without writing
	cargo fmt --all -- --check

lint: ## Clippy, warnings are errors (pedantic is on via workspace lints)
	cargo clippy --workspace --all-targets --all-features -- -D warnings

test: ## Run the whole test suite (unit, property and golden tests; the CRD freshness check)
	cargo test --workspace --all-features

deny: ## License / advisory / source / ban checks
	cargo deny check

audit: ## cargo-audit advisory scan (CI uses the security-scan composite action)
	@command -v cargo-audit >/dev/null 2>&1 || cargo install cargo-audit --locked
	cargo audit

check: fmt-check lint test deny ## The pre-commit gate: fmt --check + clippy + test + deny (never rewrites a file: run make fmt to fix)

ci-preempt: ## Cancel the CI runs CI_PREEMPT_EVENT supersedes (push: the merged PR's runs; release: main's runs); needs gh and GH_REPO
	./scripts/ci-preempt.sh $(CI_PREEMPT_EVENT)

# ----- Generated files ---------------------------------------------------------

crds: ## Render the CRDs from their Rust types into deploy/base/crds/ (never hand-edited; a unit test fails on a stale file)
	cargo run -q -p quartier-api --bin crdgen -- --out-dir deploy/base/crds

policies: ## Generate each example template's admission policy into examples/*/admission-policy.yaml (ADR-0012; a unit test fails on a stale file)
	@for t in examples/*/apptemplate.yaml; do \
	  out=$$(dirname $$t)/admission-policy.yaml; \
	  yaml=$$(cargo run -q -p quartier-cli -- template policy $$t) || exit 1; \
	  printf '# Copyright (c) 2026 Erick Bourgeois, quartier\n# SPDX-License-Identifier: Apache-2.0\n%s\n' "$$yaml" > $$out; \
	  echo "✓ $$out"; \
	done

manifests: ## Render deploy/base and the kind overlay with kustomize, as a check that both still build
	@command -v kubectl >/dev/null 2>&1 || { echo "Error: kubectl not found"; exit 1; }
	kubectl kustomize deploy/base >/dev/null
	kubectl kustomize dev/kind/overlay >/dev/null
	@echo "✓ manifests render"

# ----- Security core: rendered output and fuzzing ------------------------------

# Every example template, rendered by the CLI exactly as the controller renders it, then
# checked by cloud-init's own schema validator in a Debian container (the release the
# templates boot). A template directory holds apptemplate.yaml and appinstance.yaml.
CLOUD_INIT_IMAGE ?= docker.io/library/debian:13
EXAMPLES         := $(wildcard examples/*/apptemplate.yaml)

cloud-init-schema: ## Render every example template and validate its user-data with `cloud-init schema`
	@mkdir -p target/cloud-init
	@for t in $(EXAMPLES); do \
	  d=$$(dirname $$t); n=$$(basename $$d); \
	  cargo run -q -p quartier-cli -- template render $$t --values $$d/appinstance.yaml --dry-run > target/cloud-init/$$n.yaml || exit 1; \
	done
	$(CONTAINER_CLI) run --rm -v $(CURDIR)/target/cloud-init:/ud:ro$(if $(filter podman,$(CONTAINER_CLI)),$(comma)Z) $(CLOUD_INIT_IMAGE) sh -c \
	  'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cloud-init >/dev/null && for f in /ud/*.yaml; do echo "$$f"; cloud-init schema -c "$$f" --annotate || exit 1; done'

comma := ,
FUZZ_SECONDS ?= 60
FUZZ_TARGETS ?= validate render ingest

fuzz: ## Run each cargo-fuzz target for FUZZ_SECONDS (needs a nightly toolchain; installs cargo-fuzz if missing). CI runs it on every change
	@command -v cargo-fuzz >/dev/null 2>&1 || cargo install cargo-fuzz --locked --version $(CARGO_FUZZ_VERSION)
	@for t in $(FUZZ_TARGETS); do \
	  dict=; [ -f fuzz/$$t.dict ] && dict=-dict=$$t.dict; \
	  (cd fuzz && cargo +nightly fuzz run $$t -- -max_total_time=$(FUZZ_SECONDS) $$dict) || exit 1; \
	done

# ----- Supply chain ----------------------------------------------------------

sbom: ## Generate CycloneDX SBOM(s) for the workspace (*.cdx.json per crate)
	@command -v cargo-cyclonedx >/dev/null 2>&1 || cargo install cargo-cyclonedx --locked --version $(CARGO_CYCLONEDX_VERSION)
	cargo cyclonedx --format json
	@echo "✓ CycloneDX SBOM(s) generated"

# ----- Artifacts ---------------------------------------------------------------

build: ## Build what this host can: Linux x86_64 runs dist; a Mac runs dist-darwin, then dist on BUILD_HOST when set
	@case "$$(uname -s)-$$(uname -m)" in \
	  Linux-x86_64) $(MAKE) --no-print-directory dist ;; \
	  Darwin-arm64) \
	    $(MAKE) --no-print-directory dist-darwin || exit 1; \
	    if [ -z "$(BUILD_HOST)" ]; then \
	      echo "built dist/quartier-darwin-arm64; the Linux binaries need a Linux x86_64 host: make build BUILD_HOST=user@host"; \
	      exit 0; \
	    fi; \
	    echo "==> syncing to $(BUILD_HOST):$(BUILD_HOST_DIR)"; \
	    rsync -az --delete --exclude /target --exclude /dist --exclude /release --exclude /site \
	      --exclude /.venv --exclude /.kind --exclude /fuzz/target ./ "$(BUILD_HOST):$(BUILD_HOST_DIR)/" || exit 1; \
	    ssh "$(BUILD_HOST)" 'cd $(BUILD_HOST_DIR) && PATH="$(BUILD_HOST_PATH):$$PATH" make --no-print-directory dist DIST_PROFILE=$(DIST_PROFILE)' || exit 1; \
	    mkdir -p dist && \
	    rsync -az $(addprefix "$(BUILD_HOST):$(BUILD_HOST_DIR)/dist/,$(addsuffix ",$(DIST_BINS))) dist/ || exit 1; \
	    echo "✓ dist/: $(DIST_BINS) (built on $(BUILD_HOST)) and quartier-darwin-arm64" ;; \
	  *) echo "make build knows Linux-x86_64 and Darwin-arm64, this is $$(uname -s)-$$(uname -m)"; exit 1 ;; \
	esac

dist: ## The static musl binaries (controller and CLI) into dist/; runs on a Linux x86_64 host (aws-lc-sys needs a musl C toolchain)
	@test "$$(uname -s)-$$(uname -m)" = "Linux-x86_64" || { echo "dist runs on a Linux x86_64 host, this is $$(uname -s)-$$(uname -m); on a Mac use make build (BUILD_HOST=user@host for the Linux binaries)"; exit 1; }
	cargo build --locked --profile $(DIST_PROFILE) --target $(MUSL_TARGET) -p quartier-controller -p quartier-cli
	@mkdir -p dist
	cp $(addprefix target/$(MUSL_TARGET)/$(DIST_PROFILE)/,$(DIST_BINS)) dist/

dist-darwin: ## The CLI for a Mac into dist/quartier-darwin-arm64; runs on a macOS arm64 host, native
	@test "$$(uname -s)-$$(uname -m)" = "Darwin-arm64" || { echo "dist-darwin runs on a macOS arm64 host, this is $$(uname -s)-$$(uname -m)"; exit 1; }
	cargo build --locked --release -p quartier-cli
	@mkdir -p dist
	cp target/release/quartier dist/quartier-darwin-arm64

dist-chmod: ## Restore the executable bit on dist/ after a CI artifact download
	@for b in $(DIST_BINS); do test -f dist/$$b || { echo "dist/$$b missing: download the artifact into dist/ (or make dist) first"; exit 1; }; done
	chmod +x $(addprefix dist/,$(DIST_BINS))

image: ## Build the controller image locally (the binary is compiled inside the image)
	$(CONTAINER_CLI) build -t ghcr.io/firestoned/quartier:dev .

# ----- Releases ----------------------------------------------------------------

release-assets: ## Gather RELEASE_DIR for VERSION: binaries and SBOMs from dist/, quartier-VERSION.yaml pinned to IMAGE_DIGEST, checksums
	@test -n "$(VERSION)" || { echo "set VERSION, e.g. 0.1.0"; exit 1; }
	@echo "$(IMAGE_DIGEST)" | grep -Eq '^sha256:[0-9a-f]{64}$$' || { echo "set IMAGE_DIGEST to sha256:<64 hex>, got '$(IMAGE_DIGEST)'"; exit 1; }
	@for b in $(DIST_BINS); do test -x dist/$$b || { echo "dist/$$b missing or not executable: make dist first"; exit 1; }; done
	@got=$$(dist/quartier --version 2>/dev/null); test "$$got" = "quartier $(VERSION)" || \
	  { echo "dist/quartier reports '$$got', the release is $(VERSION): run make set-version VERSION=$(VERSION) before building"; exit 1; }
	@command -v kubectl >/dev/null 2>&1 || { echo "Error: kubectl not found"; exit 1; }
	@mkdir -p "$(RELEASE_DIR)"
	@cp dist/quartier-controller "$(RELEASE_DIR)/quartier-controller-$(VERSION)-linux-amd64"
	@cp dist/quartier "$(RELEASE_DIR)/quartier-$(VERSION)-linux-amd64"
	@if [ -f dist/quartier-darwin-arm64 ]; then cp dist/quartier-darwin-arm64 "$(RELEASE_DIR)/quartier-$(VERSION)-darwin-arm64"; fi
	@for f in dist/*.cdx.json; do [ -e "$$f" ] || continue; cp "$$f" "$(RELEASE_DIR)/$$(basename "$$f" .cdx.json)-$(VERSION).cdx.json"; done
	@if [ -f dist/docker-sbom.json ]; then cp dist/docker-sbom.json "$(RELEASE_DIR)/quartier-$(VERSION)-image.sbom.cdx.json"; fi
	@{ printf '# quartier %s: the CRDs, the controller Deployment and its RBAC, the image pinned by digest. Rendered from deploy/base.\n' "$(VERSION)"; \
	   kubectl kustomize deploy/base; } \
	  | sed -E 's#(image: )$(RELEASE_IMAGE):[^[:space:]]+#\1$(RELEASE_IMAGE)@$(IMAGE_DIGEST)#' > "$(RELEASE_DIR)/quartier-$(VERSION).yaml"
	@grep -q "image: $(RELEASE_IMAGE)@$(IMAGE_DIGEST)" "$(RELEASE_DIR)/quartier-$(VERSION).yaml" || { echo "the install manifest does not pin the image by digest"; exit 1; }
	@cd "$(RELEASE_DIR)" && rm -f checksums.sha256 && shasum -a 256 ./* > checksums.sha256
	@echo "✓ $(RELEASE_DIR): $$(ls "$(RELEASE_DIR)" | wc -l | tr -d ' ') files; $(RELEASE_IMAGE)@$(IMAGE_DIGEST)"

release-assets-test: ## Prove release-assets pins the image by digest, refuses a version mismatch, and checksums every file
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  mkdir -p "$$tmp/dist"; \
	  printf '#!/bin/sh\necho "quartier 0.0.0-test"\n' > "$$tmp/dist/quartier"; cp "$$tmp/dist/quartier" "$$tmp/dist/quartier-controller"; chmod +x "$$tmp/dist/"*; \
	  cp -R deploy Makefile "$$tmp/"; \
	  d=sha256:$$(printf 'release-assets-test-image' | shasum -a 256 | cut -d' ' -f1); \
	  ( cd "$$tmp" && $(MAKE) --no-print-directory -s release-assets VERSION=0.0.0-test IMAGE_DIGEST=$$d RELEASE_DIR="$$tmp/release" >/dev/null ) || { echo "release-assets failed"; exit 1; }; \
	  grep -q "image: $(RELEASE_IMAGE)@$$d" "$$tmp/release/quartier-0.0.0-test.yaml" || { echo "image not pinned by digest"; exit 1; }; \
	  grep -q "kind: CustomResourceDefinition" "$$tmp/release/quartier-0.0.0-test.yaml" || { echo "CRDs missing from the install manifest"; exit 1; }; \
	  ( cd "$$tmp/release" && shasum -a 256 -c checksums.sha256 >/dev/null ) || { echo "checksums do not verify"; exit 1; }; \
	  ( cd "$$tmp" && $(MAKE) --no-print-directory -s release-assets VERSION=9.9.9 IMAGE_DIGEST=$$d RELEASE_DIR="$$tmp/release2" >/dev/null 2>&1 ) && { echo "a version mismatch was not refused"; exit 1; }; \
	  echo "release-assets-test: ok"

set-version: ## Set [workspace.package] version in VERSION_FILE to VERSION; fails if the file does not then say so
	@test -n "$(VERSION)" || { echo "set VERSION, e.g. make set-version VERSION=1.2.3"; exit 1; }
	@perl -i -pe 's/^version = ".*"/version = "$(VERSION)"/ if /^\[workspace\.package\]/ ... /^\[/' $(VERSION_FILE)
	@got=$$(awk -F'"' '/^\[workspace\.package\]/ { p = 1; next } /^\[/ { p = 0 } p && /^version *=/ { print $$2; exit }' $(VERSION_FILE)); \
	  if [ "$$got" != "$(VERSION)" ]; then echo "$(VERSION_FILE): workspace version is '$$got', expected '$(VERSION)'"; exit 1; fi; \
	  echo "$(VERSION_FILE): workspace version $(VERSION)"
	@# The lock names every workspace crate at its version, and the builds are --locked.
	@if [ "$(VERSION_FILE)" = "Cargo.toml" ]; then cargo update --workspace --quiet && echo "Cargo.lock: workspace crates at $(VERSION)"; fi

set-version-test: ## Prove set-version changes the workspace version, and only it, and the workspace still resolves
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  cp Cargo.toml "$$tmp/Cargo.toml"; \
	  $(MAKE) --no-print-directory -s set-version VERSION=0.0.0-set-version-test VERSION_FILE="$$tmp/Cargo.toml" >/dev/null && \
	  changed=$$(diff Cargo.toml "$$tmp/Cargo.toml" | grep -c '^>'); \
	  if [ "$$changed" != "1" ]; then echo "set-version changed $$changed lines, expected exactly 1"; exit 1; fi; \
	  cp -R Cargo.toml Cargo.lock crates "$$tmp/" && \
	  $(MAKE) --no-print-directory -s set-version VERSION=9.8.7 VERSION_FILE="$$tmp/Cargo.toml" >/dev/null && \
	  ( cd "$$tmp" && cargo metadata --format-version 1 >/dev/null 2>"$$tmp/metadata.err" ) || \
	    { cat "$$tmp/metadata.err"; echo "the workspace does not resolve at a new version"; exit 1; }; \
	  echo "set-version-test: ok"

# ----- Container scan ----------------------------------------------------------

grype-install: ## Install the pinned grype into $(GRYPE_DIR), checksum-verified, unless that version is on PATH
	@if command -v grype >/dev/null 2>&1 && grype version 2>/dev/null | grep -q "^Version: *$(GRYPE_VERSION)$$"; then \
		echo "✓ grype $(GRYPE_VERSION) present"; \
	elif [ -x "$(GRYPE_DIR)/grype" ] && "$(GRYPE_DIR)/grype" version 2>/dev/null | grep -q "^Version: *$(GRYPE_VERSION)$$"; then \
		echo "✓ grype $(GRYPE_VERSION) in $(GRYPE_DIR)"; \
	else \
		OS=$$(uname -s | tr '[:upper:]' '[:lower:]'); ARCH=$$(uname -m); \
		case "$$ARCH" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; esac; \
		TGZ="grype_$(GRYPE_VERSION)_$${OS}_$${ARCH}.tar.gz"; URL="https://github.com/anchore/grype/releases/download/v$(GRYPE_VERSION)"; \
		TMP=$$(mktemp -d); \
		curl -fsSLo "$$TMP/$$TGZ" "$$URL/$$TGZ" && curl -fsSLo "$$TMP/sums.txt" "$$URL/grype_$(GRYPE_VERSION)_checksums.txt" || { rm -rf "$$TMP"; exit 1; }; \
		EXPECTED=$$(awk -v f="$$TGZ" '$$2 == f {print $$1}' "$$TMP/sums.txt"); \
		if command -v sha256sum >/dev/null 2>&1; then ACTUAL=$$(sha256sum "$$TMP/$$TGZ" | awk '{print $$1}'); else ACTUAL=$$(shasum -a 256 "$$TMP/$$TGZ" | awk '{print $$1}'); fi; \
		[ -n "$$EXPECTED" ] && [ "$$EXPECTED" = "$$ACTUAL" ] || { echo "ERROR: grype checksum mismatch"; rm -rf "$$TMP"; exit 1; }; \
		mkdir -p "$(GRYPE_DIR)" && tar -xzf "$$TMP/$$TGZ" -C "$(GRYPE_DIR)" grype; \
		rm -rf "$$TMP"; echo "✓ grype $(GRYPE_VERSION) installed in $(GRYPE_DIR)"; \
	fi

# Two passes over one database: every finding to GRYPE_SARIF (Code Scanning), then the gate,
# which fails on a finding with a known fix at or above GRYPE_FAIL_ON. No VEX: a finding the
# gate stops is fixed (a base or dependency bump), not suppressed.
grype: grype-install ## Scan IMAGE_REF: every finding to GRYPE_SARIF, fail on a fixed one at or above GRYPE_FAIL_ON
	@test -n "$(IMAGE_REF)" || { echo "Set IMAGE_REF=ghcr.io/firestoned/quartier@sha256:<digest>"; exit 1; }
	@G=grype; command -v grype >/dev/null 2>&1 && grype version 2>/dev/null | grep -q "^Version: *$(GRYPE_VERSION)$$" || G="$(GRYPE_DIR)/grype"; \
	echo "── Report: every finding -> $(GRYPE_SARIF) ──"; \
	"$$G" "$(IMAGE_REF)" --platform "$(GRYPE_PLATFORM)" --output sarif --file "$(GRYPE_SARIF)" && \
	echo "── Gate: fixed findings at or above $(GRYPE_FAIL_ON) ──" && \
	"$$G" "$(IMAGE_REF)" --platform "$(GRYPE_PLATFORM)" --only-fixed --fail-on "$(GRYPE_FAIL_ON)" --output table

# ----- kind (the live tier) ----------------------------------------------------

kind-install: ## Install the pinned kind CLI into $(KIND_BIN_DIR) if missing or another version
	@if command -v kind >/dev/null 2>&1 && kind version | grep -q "v$(KIND_VERSION) "; then \
		echo "✓ kind v$(KIND_VERSION) present"; \
	else \
		echo "Installing kind v$(KIND_VERSION) into $(KIND_BIN_DIR)..."; \
		OS=$$(uname -s | tr '[:upper:]' '[:lower:]'); ARCH=$$(uname -m); \
		case "$$ARCH" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; esac; \
		BIN="kind-$${OS}-$${ARCH}"; URL="https://github.com/kubernetes-sigs/kind/releases/download/v$(KIND_VERSION)"; \
		TMP=$$(mktemp -d); cd $$TMP && \
		curl -sSLf -o $$BIN "$$URL/$$BIN" && curl -sSLf -o $$BIN.sha256sum "$$URL/$$BIN.sha256sum" && \
		EXPECTED=$$(awk '{print $$1}' $$BIN.sha256sum) && \
		if command -v sha256sum >/dev/null 2>&1; then ACTUAL=$$(sha256sum $$BIN | awk '{print $$1}'); else ACTUAL=$$(shasum -a 256 $$BIN | awk '{print $$1}'); fi && \
		[ "$$EXPECTED" = "$$ACTUAL" ] || { echo "ERROR: kind checksum mismatch"; exit 1; }; \
		chmod +x $$BIN; \
		if [ -w "$(KIND_BIN_DIR)" ]; then mv $$BIN $(KIND_BIN_DIR)/kind; else sudo mv $$BIN $(KIND_BIN_DIR)/kind; fi; \
		rm -rf $$TMP; echo "✓ kind v$(KIND_VERSION) installed"; \
	fi
	@command -v kubectl >/dev/null 2>&1 || { echo "ERROR: kubectl not found on PATH"; exit 1; }

kind-create: kind-install ## Create the kind cluster (no-op if it exists) and write $(KIND_KUBECONFIG)
	@mkdir -p $(KIND_DIR)
	@if kind get clusters 2>/dev/null | grep -qx $(KIND_CLUSTER_NAME); then \
		echo "✓ kind cluster '$(KIND_CLUSTER_NAME)' already exists"; \
	else \
		kind create cluster --name $(KIND_CLUSTER_NAME) --image $(KIND_NODE_IMAGE) --config dev/kind/cluster.yaml --wait 120s --kubeconfig $(KIND_KUBECONFIG); \
	fi
	@kind get kubeconfig --name $(KIND_CLUSTER_NAME) > $(KIND_KUBECONFIG)
	@$(KIND_KUBECTL) cluster-info

kind-delete: ## Delete the kind cluster and its kubeconfig
	-kind delete cluster --name $(KIND_CLUSTER_NAME)
	rm -rf $(KIND_DIR)

kind-down: kind-delete ## Alias for kind-delete

kind-image: kind-create $(if $(KIND_PREBUILT),,dist) ## The controller image (the shipped Dockerfile's runtime stage over dist/), loaded into the cluster
	$(CONTAINER_CLI) build --build-arg BINARY_FROM=host -t $(KIND_IMAGE) .
	@if [ "$(CONTAINER_CLI)" = "podman" ]; then \
		tmp=$$(mktemp -d); $(CONTAINER_CLI) save --format docker-archive -o $$tmp/image.tar $(KIND_IMAGE) && \
		kind load image-archive $$tmp/image.tar --name $(KIND_CLUSTER_NAME); rc=$$?; rm -rf $$tmp; exit $$rc; \
	else \
		kind load docker-image $(KIND_IMAGE) --name $(KIND_CLUSTER_NAME); \
	fi

kind-banlieue-crds: kind-create ## banlieue's VirtualMachine CRD, rendered from the pinned banlieue-api, applied (kind runs no VM; the controller's watch needs the type)
	cargo run -q -p quartier-banlieue --bin banlieue-crds > $(KIND_DIR)/banlieue-crds.json
	@# A nullable enum carries `null`, which kubectl's client-side check refuses and the API server's structural validation accepts (banlieue applies the same file).
	$(KIND_KUBECTL) apply --validate=false -f $(KIND_DIR)/banlieue-crds.json
	$(KIND_KUBECTL) wait --for=condition=Established crd/virtualmachines.banlieue.io --timeout=60s

kind-deploy: kind-create kind-banlieue-crds ## Apply deploy/base through the kind overlay (the CRDs first, then the controller)
	$(KIND_KUBECTL) apply -f deploy/base/crds/
	$(KIND_KUBECTL) wait --for=condition=Established crd/apptemplates.quartier.io crd/appinstances.quartier.io --timeout=60s
	$(KIND_KUBECTL) apply -k dev/kind/overlay
	$(KIND_KUBECTL) -n quartier-system rollout restart deploy/quartier-controller
	$(KIND_KUBECTL) -n quartier-system rollout status deploy/quartier-controller --timeout=120s

kind-up: kind-create kind-image kind-deploy ## Cluster + the controller, ready for the live suites

kind-e2e-reconcile: kind-up ## Roadmap 03 live (no VM in kind): TemplateNotFound, AdmissionPolicyMissing until the policy is installed, ValuesInvalid, Provisioning
	KUBECONFIG=$(KIND_KUBECONFIG) ./dev/kind/e2e-reconcile.sh

kind-e2e-admission: kind-up ## Roadmap 01 live: the installed admission policy refuses every shared invalid case and admits the example (ADR-0012)
	KUBECONFIG=$(KIND_KUBECONFIG) ./dev/kind/e2e-admission.sh

kind-e2e-post-quantum: kind-up ## Roadmap 18 live: the controller negotiates X25519MLKEM768 with the API server (ADR-0014)
	KUBECONFIG=$(KIND_KUBECONFIG) ./dev/kind/e2e-post-quantum.sh

kind-e2e-settings: kind-up ## ADR-0015 live: an instance built from Ignite XML in a labelled ConfigMap, re-rendered on edit, refused when hostile
	KUBECONFIG=$(KIND_KUBECONFIG) ./dev/kind/e2e-settings.sh

kind-e2e: kind-e2e-reconcile kind-e2e-admission kind-e2e-post-quantum kind-e2e-settings ## Every live suite against kind (grows with the roadmap)

kind-e2e-ci: ## CI shape: $(KIND_E2E_SUITES), cluster state on failure, cluster deleted after
	@rc=0; $(MAKE) --no-print-directory $(KIND_E2E_SUITES) || rc=$$?; \
	  if [ $$rc -ne 0 ]; then $(MAKE) --no-print-directory kind-e2e-logs; fi; \
	  $(MAKE) --no-print-directory kind-delete; exit $$rc

kind-e2e-logs: ## What a failing live suite needs: the controller's logs, every AppTemplate and AppInstance, their Events
	-$(KIND_KUBECTL) get pods -A
	-$(KIND_KUBECTL) get apptemplates -o yaml
	-$(KIND_KUBECTL) get appinstances -A -o yaml
	-$(KIND_KUBECTL) get events -A --field-selector involvedObject.kind=AppInstance
	-$(KIND_KUBECTL) -n quartier-system logs deploy/quartier-controller --tail=200

# ----- The Ignite node, booted (by hand, never in CI) --------------------------------

# Downloads a few hundred MB and boots systemd in rootless podman, so it is a by-hand check
# like the lab run, not part of kind-e2e or CI. CONTAINER_CLI is not consulted: podman only.
ignite-tls-check: ## By hand: boot the Ignite example's user-data (cloud-init + systemd in podman); check ACTIVE over TLS 1.3, X25519MLKEM768, no plaintext, no TLS 1.2, the controller's probe
	cargo build -q -p quartier-cli
	cargo test -q --no-run -p quartier-controller --test ignite_probe_live
	CONTAINER_CLI=podman QUARTIER_CLI=target/debug/quartier ./dev/ignite/tls-check.sh

# ----- CALM (architecture-as-code, FINOS) --------------------------------------

calm-validate: ## Validate the CALM architecture against the meta-schema
	@command -v npx >/dev/null 2>&1 || { echo "Error: npx not found. Install Node.js"; exit 1; }
	npx --yes @finos/calm-cli@$(CALM_CLI_VERSION) validate \
	  -a $(CALM_ARCH) \
	  -f pretty

calm-diagrams: ## Render CALM Mermaid diagrams into $(CALM_DIAGRAMS_OUT)
	@command -v npx >/dev/null 2>&1 || { echo "Error: npx not found. Install Node.js"; exit 1; }
	@mkdir -p $(CALM_DIAGRAMS_OUT)
	@# Remove only the files the CLI is about to (re)produce, never the whole dir.
	@rm -f $(CALM_DIAGRAMS_OUT)/system.md $(CALM_DIAGRAMS_OUT)/flows.md $(CALM_DIAGRAMS_OUT)/*.hbs
	npx --yes @finos/calm-cli@$(CALM_CLI_VERSION) template \
	  -a $(CALM_ARCH) \
	  -d $(CALM_TEMPLATES) \
	  -o $(CALM_DIAGRAMS_OUT)
	@for f in $(CALM_DIAGRAMS_OUT)/*.hbs; do \
	  [ -e "$$f" ] || continue; \
	  mv "$$f" "$${f%.hbs}"; \
	done
	@echo "✓ CALM diagrams written to $(CALM_DIAGRAMS_OUT)/"

# ----- Documentation (MkDocs Material) -----------------------------------------

docs: ## Build the MkDocs site into site/ (CALM diagrams are committed; see calm-diagrams)
	@command -v poetry >/dev/null 2>&1 || { echo "Error: Poetry not found. Install: curl -sSL https://install.python-poetry.org | python3 -"; exit 1; }
	@poetry install --no-interaction --quiet
	@poetry run mkdocs build --strict
	@echo "✓ Documentation built at site/index.html"

docs-serve: ## Serve docs locally with live reload at http://127.0.0.1:8000
	@command -v poetry >/dev/null 2>&1 || { echo "Error: Poetry not found. Install: curl -sSL https://install.python-poetry.org | python3 -"; exit 1; }
	@poetry install --no-interaction --quiet
	@poetry run mkdocs serve --livereload

docs-clean: ## Remove docs build artefacts and venv
	@rm -rf site/ .venv/
	@echo "✓ Documentation artefacts cleaned"

clean: ## Remove build artifacts
	cargo clean
	rm -rf dist release

# ----- Secret scanning (gitleaks) ------------------------------------------------
#
# The same gate as bindy's: `make gitleaks` scans the whole git history (CI runs it on
# every pull request and push to main, .github/workflows/gitleaks.yaml), and
# `make install-git-hooks` makes every commit scan its staged changes first. gitleaks is
# pinned by version AND by the SHA-256 of each platform's download, installed into
# GITLEAKS_DIR: no sudo, nothing unverified. Bump the version and all four digests together
# (they are in the release's gitleaks_<version>_checksums.txt).
GITLEAKS_VERSION             ?= 8.30.1
GITLEAKS_SHA256_linux_x64    ?= 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
GITLEAKS_SHA256_linux_arm64  ?= e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
GITLEAKS_SHA256_darwin_x64   ?= dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709
GITLEAKS_SHA256_darwin_arm64 ?= b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5
GITLEAKS_DIR      ?= $(CURDIR)/target/tools
GITLEAKS_PLATFORM := $(shell uname -s | tr '[:upper:]' '[:lower:]')_$(patsubst x86_64,x64,$(patsubst aarch64,arm64,$(shell uname -m)))
GITLEAKS          ?= $(GITLEAKS_DIR)/gitleaks-$(GITLEAKS_VERSION)
GITLEAKS_FLAGS    ?= --no-banner --redact --verbose --config .gitleaks.toml --gitleaks-ignore-path .gitleaksignore

.PHONY: gitleaks gitleaks-install gitleaks-staged install-git-hooks

gitleaks-install: ## Install gitleaks GITLEAKS_VERSION into GITLEAKS_DIR, checked against its pinned SHA-256
	@[ -x "$(GITLEAKS)" ] || { \
	  sha="$(GITLEAKS_SHA256_$(GITLEAKS_PLATFORM))"; \
	  [ -n "$$sha" ] || { echo "gitleaks-install: no pinned digest for $(GITLEAKS_PLATFORM)" >&2; exit 1; }; \
	  tgz="gitleaks_$(GITLEAKS_VERSION)_$(GITLEAKS_PLATFORM).tar.gz"; \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  curl -sSLf --retry 3 --retry-all-errors --retry-delay 2 -o "$$tmp/$$tgz" \
	    "https://github.com/gitleaks/gitleaks/releases/download/v$(GITLEAKS_VERSION)/$$tgz" && \
	  { command -v sha256sum >/dev/null && sum="sha256sum" || sum="shasum -a 256"; \
	    echo "$$sha  $$tmp/$$tgz" | $$sum -c - >/dev/null; } && \
	  tar -xzf "$$tmp/$$tgz" -C "$$tmp" gitleaks && \
	  mkdir -p "$(GITLEAKS_DIR)" && install -m 0755 "$$tmp/gitleaks" "$(GITLEAKS)" && \
	  echo "gitleaks $(GITLEAKS_VERSION) installed in $(GITLEAKS_DIR)"; }

gitleaks: gitleaks-install ## Scan the whole git history for secrets (.gitleaks.toml, .gitleaksignore)
	@$(GITLEAKS) git $(GITLEAKS_FLAGS) .

gitleaks-staged: gitleaks-install ## Scan only the staged changes for secrets (what the pre-commit hook runs)
	@$(GITLEAKS) git $(GITLEAKS_FLAGS) --pre-commit --staged .

install-git-hooks: ## Install the pre-commit hook that runs gitleaks on the staged changes
	@hooks=$$(git rev-parse --git-path hooks); \
	  top=$$(cd "$$(git rev-parse --git-common-dir)/.." && pwd); \
	  hook="$$hooks/pre-commit"; target="$$top/scripts/pre-commit-gitleaks.sh"; \
	  if [ -e "$$hook" ] && [ "$$(readlink "$$hook")" != "$$target" ]; then \
	    echo "install-git-hooks: $$hook already exists and is not this hook; not replacing it" >&2; exit 1; \
	  fi; \
	  mkdir -p "$$hooks" && ln -sf "$$target" "$$hook" && \
	  echo "pre-commit hook installed: $$hook -> scripts/pre-commit-gitleaks.sh (bypass: git commit --no-verify)"
