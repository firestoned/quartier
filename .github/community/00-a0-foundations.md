<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 00: Foundations (A0)

**Status: done.** The exit criteria are met: the controller runs in kind from
`deploy/base` (`make kind-e2e`), reconciles an AppInstance and reports its condition at the
instance's generation, and CI is defined as Makefile-driven workflows. The skeleton's
`NotImplemented` reason has since been replaced by roadmap 03's reasons. Decisions:
ADR-0001 to ADR-0008 in [`docs/adr/`](../../docs/adr/).

## Scope

Cargo workspace, CRD types with schemars, generated CRD YAML, controller skeleton, CI
with cargo-deny and clippy.

**Size:** S (1 to 2 weeks, one engineer working focused).

## Exit criteria

> Controller runs in a kind cluster, reconciles an empty AppInstance, CI is green

## Tasks

- [x] Cargo workspace with the seven crates (`quartier-api`, `quartier-schema`, `quartier-render`,
      `quartier-banlieue`, `quartier-controller`, `quartier-cli`, `quartier-testkit`), workspace lints
      (`unsafe_code = "forbid"`, clippy pedantic), `rust-toolchain.toml`, `rustfmt.toml`
- [x] `AppTemplate` and `AppInstance` types in `quartier-api` (kube derive, schemars), no logic
- [x] `make crds` renders `deploy/base/crds/` from the types; a unit test and the e2e
      workflow's `generated` job fail on a stale file
- [x] `deploy/base` (namespace, ServiceAccount, RBAC, Deployment, CRDs) as raw manifests
      with kustomize, no Helm; `make manifests` proves it builds
- [x] Controller skeleton on the kube-rs runtime: watches AppInstances, sets
      `Ready=False` with reason `NotImplemented` (fail closed), structured `tracing` logs
- [x] Controller image: static musl binary on a distroless base, non-root (`Dockerfile`)
- [x] kind tier: `make kind-e2e` brings up a cluster, applies the CRDs and the
      controller, applies an empty AppInstance and observes the condition
- [x] CI: `build.yaml` (license headers, signed commits, fmt, clippy, test, cargo-audit,
      cargo-deny, dist, image, attest, a Grype container scan since v0.1.0, release assets),
      `e2e.yaml`, `calm.yaml`, `codeql.yaml`, `sast.yaml`, `scorecard.yaml`, `docs.yaml`,
      Dependabot with cooldowns
- [x] `deny.toml` allow-list: Apache-2.0, MIT, BSD and other permissive or
      foundation-governed licenses; GPL, AGPL and BUSL denied
- [x] CALM model of the controller, banlieue and the Kubernetes API; diagrams committed
- [x] Threat model seeded (`docs/security/threat-model.md`) with the boundaries in
      `.claude/rules/threat-modeling.md`
- [x] First green CI run on `main` (follows the first push of this tree; every run on `main`
      since has passed or been cancelled by a newer one)

## Dependencies

None. Starts together with roadmap 01 (A1) and roadmap 07 (B1).

## Risks and open questions

- kube's major follows `banlieue-api` once `quartier-banlieue` depends on it (roadmap 03):
  two kube majors in one graph leave banlieue's CRD types without `kube::Resource` for
  quartier's. Pin both together, by hand.
- Team size and start date are open, so the sizes are not yet calendar dates.
