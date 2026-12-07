<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# quartier

> **quartier** (French: *a quarter*, a neighbourhood of a town; IPA /kaʁ.tje/, "kar-TYAY")
>
> Vetted applications on [banlieue](https://github.com/firestoned/banlieue) VMs. quartier turns
> a customer's typed request into a virtual machine that runs an application the platform team
> wrote and tested, with no customer-written cloud-config anywhere in the path, and rebuilds it
> from the same template at least once a week.

[![Build](https://github.com/firestoned/quartier/actions/workflows/build.yaml/badge.svg?branch=main)](https://github.com/firestoned/quartier/actions/workflows/build.yaml)
[![E2E](https://github.com/firestoned/quartier/actions/workflows/e2e.yaml/badge.svg?branch=main)](https://github.com/firestoned/quartier/actions/workflows/e2e.yaml)
[![Documentation](https://github.com/firestoned/quartier/actions/workflows/docs.yaml/badge.svg?branch=main)](https://firestoned.github.io/quartier/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-1.96%2B-orange.svg?logo=rust)

banlieue schedules VMs and stays generic: it boots an image with the user-data it is given and
knows nothing about applications. quartier is the layer above it that knows applications, and
nothing else. A platform team writes an `AppTemplate` (cluster-scoped, trusted, versioned code);
a customer writes an `AppInstance` (namespaced, untrusted data) that names a template version and
sets the values its parameters allow. The controller validates the values, renders the
cloud-init user-data itself from typed data, and creates a banlieue `VirtualMachine` from it.

- **One-way dependency.** quartier is a client of banlieue's `VirtualMachine` API. banlieue never
  learns about apps ([ADR-0002](docs/adr/0002-separate-project-one-way-client-of-banlieue.md)).
- **Trusted template, untrusted instance.** An instance is checked against its template's
  parameter schema and nothing else
  ([ADR-0003](docs/adr/0003-trusted-template-untrusted-instance-closed-vocabulary.md)).
- **Closed vocabulary.** Customers never supply cloud-config, scripts or raw files. A settings
  file in the application's own format (Ignite's Spring XML) is parsed against a closed grammar
  into values for the template's parameters, which are then checked and rendered like any other;
  the file never reaches the VM
  ([ADR-0010](docs/adr/0010-closed-primitives-and-settings-file-refusals.md),
  [ADR-0015](docs/adr/0015-settings-file-ingest.md)).
- **No string templates.** Every output format (cloud-config, Ignite's XML, collector YAML) is
  built from typed structures and serialized, so escaping is the serializer's job
  ([ADR-0004](docs/adr/0004-no-string-template-engine.md)).
- **Cattle, not pets.** VMs are immutable and replaced at least every 7 days. A config change, a
  template upgrade and the weekly refresh are the same operation
  ([ADR-0005](docs/adr/0005-cattle-vms-rebuilt-at-least-weekly.md)).
- **Locked-down access.** SSH by short-lived OpenBao certificates; no root, no sudo, no SFTP, no
  break-glass. Recovery is a rebuild
  ([ADR-0006](docs/adr/0006-locked-down-access-recovery-is-a-rebuild.md)).

Out of scope: VMs owned by other teams, an in-guest agent, and arbitrary manifests rendered into
the cluster. Phase status: [ROADMAPS.md](ROADMAPS.md).

## Repository layout

```
crates/
├── quartier-api/          AppTemplate and AppInstance types (kube derive, schemars), CRD generation, no logic
├── quartier-schema/       parameter types, bounds, locked values, the validator (pure, no I/O)
├── quartier-render/       closed primitives, cloud-config and settings files built from typed data (pure, no I/O)
├── quartier-banlieue/     the typed client for banlieue's VirtualMachine API; the only crate that knows banlieue
├── quartier-controller/   the reconciler on the kube-rs runtime: validate, render, create, probe, status
├── quartier-cli/          the `quartier` command for template authors: `template lint`, `render --dry-run`, `publish`
└── quartier-testkit/      test-only: the injection corpus; never in a shipped binary
deploy/                 raw manifests (kustomize): the CRDs, the controller, its RBAC; no Helm
dev/                    the kind cluster, its overlay and the live suites' scripts and fixtures
docs/adr/               architecture decision records
docs/architecture/      FINOS CALM model + rendered Mermaid diagrams
docs/design/            how the code is organised, and the template format
docs/guides/            getting started, authoring templates, testing tiers
docs/security/          threat model (living document, stamped per ADR range)
examples/               vetted templates, each an apptemplate.yaml, its admission-policy.yaml and an appinstance.yaml, starting with apache-ignite/
```

## Methodology

quartier follows the same **Architecture Driven Development** cycle as banlieue and mediatore,
`ADR → CALM → TDD → implement → docs → threat model`, with the rules in
[`.claude/rules/`](.claude/rules/). The architecture is modeled in
[CALM](docs/architecture/calm/architecture.json) (`make calm-validate`, `make calm-diagrams`;
CI fails on diagram drift), and every implemented ADR ends with a full pass over the
[threat model](docs/security/threat-model.md). CI is Makefile-driven: each workflow job calls a
`make` target that runs identically locally.

## Status

Early. Roadmap 00 (A0, foundations) is done. The first vertical slice, one Apache Ignite 2.17
node from an `AppInstance` to a serving VM, is built across roadmaps 01, 02, 03 and 15 and
runs end to end on the lab hypervisor: an instance reaches `Serving`, a thin client in the
cluster writes and reads, and a changed value replaces the VM and serves again. Since template
`2.17.0-2` the thin client connects over TLS 1.3 with a post-quantum key exchange.

| Piece | State |
| --- | --- |
| Workspace, CRD types, generated CRDs (`make crds`, a unit test fails on a stale file), raw manifests, the kind tier, CI | done (roadmap 00) |
| The validator: the closed parameter vocabulary (bounds, patterns, locked values), a cost bound that keeps every template's admission policy within the API server's CEL limits; property tests, the injection corpus, a cargo-fuzz target run in CI (`quartier-schema`) | done (roadmap 01, ADR-0013) |
| The CEL admission policy generated from a template (`quartier template policy`, `make policies`), installed with the template; the controller refuses to build until it is installed and current | done (roadmap 01, ADR-0012, ADR-0013); kind proves it against a real API server, a template at the cost bound included (`make kind-e2e-admission`) |
| The renderer: closed primitives, cloud-config and Ignite's Spring XML from typed data, claims, golden snapshots, the injection corpus through every string slot, `cloud-init schema` in CI (`quartier-render`) | done for the Ignite template (roadmap 02), with property tests and fuzz targets in CI |
| Settings-file ingest: Ignite's Spring XML into parameter values, from `quartier instance from-settings` or a labelled ConfigMap the instance names | done (roadmap 02, ADR-0015); kind proves the ConfigMap route (`make kind-e2e-settings`) |
| The controller: template lookup, validation, render, user-data Secret, banlieue `VirtualMachine`, a readiness probe that speaks the workload's protocol (for Ignite: TLS 1.3 with `X25519MLKEM768` only, an active cluster, [ADR-0017](docs/adr/0017-a-readiness-probe-that-speaks-the-workloads-protocol.md)), connection Secret, `Ready=True` with `Serving` | implemented (roadmap 03); kind proves it up to the `VirtualMachine` object (`make kind-e2e`); proven end to end on the lab hypervisor (ADR-0011) |
| Post-quantum key exchange: the controller offers `X25519MLKEM768` first, logs the group the API server chose, and kind proves it (`make kind-e2e-post-quantum`); the guest's downloads offer it too; Ignite's thin client serves TLS 1.3 only, `X25519MLKEM768` first, on the Temurin JRE 27 (`make ignite-tls-check`, by hand); every classical signature inventoried | done (roadmap 18, ADR-0014, [ADR-0016](docs/adr/0016-tls-with-a-post-quantum-key-exchange-on-ignites-thin-client-port.md)); the thin client's certificate is self-signed, so it authenticates neither side until roadmap 09 |
| Lifecycle (replicas, rolling replacement, weekly rebuild, retained disks), composition, hardening and the RBAC split | planned (roadmaps 04 to 06) |
| Platform: banlieue contract, image pipeline, SPIRE, OpenBao SSH, telemetry gateway, compliance evidence | planned (roadmaps 07 to 12, mostly in other repositories) |
| Template catalog: authoring kit, OTEL agent, Ignite clustered, GridGain | planned (roadmaps 13 to 17) |

Until per-template images exist (roadmap 08), a template installs its packages and its
digest-pinned artifacts at first boot ([ADR-0009](docs/adr/0009-interim-first-boot-install.md)).

## Quick start

```bash
# the quality gate: fmt, clippy (pedantic, warnings are errors), tests, cargo deny
make check

# the binaries into dist/: the static musl controller and CLI on a Linux x86_64 host; on a
# Mac the native CLI, plus the musl pair built over ssh on BUILD_HOST when it is set
make build
make build BUILD_HOST=user@build.home.example

# regenerate the CRDs from the Rust types into deploy/base/crds/
make crds

# a throwaway kind cluster with the controller deployed from deploy/base, then the live suites
make kind-up
make kind-e2e

# check a template and render it with an instance's values, without touching a cluster
cargo run -q -p quartier-cli -- template lint examples/apache-ignite/apptemplate.yaml
cargo run -q -p quartier-cli -- template render examples/apache-ignite/apptemplate.yaml \
  --values examples/apache-ignite/appinstance.yaml --dry-run

# the rendered example against cloud-init's own schema, in a Debian 13 container
make cloud-init-schema
```

Deploying to a cluster that runs banlieue: [docs/guides/getting-started.md](docs/guides/getting-started.md).
Writing a template: [docs/guides/authoring-templates.md](docs/guides/authoring-templates.md).

## License

Apache-2.0. See [LICENSE](LICENSE). Dependencies are held to permissive or foundation-governed
licenses by `cargo deny` ([ADR-0007](docs/adr/0007-raw-manifests-kustomize-permissive-licenses.md)).
