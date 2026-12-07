<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Roadmaps

High-level status board. One row per roadmap; task-level detail lives in the
linked doc under [`.github/community/`](.github/community/). Update the row in
the same commit that changes a roadmap item's state.

## Scope and principles

quartier turns a typed customer request into a VM that runs a vetted application and is
rebuilt weekly, with no customer-written cloud-config anywhere in the path. It is a
separate Rust controller that creates VMs through banlieue.

- **One-way dependency.** quartier is a client of banlieue's VirtualMachine API; banlieue
  stays generic and never learns about apps.
- **Trusted template, untrusted instance.** An AppTemplate is platform-authored,
  versioned code; an AppInstance is customer data, validated against the template's
  schema and nothing else.
- **Closed vocabulary.** No customer cloud-config, scripts or raw files; a settings
  upload is parsed, allow-listed and re-serialized by the controller.
- **Cattle, not pets.** VMs are immutable and replaced at least every 7 days; state lives
  on retained data disks or outside the VM.
- **Primary plus companions.** One VM, one primary workload, any number of companions
  (OTEL first), composed from declared claims with conflict checks.
- **Locked-down access.** Short-lived SSH certificates from OpenBao; no root, no sudo,
  no SFTP, no break-glass; recovery is a rebuild.
- **Out of scope.** VMs owned by other teams, an in-guest agent, arbitrary manifests
  rendered into the cluster.

Raw Kubernetes manifests, no Helm, and permissive or foundation-governed licenses only.

## Status

Roadmap A is the core controller, B the platform integration (mostly in other
repositories), C the template catalog, D cross-cutting work. Sizes are rough, for one engineer working
focused: S is 1 to 2 weeks, M is 3 to 4, L is 6 or more.

| # | Milestone | Roadmap | Size | Status | Detail |
| --- | --- | --- | --- | --- | --- |
| 00 | A0 | Foundations | S | ✅ done | [00-a0-foundations.md](.github/community/00-a0-foundations.md) |
| 01 | A1 | Schema and validation | M | ✅ done (2026-12-05: invalid values refused at admission and again in the controller, ADR-0012; the vocabulary and the admission policy's CEL cost bound, ADR-0013; fuzzing in CI) | [01-a1-schema-and-validation.md](.github/community/01-a1-schema-and-validation.md) |
| 02 | A2 | Renderer | L | ✅ done (golden tests, the injection corpus, parse(render(x)) properties for every serializer, fuzz targets in CI and `cloud-init schema` for the Ignite template; Ignite XML settings ingest from the CLI or a ConfigMap, ADR-0015) | [02-a2-renderer.md](.github/community/02-a2-renderer.md) |
| 03 | A3 | Single VM end to end | M | 🔶 in progress (exit criterion met on the lab hypervisor 2026-11-30: an Ignite instance `Serving`, a value change replaced and served again; open: the threat-model items in ADR-0011) | [03-a3-single-vm-end-to-end.md](.github/community/03-a3-single-vm-end-to-end.md) |
| 04 | A4 | Lifecycle | L | ⛔ not started | [04-a4-lifecycle.md](.github/community/04-a4-lifecycle.md) |
| 05 | A5 | Composition | M | ⛔ not started | [05-a5-composition.md](.github/community/05-a5-composition.md) |
| 06 | A6 | Hardening | M | ⛔ not started | [06-a6-hardening.md](.github/community/06-a6-hardening.md) |
| 07 | B1 | banlieue contract | M | ⛔ not started | [07-b1-banlieue-contract.md](.github/community/07-b1-banlieue-contract.md) |
| 08 | B2 | Image pipeline | L | ⛔ not started | [08-b2-image-pipeline.md](.github/community/08-b2-image-pipeline.md) |
| 09 | B3 | Workload identity | M | ⛔ not started | [09-b3-workload-identity.md](.github/community/09-b3-workload-identity.md) |
| 10 | B4 | OpenBao SSH | L | ⛔ not started | [10-b4-openbao-ssh.md](.github/community/10-b4-openbao-ssh.md) |
| 11 | B5 | Observability gateway | M | ⛔ not started | [11-b5-observability-gateway.md](.github/community/11-b5-observability-gateway.md) |
| 12 | B6 | Compliance evidence | S | ⛔ not started | [12-b6-compliance-evidence.md](.github/community/12-b6-compliance-evidence.md) |
| 13 | C0 | Authoring kit | M | ⛔ not started | [13-c0-authoring-kit.md](.github/community/13-c0-authoring-kit.md) |
| 14 | C1 | OTEL host agent | M | ⛔ not started | [14-c1-otel-host-agent.md](.github/community/14-c1-otel-host-agent.md) |
| 15 | C2 | Apache Ignite, single node | M | 🔶 in progress (the template, its render and its VM path built; the Temurin JRE 27 and Ignite installed at first boot until roadmap 08; the thin client serves TLS 1.3 only, X25519MLKEM768 first, since `2.17.0-2` (ADR-0016); `Ready` only once the cluster is active, by a probe over TLS 1.3 with X25519MLKEM768 (ADR-0017); proven on the lab hypervisor 2026-11-30 and 2026-12-07, data does not yet survive a rebuild) | [15-c2-apache-ignite-single-node.md](.github/community/15-c2-apache-ignite-single-node.md) |
| 16 | C3 | Apache Ignite, clustered | L | ⛔ not started | [16-c3-apache-ignite-clustered.md](.github/community/16-c3-apache-ignite-clustered.md) |
| 17 | C4 | GridGain | M | ⛔ not started | [17-c4-gridgain.md](.github/community/17-c4-gridgain.md) |
| 18 | D0 | Post-quantum cryptography | M | ✅ done (2026-12-06: every key exchange quartier configures offers X25519MLKEM768 first, proven by tests: the controller to the API server in kind, Ignite's thin client by TLS 1.3 on the Temurin JRE 27, ADR-0014, ADR-0016; no customer-data path is plaintext; every classical signature inventoried, R-12 to R-14, and revisited each release) | [18-d0-post-quantum-cryptography.md](.github/community/18-d0-post-quantum-cryptography.md) |

Statuses: ✅ done · 🔶 in progress · ⛔ not started · 📄 reference doc.

## Sequencing

Start roadmap 07 (B1), roadmap 00 (A0) and roadmap 01 (A1) together, because the
banlieue disk work and the validator are the two longest-lead items. The renderer
(roadmap 02) and the image pipeline (roadmap 08) follow, roadmap 03 (A3) starts as soon
as B1 lands, and templates come last.

Roadmaps 01 and 02 are the security core. Nothing downstream should start before the
injection corpus exists, because it is the regression suite for every later template.
The Ignite single-node slice (roadmap 15) runs ahead on 01 to 03 to prove the path end
to end; the corpus is part of that slice, not deferred behind it.

Critical path: **B1 → A3 → A4 → C3** (roadmap 07 → 03 → 04 → 16). A slip in any of
them delays the first stateful customer.

## Risks

| Risk | Why it matters | Mitigation | Roadmaps |
| --- | --- | --- | --- |
| banlieue disk and user-data changes slip | Blocks A3 and A4, and with them every stateful template | Start B1 first, keep the contract minimal and generic | 07, 03, 04 |
| Renderer injection bug | A customer value becomes root code on first boot | Closed vocabulary, injection corpus, fuzzing, validation in admission and in the controller | 01, 02 |
| Local privilege escalation in the guest | An unprivileged shell reaches root and undoes the locks | Minimal image, noexec mounts, user namespaces off, weekly rebuild, fast patch cadence | 08, 10 |
| Ignite rebuild causes data loss or rebalance storms | The first stateful template fails its core promise | Stable consistentId per ordinal, one node at a time, disruption budget, snapshot before version upgrades | 04, 15, 16 |
| Controller compromise | It can create VMs and OpenBao roles | Least-privilege tokens limited by policy, RBAC split, templates only from an allow-listed signed registry | 06, 10, 13 |
| GridGain edition and license unclear | Rework or a license problem after images exist | Licensing review before C4 | 17 |
| Traffic recorded today is decrypted later ("harvest now, decrypt later") | Customer data and credentials exposed years after the fact | Hybrid post-quantum key exchange first on every link quartier configures; classical signatures inventoried | 18, 09, 10 |

## Open questions

- [ ] Does banlieue's VirtualMachine have disks that outlive the VM today, or is that new work? (roadmaps 07, 04)
- [ ] One OpenBao SSH CA per environment or per tenant? (roadmap 10)
- [ ] Which settings-file formats must be supported first (Ignite XML, YAML)? (roadmaps 02, 15)
- [ ] Who owns the gateway on the Kubernetes side, and what are its service levels? (roadmap 11)
- [ ] Are rebuild windows chosen by customers within bounds, or assigned by the platform? (roadmap 04)
- [ ] Team size and start date, so the sizes can become calendar dates.

ADRs are separate and live in [`docs/adr/`](docs/adr/).
