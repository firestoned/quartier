<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

## v0.1.0 (2026-12-07): first preview

The first tagged build of quartier: a Kubernetes controller that turns a typed request
(`AppInstance`) into a banlieue `VirtualMachine` running a vetted application from a
platform-authored `AppTemplate`. A preview: it proves the path end to end with one template,
Apache Ignite on a single node, and is not yet for data you cannot rebuild.

### What it does

- **CRDs** `AppTemplate` (cluster-scoped, platform-authored) and `AppInstance` (namespaced,
  customer data), `quartier.io/v1alpha1`.
- **Validation, twice.** Every value is checked against its template's closed parameter
  vocabulary (bounds, patterns, locked values) by a generated `ValidatingAdmissionPolicy`
  before it is stored, and again by the controller on every reconcile. The controller builds
  nothing for a template whose policy is missing or stale. Rejections name the parameter and
  the rule, never the value.
- **Rendering from typed data.** cloud-init user-data and Ignite's Spring XML are built from
  typed structures and serialized: no string templates, no customer cloud-config, scripts or
  files. An injection corpus, property tests, golden snapshots and fuzz targets run in CI.
- **Settings files.** An Ignite Spring XML file, from `quartier instance from-settings` or a
  labelled ConfigMap the instance names, is parsed against a closed grammar into values for
  the template's parameters. The file itself never reaches the VM.
- **The VM path.** The controller writes the rendered user-data to an owned Secret, creates
  the banlieue `VirtualMachine`, replaces it when the render changes, and writes a connection
  Secret (address, port, client settings) for the customer's workloads. Deleting the instance
  removes everything through owner references.
- **Ready means serving.** `Ready=True` only once the workload answers. For Ignite, the
  controller completes a TLS 1.3 handshake offering only `X25519MLKEM768` and an Ignite
  thin-client request that only an active cluster answers.
- **Post-quantum key exchange.** The controller offers `X25519MLKEM768` first to the
  Kubernetes API server. Ignite's thin client port serves TLS 1.3 only, `X25519MLKEM768`
  first, on the Temurin JRE 27, with a certificate made in the guest at first boot.
- **The `quartier` CLI** for template authors: `template lint`, `template render --dry-run`,
  `template policy`, and `instance from-settings`. It never contacts a cluster.

### The Apache Ignite template (`2.17.0-2`)

Knobs: `clusterName`, `heapMiB`, `dataRegionMiB`, `persistence`, `walMode`, and a locked
`thinClientPort`. Discovery and communication listen on loopback only. Example in
`examples/apache-ignite/`.

### Install

The release carries `quartier-0.1.0.yaml` (the CRDs, RBAC and the controller, its image
pinned by digest), the `quartier-controller` and `quartier` binaries for linux/amd64, `quartier`
for darwin/arm64, CycloneDX SBOMs and checksums. The image
`ghcr.io/firestoned/quartier:0.1.0` is signed with Cosign (keyless), and every file and the
image carry GitHub build provenance (`gh attestation verify <file> --repo firestoned/quartier`).
See [getting started](https://firestoned.github.io/quartier/guides/getting-started/).

### Known limitations

- **Ignite data does not survive a rebuild.** There is no retained data disk yet, so a value
  change that replaces the VM starts an empty node (roadmaps 04 and 15).
- **No weekly rebuild or rolling replacement yet** (roadmap 04).
- **Software is installed at first boot.** The VM downloads the JRE and Ignite (pinned by
  SHA-512) and Debian packages when it starts, so it needs egress, and a fresh instance takes
  as long as those downloads, until per-template images exist (roadmap 08).
- **The user-data Secret sits in the customer's namespace**, where customer RBAC on Secrets
  can read it (threat model R-9; roadmap 06).
- **Nothing authenticates the Ignite node yet.** Its certificate is self-signed and the
  readiness probe does not verify it, so a party on the VM network could make an instance
  `Ready` early (R-18); there are no client certificates (R-10). Workload identity is
  roadmap 09.
- **No SSH access** to the VMs yet; OpenBao SSH certificates are roadmap 10.
- **banlieue's Cloud Hypervisor provider** finds a bridged guest's address through the host's
  ARP table (roadmap 07).
- **Signatures are classical.** Cosign, build provenance, commit signing and Debian's archive
  are ECDSA or classical OpenPGP; each is in roadmap 18's inventory (R-12 to R-14), which was
  revisited for this release.

`quartier.io/v1alpha1` may change incompatibly before v1.
