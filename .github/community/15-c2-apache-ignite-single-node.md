<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 15: Apache Ignite, single node (C2)

**Status: in progress.** A vertical slice runs ahead of the roadmaps it depends on: the
template (`examples/apache-ignite/`, version `2.17.0-2`), its validator (roadmap 01), the
renderer with Spring XML built as typed data (roadmap 02), and the controller creating the
VM through banlieue (roadmap 03), with an interim install of the Temurin JRE 27 and the
Ignite zip, each pinned by SHA-512, at first boot until the image pipeline (roadmap 08, B2)
exists (ADR-0009). The thin client port serves TLS 1.3 only, `X25519MLKEM768` first, with a
self-signed certificate the `ignite-tls` oneshot makes at first boot (ADR-0016); the
certificate authenticates nothing until roadmap 09. With persistence on, `ignite-activate.service` activates the node, because
Ignite ignores `clusterStateOnStart` on a persistent node's first start. The template is
`Stateless` until retained disks land; it ran on the lab hypervisor on 2026-11-30.

## Scope

Image, config rendering from typed values, data disk, health probe, connection Secret.

**Size:** M (3 to 4 weeks, one engineer working focused).

Ignite exercises state; clustering follows in roadmap 16.

## Exit criteria

> A single node survives the weekly rebuild with its data

## Tasks

- [ ] Template with a typed knob set (memory, persistence on or off, ports within
      bounds, a bounded set of cache settings), its readable files for the login
      accounts, and its state class (volume-backed) (done: `clusterName`, `heapMiB`,
      `dataRegionMiB`, `persistence`, `walMode`, a locked `thinClientPort`; open: cache
      settings, readable files, `VolumeBacked`)
- [x] Ignite XML settings built from typed values with quick-xml (ADR-0004); the
      injection corpus's XML tricks run over every knob
- [x] Interim first-boot install of Java (the Temurin JRE 27 tarball, unpacked to
      `/opt/ignite/jre`) and Ignite from digest-pinned artifacts (ADR-0009, ADR-0016), until
      roadmap 08 ships the image
- [x] Thin client TLS: TLS 1.3 only, `X25519MLKEM768` first (`jdk.tls.namedGroups`), a
      self-signed EC P-256 certificate made in the guest by `ignite-tls`, activation over
      TLS, plaintext refused; discovery and communication on loopback (ADR-0016, template
      `2.17.0-2`; `make ignite-tls-check`, by hand)
- [x] Lab hypervisor run of `2.17.0-2`, by hand, 2026-12-06: `Serving` 1m44s after the
      instance was applied; from a pod in the lab cluster, OpenSSL 3.5 negotiated
      `X25519MLKEM768` (forced and by default), TLS 1.2 was refused, the certificate was the
      node's own (`CN=quartier-ignite`, 90 days); a Python thin client (pyignite 0.6.1) over
      TLS 1.3 found the cluster `ACTIVE` and wrote and read a key, and a plaintext client was
      refused
- [ ] Data disk for the persistence directory, retained across a rebuild
- [x] Health probe that gates `Ready` (the node serves, not merely boots): the controller's
      `IgniteThinClient` probe, TLS 1.3 offering only `X25519MLKEM768`, a thin-client
      handshake, and `OP_CACHE_GET_NAMES` answered with status 0, which an inactive cluster
      does not give (ADR-0017). Proven 2026-12-07 against a real node in
      `make ignite-tls-check`'s container (serving, not serving once deactivated, serving
      once reactivated) and on the lab hypervisor: a deactivated `orders-cache` went to
      `ProbeFailing` ("answers but is not serving yet") and back to `Serving` 15 s after
      reactivation; a fresh instance held `ProbeFailing` for the 17 s between the port
      opening and `ignite-activate`, where the TCP probe would have reported `Serving`, and
      reached `Serving` 24m22s after apply (the Ignite download from `archive.apache.org`
      ran at about 60 KB/s that day); a Python thin client then wrote and read a key
- [x] Connection Secret (address, thin client port)
- [x] Golden snapshots for the template version
- [x] Lab hypervisor run: one node to `Ready`, data written and read by a thin client from a pod, 2026-11-30 (`2.17.0-1`)
- [ ] Weekly rebuild with data intact (needs roadmap 04)
- [ ] Image from the pipeline replaces the interim install (needs roadmap 08)

## Dependencies

Roadmap 03 (a single VM end to end), roadmap 04 (the rebuild with retained disks, for
the exit criteria), roadmap 08 (the image) and roadmap 13 (the authoring kit). The
vertical slice runs ahead on roadmaps 01, 02 and 03 and the interim install.

## Risks and open questions

- **Ignite rebuild causes data loss or rebalance storms**: the first stateful template
  fails its core promise. Mitigation: stable consistentId per ordinal, one node at a
  time, disruption budget, snapshot before version upgrades.
- The interim install widens first boot (network fetches, package installation) and is
  retired by roadmap 08; it never takes a customer value into a command line.
- The JRE comes from Adoptium, not Debian, so Debian's security updates do not cover it:
  a JRE bump is a new template version. Ignite 2.17 is not certified upstream on JDK 27; the
  runtime check and the lab run are repeated on every JRE or Ignite bump (ADR-0016).
- The thin client's certificate is self-signed and nothing distributes it, so a client
  cannot authenticate the server, and the port does not authenticate clients (threat model
  R-10, narrowed). Roadmap 09 gives the node a verifiable identity.
- Open: which settings-file formats must be supported first (Ignite XML, YAML)?
