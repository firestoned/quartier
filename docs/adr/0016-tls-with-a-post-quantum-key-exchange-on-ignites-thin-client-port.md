<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0016: TLS with a post-quantum key exchange on Ignite's thin-client port

**Status:** Accepted · **Date:** 2026-12-06

## Context

Roadmap 18's exit criteria say that no customer-data path is plaintext. On 2026-12-06 that
criterion fails in one place only: Apache Ignite, threat model R-10. The template's
thin-client port (10800) listens on the VM's address without TLS, so anything that can
reach the VM, and anything that records the traffic, reads the cache. The other two
ports, discovery (47500) and communication (47100), are configured by the builder with
`localAddress` `127.0.0.1` (`crates/quartier-render/src/ignite.rs`): for the single-node
template their traffic never leaves the VM. Roadmap 16 (clustering) must revisit them.

ADR-0014 requires every key exchange quartier configures to offer a hybrid post-quantum
group first. Ignite's TLS is the JVM's own (JSSE), so the JDK decides which groups exist.
Verified on 2026-12-06:

- Debian 13 ships OpenJDK 21 and 25. Neither has ML-KEM in its TLS stack.
- JDK 27 (JEP 527, generally available in 2026) adds `X25519MLKEM768`,
  `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` to SunJSSE, with `X25519MLKEM768` first in
  its default list.
- A spike: Ignite 2.17.0 runs on the Temurin JRE 27.0.1.1. Its thin-client port, with
  Ignite's `SslContextFactory` and TLS 1.3, negotiated `X25519MLKEM768` with an
  OpenSSL 3.5 client, both when the client offered only that group
  (`-groups X25519MLKEM768`) and with OpenSSL's default list. It still accepted a client
  that offered only X25519, the classical fallback ADR-0014 decision 1 allows. `control.sh`
  activates the node over TLS when given the keystore and truststore.
- The Temurin download host (`github.com`, which redirects to
  `release-assets.githubusercontent.com`) negotiates `X25519MLKEM768`.
  `archive.apache.org`, where the Ignite distribution lives, does not; that host is
  already in roadmap 18's inventory.

Two other choices were weighed.

- **A TLS-terminating proxy** (stunnel or HAProxy on OpenSSL 3.5, which Debian 13 has)
  in front of an Ignite bound to loopback. It keeps Debian's JDK and its security
  updates. It was rejected by the maintainer: TLS would end outside the workload, in an
  extra process and an extra hop, with a second configuration language to close. JDK 27
  ends TLS in Ignite itself, as one closed configuration in the existing builder, and the
  same JSSE stack is what roadmap 09's mTLS and roadmap 16's inter-node TLS will need.
- **A certificate from cert-manager, one per instance.** The private key would travel to
  the VM through the user-data Secret, which anyone who can read the VM's configuration
  can read (the reason roadmap 09 keeps its bootstrap token out of user-data). Rejected
  until roadmap 09 gives each VM an identity of its own.

## Decision

1. **The Ignite template runs on the Temurin JRE 27 or later.** The JRE tarball is a
   template artifact, downloaded over `https://` and pinned by SHA-512 like the Ignite zip
   (ADR-0009), and unpacked to `/opt/ignite/jre`. The `openjdk` package is no longer
   installed. The builder refuses a template whose `java` artifact is not a JRE 27 or
   later (fail closed), since an older JRE would bring the port up without ML-KEM.
2. **The thin client listens with TLS 1.3 only, `X25519MLKEM768` first.** The group order
   is set explicitly, with
   `-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1,secp384r1`, rather than left to
   a JDK default that a later release could change. Classical groups remain only as the
   fallback for a client without ML-KEM. A plaintext client is refused.
3. **The certificate is self-signed and made in the guest.** A oneshot unit,
   `ignite-tls`, runs `keytool` once at first boot, and does nothing when the keystore
   already exists. It makes an EC P-256 key with a `SHA256withECDSA` certificate for
   `CN=quartier-ignite`, valid 90 days (VMs are replaced at least weekly, ADR-0005), in a
   PKCS12 keystore under `/var/lib/ignite/tls` (mode `0700`, owned by the `ignite` user).
   The key never leaves the VM, and nothing secret is in user-data. The keystore password
   is a fixed constant published in the builder. It is not a secret: the directory's mode
   is the protection.
4. **What this protects, and what it does not.** It protects the thin client's traffic
   against recording (ADR-0014's harvest-now, decrypt-later threat) and against passive
   observers. It does **not** authenticate the server: a client cannot verify a
   self-signed certificate it was never told about, so an active attacker on the path can
   still intercept. It does **not** authenticate the client. Both stay in R-10, narrowed,
   until roadmap 09 (SPIFFE SVIDs, mTLS) and roadmap 10. Until roadmap 09, clients must
   enable TLS and cannot verify the server.
5. **The certificate's signature is classical (ECDSA).** JSSE in JDK 27 has no ML-DSA
   TLS signature scheme. It is a line in roadmap 18's inventory. It authenticates nothing
   today, so nothing depends on it.
6. **Discovery and communication stay on loopback** for the single-node template.
   Roadmap 16 must give them TLS, on the same JSSE stack, before either leaves the VM.
7. **Proven three ways.** Unit and golden tests of the rendered Spring XML and units; a
   runtime check, `make ignite-tls-check` (`dev/ignite/tls-check.sh`), which boots the
   rendered user-data in a container on the build host and asserts the negotiated group;
   and the lab hypervisor, by hand, before merge (`.claude/rules/testing.md`).
8. **The template version is `2.17.0-2`.** The rendered output changes, so this is a new
   template version (ADR-0009), not an edit to `2.17.0-1`.

## Consequences

- Customers' thin clients must use TLS: `SslMode` `REQUIRED`, with a trust-all or a
  pinned trust manager until roadmap 09 can give them something to verify. A plaintext
  client that worked against `2.17.0-1` is refused by `2.17.0-2`.
- A new image-like dependency on Adoptium: a 62 MB download from outside Debian's archive
  at every first boot, until roadmap 08's images install it at build time. Its host
  offers `X25519MLKEM768`, and the file is pinned by SHA-512.
- Debian's security updates no longer cover the JVM. The template pins a JRE version, and
  bumping it is a new template version, as for the Ignite zip.
- Ignite 2.17 is not certified upstream on JDK 27. It is proven only by the spike, the
  runtime check and the lab run, which a JRE or Ignite bump must repeat.
- The readiness probe is unchanged: it is a TCP connect to the first service port, which
  TLS does not affect. ([ADR-0017](0017-a-readiness-probe-that-speaks-the-workloads-protocol.md)
  later made it speak TLS 1.3 and the thin-client protocol.)
- Roadmap 18's exit criteria are met: every key exchange quartier configures offers a
  hybrid group first and no customer-data path is plaintext. Signatures, the certificate's
  included, stay in the inventory.
- The settings ingest (ADR-0015) refuses the customer's TLS properties
  (`sslEnabled`, `sslContextFactory` and the like) as builder-owned. TLS is not a
  customer setting.
