<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 18: Post-quantum cryptography (D0)

**Status: in progress.** Verified 2026-12-03 and 2026-12-05: the controller's only network
link today (the Kubernetes API) is post-quantum, proven against a real API server in CI,
and the guest's download clients offer the hybrid group first. What the VM serves and every
signature in the supply chain are not post-quantum yet. The decision is
[ADR-0014](../../docs/adr/0014-post-quantum-cryptography.md); the rule is
`.claude/rules/post-quantum.md`. What is left waits on roadmap 09 (Ignite's TLS) or on
upstream tools (the signatures).

## Scope

Every key exchange quartier configures, in the controller and in the guest, offers a
hybrid post-quantum group first; no path carries customer data in plaintext; every
classical signature is inventoried with what would let it move. Cross-cutting, so it
also adds a post-quantum task to each roadmap that introduces cryptography.

**Size:** M (3 to 4 weeks, one engineer working focused), most of it in the guest.

## Exit criteria

> Every key exchange quartier configures offers X25519MLKEM768 (or a successor hybrid)
> first, proven by a test; no customer-data path is plaintext; every classical
> signature is in the inventory below with a revisit trigger

## Verified 2026-12-03

- **Controller to the Kubernetes API: post-quantum.** rustls on `aws-lc-rs` with
  `prefer-post-quantum`, installed process-wide by `crates/quartier-controller/src/main.rs`
  before the kube client; `crates/quartier-controller/tests/post_quantum.rs` pins
  `X25519MLKEM768` first and fails without the feature (checked: the order falls back to
  `X25519, secp256r1, secp384r1, X25519MLKEM768`). The lab cluster's API server
  negotiates `X25519MLKEM768` (OpenSSL 3.5's `s_client -groups X25519MLKEM768`), and
  still accepts classical X25519 from a client that offers nothing else.
- **No classical-only crypto library is built.** `ring` is absent from the build graph
  on every target (`cargo tree -i ring --target all`); its one `Cargo.lock` entry is an
  optional dependency of `rustls-webpki` that nothing enables. `deny.toml` bans `ring`
  and `openssl-sys`.
- **The CLI opens no network connection.**

## Verified 2026-12-05

- **The controller reports, and CI proves, the negotiated group.** At startup the controller
  completes one handshake with the API server using its kube client's TLS configuration
  and logs `tls_group`, at `warn` when it is classical
  (`crates/quartier-controller/src/tls.rs`, tested against loopback servers that offer the
  hybrid group, only X25519, and an untrusted certificate). `make kind-e2e-post-quantum`
  (in `make kind-e2e`, so in CI) reads that line from the controller in kind and fails
  unless it is `X25519MLKEM768`: the Kubernetes 1.36 API server of the pinned node image
  negotiates it.
- **The guest's download clients offer the hybrid group.** On Debian 13, `curl` 8.14 and
  apt 3.0 both do TLS through OpenSSL 3.5 (apt moved from GnuTLS to OpenSSL in 3.0); each
  completed a TLS 1.3 handshake with a server that accepted only `X25519MLKEM768`, with the
  renderer's own `curl` flags.
- **The hosts decide.** `deb.debian.org` negotiates `X25519MLKEM768`; `archive.apache.org`,
  where the Ignite template's distribution lives, refuses it, so that download is
  classical. Debian 13's default apt sources are plain `http`.
- **Digests**: SHA-256 (admission policy digest, rendered user-data digest), SHA-512
  (the Ignite distribution check). Both stand against quantum search.

## Inventory: not post-quantum yet

| Where | Today | What would close it |
| --- | --- | --- |
| Ignite's thin client (10800), discovery (47500) and communication (47100) ports | **Plaintext**, unauthenticated (threat model R-10) | TLS on all three with a hybrid group first. The JDK the template installs (21, Debian 13) has no ML-KEM in its TLS stack, so either a JDK whose JSSE offers a hybrid group, or TLS terminated by a companion on OpenSSL 3.5. With roadmap 09's mTLS |
| The Ignite distribution from `archive.apache.org` | The client offers `X25519MLKEM768` first; the host answers only classically. The file is public and pinned by SHA-512, so nothing confidential crosses and its integrity holds under quantum search | The host gaining ML-KEM, or roadmap 08's images, which download nothing at boot |
| Debian packages at first boot (apt) | Plain `http` from Debian 13's default sources (apt's https offers `X25519MLKEM768` first, and `deb.debian.org` accepts it). Packages are public; integrity is the archive's OpenPGP signature (next line) | Roadmap 08's images; https sources only if a template ever installs from a private repository |
| Debian's package signatures (OpenPGP) | Classical | Debian's signing keys gaining a post-quantum algorithm |
| Release signing: Cosign keyless signatures and GitHub build provenance (Sigstore, Fulcio certificates) | Classical (ECDSA) | Sigstore issuing and verifying ML-DSA or hybrid signatures |
| Git commit signing (`git commit -S`) | Classical (the maintainer's OpenPGP key) | OpenPGP post-quantum keys in GnuPG and GitHub's verification |
| Clients of the Kubernetes API that quartier does not build (kubectl, the operators' tools) | Whatever their TLS stack offers; the API server accepts classical | Out of quartier's control; documented for operators |
| Planned: SPIFFE SVIDs (roadmap 09), the OpenBao SSH CA (roadmap 10), OTEL mTLS (roadmaps 11 and 14), signed template publishing (roadmap 13) | Not built | Each roadmap's post-quantum task: hybrid key exchange from the first commit, and the signature algorithm recorded here |

## Tasks

- [x] Verify the controller's TLS: a unit test of the group order, and a handshake with
      the lab API server (2026-12-03)
- [x] The rule, `.claude/rules/post-quantum.md`, linked from `CLAUDE.md`
- [x] A post-quantum task in roadmaps 09, 10, 11, 13 and 14
- [x] ADR: post-quantum cryptography in quartier (the rule, the signature exception, how
      the inventory is kept): [ADR-0014](../../docs/adr/0014-post-quantum-cryptography.md)
- [x] A kind check that the controller's connection to the kind API server negotiates
      `X25519MLKEM768`, so CI proves it against a real server and not only the provider's
      order: the controller logs the group at startup, `make kind-e2e-post-quantum` reads it
- [x] Verify the guest's first-boot downloads (curl, apt) offer a hybrid group; fix or
      record (2026-12-05: both do; the hosts are recorded in the inventory)
- [ ] TLS with a hybrid group on Ignite's three ports (with roadmap 09), closing R-10's
      plaintext half
- [x] Threat model: a harvest-now, decrypt-later section, and an accepted risk per
      classical signature in the inventory (R-12 to R-14)
- [ ] Revisit the inventory on every release; move each line as its tool gains
      post-quantum support

## Dependencies

None to start. Shares the Ignite TLS work with roadmap 09 (workload identity, mTLS) and
ends the download line with roadmap 08 (images). banlieue's links are covered by its own
ADR-0170.

## Risks and open questions

- **The JVM's TLS stack trails.** Ignite's ports may need a JDK newer than the one
  Debian ships, or a TLS-terminating companion, before they can offer ML-KEM.
- **Peers that refuse ML-KEM** keep the classical fallback in every client; a client that
  offered ML-KEM only would lose them. The fallback stays until they upgrade.
- Open: does any compliance regime the platform answers to (roadmap 12) set a date for
  post-quantum signatures?
