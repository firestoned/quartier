<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 18: Post-quantum cryptography (D0)

**Status: done.** The exit criteria are met (2026-12-06): every key exchange quartier
configures offers `X25519MLKEM768` first, proven by tests (the controller's link to the
Kubernetes API in CI, the Ignite thin client's TLS by `make ignite-tls-check`); no
customer-data path is plaintext (Ignite's thin client serves TLS 1.3 only since template
`2.17.0-2`, its other two ports never leave the VM); and every classical signature is in the
inventory below with what would let it move. The decisions are
[ADR-0014](../../docs/adr/0014-post-quantum-cryptography.md) and
[ADR-0016](../../docs/adr/0016-tls-with-a-post-quantum-key-exchange-on-ignites-thin-client-port.md);
the rule is `.claude/rules/post-quantum.md`. What stays open is the inventory itself, kept as a
standing practice: signatures wait on upstream tools, and server and client authentication on
Ignite's port wait on roadmaps 09 and 10.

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

## Verified 2026-12-06

- **Ignite's thin client is post-quantum.** The template (`2.17.0-2`) runs on the Temurin
  JRE 27.0.1.1, a template artifact pinned by SHA-512 and unpacked to `/opt/ignite/jre`;
  Debian 13's OpenJDK 21 and 25 have no ML-KEM in JSSE, JDK 27 does (JEP 527). The thin
  client port (10800) accepts TLS 1.3 only, with `-Djdk.tls.namedGroups` set by the builder
  to `X25519MLKEM768` first (`crates/quartier-render/src/ignite.rs`). Ignite 2.17.0 on that
  JRE negotiated `X25519MLKEM768` with an OpenSSL 3.5 client, both with OpenSSL's default
  groups and with `-groups X25519MLKEM768`, and still accepted a client offering only X25519,
  the classical fallback ADR-0014 decision 1 allows. The builder refuses a `java` artifact
  older than JRE 27, so the port cannot come up without ML-KEM.
- **Proven at runtime.** `make ignite-tls-check` (`dev/ignite/tls-check.sh`, by hand) boots
  the rendered user-data with cloud-init and systemd and asserts the negotiated group, that a
  plaintext client and TLS 1.2 are refused, and that `ignite-activate` reaches `ACTIVE`
  through `control.sh` over TLS.
- **On the lab hypervisor**, by hand: the `2.17.0-2` instance reached `Serving` 1m44s after
  it was applied. From a pod in the lab cluster, OpenSSL 3.5 negotiated `X25519MLKEM768`
  (forced and by default) and was refused TLS 1.2, and a Python thin client over TLS 1.3
  wrote and read a key while a plaintext one was refused. The controller there logged
  `tls_group` `X25519MLKEM768` against the lab cluster's API server.
- **The certificate.** A first-boot oneshot, `ignite-tls`, makes an EC P-256 key and a
  self-signed `SHA256withECDSA` certificate with `keytool` into a PKCS12 keystore at
  `/var/lib/ignite/tls/node.p12` (directory `0700`, owned by `ignite`); the key never leaves
  the VM and nothing secret is in user-data. JSSE in JDK 27 has no ML-DSA TLS signature
  scheme, so the signature is classical; it authenticates nothing today (no client is told
  about the certificate), so nothing depends on it. Server and client authentication stay in
  threat model R-10, narrowed, until roadmaps 09 and 10.
- **Discovery (47500) and communication (47100) bind `127.0.0.1`**, so for the single-node
  template no customer data crosses them off the VM. Roadmap 16 must give them TLS before
  either leaves the VM.
- **The Temurin download host** (`github.com`, which redirects to
  `release-assets.githubusercontent.com`) negotiates `X25519MLKEM768` with the guest's curl.
  Corrected 2026-12-07: only the file host does; `github.com` itself answers `X25519` (see
  the revisit below).
- **Settings cannot turn TLS off.** The settings ingest (ADR-0015) refuses `sslEnabled`,
  `useIgniteSslContextFactory`, `sslContextFactory` and `sslClientAuth` as "set by the
  template" (`crates/quartier-render/src/ingest.rs`).

## Inventory: not post-quantum yet

| Where | Today | What would close it |
| --- | --- | --- |
| Ignite's discovery (47500) and communication (47100) ports | Plaintext, but bound to `127.0.0.1`: in the single-node template their traffic never leaves the VM. The thin client port (10800) is no longer here: TLS 1.3 with `X25519MLKEM768` first since `2.17.0-2` (ADR-0016) | Roadmap 16, before either port leaves the VM: TLS on both, on the same JSSE (JDK 27) stack, hybrid group first; with roadmap 09's mTLS |
| The Temurin JRE download (Adoptium's GitHub releases) | The file host (`release-assets.githubusercontent.com`) negotiates `X25519MLKEM768`; the redirect from `github.com` is classical (`X25519`) and carries only the public URL. The tarball is pinned by SHA-512 in the template. Adoptium's own signatures on it are classical and quartier does not check them (the template's digest is the check) | Roadmap 08's images, which download nothing at boot; Adoptium signing with ML-DSA, if quartier ever verifies the publisher's signature |
| The Ignite thin client's self-signed certificate (`ignite-tls`, ADR-0016) | Classical: EC P-256, `SHA256withECDSA`. It authenticates nothing today: no client is given it to verify (R-10) | JSSE gaining ML-DSA TLS signature schemes; roadmap 09 replaces it with a verifiable identity, whose algorithm is recorded here |
| The Ignite distribution from `archive.apache.org` | The client offers `X25519MLKEM768` first; the host answers only classically. The file is public and pinned by SHA-512, so nothing confidential crosses and its integrity holds under quantum search | The host gaining ML-KEM, or roadmap 08's images, which download nothing at boot |
| Debian packages at first boot (apt) | Plain `http` from Debian 13's default sources (apt's https offers `X25519MLKEM768` first, and `deb.debian.org` accepts it). Packages are public; integrity is the archive's OpenPGP signature (next line). The JVM no longer comes from Debian (the `openjdk` package is not installed since `2.17.0-2`); apt installs only `unzip`, `curl` and `ca-certificates` for the Ignite template | Roadmap 08's images; https sources only if a template ever installs from a private repository |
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
- [x] TLS with a hybrid group on Ignite's three ports, closing R-10's plaintext half
      (2026-12-06, ADR-0016): the thin client serves TLS 1.3 only, `X25519MLKEM768` first, on
      the Temurin JRE 27; discovery and communication stay on loopback, where no customer
      data leaves the VM, until roadmap 16 gives them TLS. Authentication stays with roadmap 09
- [x] Threat model: a harvest-now, decrypt-later section, and an accepted risk per
      classical signature in the inventory (R-12 to R-14)

Standing practice, not an open task: revisit the inventory on every release (and on every
JRE or Ignite bump of the template), and move each line as its tool gains post-quantum
support.

### Revisited 2026-12-07, for v0.1.0

Each host was asked from an OpenSSL 3.5 client with `-groups X25519MLKEM768` alone, then
with its default groups:

- `deb.debian.org`, `release-assets.githubusercontent.com` and `dlcdn.apache.org`:
  `X25519MLKEM768`.
- `archive.apache.org`: classical only (`X25519`), as before.
- `github.com`: classical only (`X25519`) on every address tried. The 2026-12-06 note above
  credited it with `X25519MLKEM768`; only the host it redirects to has it. The redirect
  request carries the public release URL and nothing else, and the tarball is pinned by
  SHA-512, so nothing confidential crosses classically. The inventory row now says so.
- Sigstore (R-13): Fulcio and Rekor can restrict their signing algorithms and ML-DSA has
  been prototyped, but Cosign's keyless signatures and Fulcio's certificates are still
  ECDSA. No move.
- Git commit signing (R-14): post-quantum OpenPGP is standardized, GitHub does not verify it.
  No move.
- Debian's archive signatures (R-12): still classical OpenPGP. No move.
- JSSE (the Ignite certificate, R-15): JDK 27 has no ML-DSA TLS signature scheme. No move.

No line leaves the inventory at v0.1.0.

## Dependencies

None to start. Roadmap 09 (workload identity, mTLS) gives the thin client's TLS a
verifiable identity, roadmap 16 must add TLS to discovery and communication before they
leave the VM, and roadmap 08 (images) ends the download lines. banlieue's links are covered
by its own ADR-0170.

## Risks and open questions

- **The JVM's TLS stack trailed; resolved by JDK 27** (ADR-0016). Debian 13's OpenJDK has no
  ML-KEM, so the template carries the Temurin JRE 27 itself, outside Debian's security
  updates: a JRE bump is a new template version. **Ignite 2.17 is not certified upstream on
  JDK 27**; it is proven only by the spike, `make ignite-tls-check` and the lab run, which
  every JRE or Ignite bump repeats.
- **Peers that refuse ML-KEM** keep the classical fallback in every client; a client that
  offered ML-KEM only would lose them. The fallback stays until they upgrade.
- Open: does any compliance regime the platform answers to (roadmap 12) set a date for
  post-quantum signatures?
