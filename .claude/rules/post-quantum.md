<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Post-Quantum Cryptography

> All cryptography quartier adds, configures or ships is post-quantum, or hybrid with a
> post-quantum half, wherever the peer and the tool allow it. Where they do not yet, the
> gap is a line in roadmap 18's inventory with what would close it, never silent.
> Maintainer's rule, 2026-12-03, recorded as ADR-0014. banlieue holds the same rule (its
> ADR-0170).

## Key exchange: required now

A recording of today's traffic can be decrypted once a quantum computer exists
("harvest now, decrypt later"), so confidentiality cannot wait.

- **TLS from Rust**: rustls on the `aws-lc-rs` provider only, with the workspace's
  `prefer-post-quantum` feature, so `X25519MLKEM768` is offered first and the classical
  groups only as a fallback for a peer without ML-KEM. Every binary that opens TLS
  installs `rustls::crypto::aws_lc_rs::default_provider()` before any client exists (as
  `crates/quartier-controller/src/main.rs` does, through `tls::install_crypto_provider`)
  and carries a test that the first group is `X25519MLKEM768`
  (`crates/quartier-controller/tests/post_quantum.rs`). A long-running client logs the
  group its server negotiated, as the controller does for the API server
  (`tls::report_api_server_group`, proven in kind by `make kind-e2e-post-quantum`).
- **No crypto library without a post-quantum path.** `ring` and `openssl-sys` are banned
  in `deny.toml`; `cargo deny check` (in `make check`) fails if either returns. A new
  crate or tool that does cryptography is checked for ML-KEM before it is added.
- **TLS 1.3** for anything quartier configures: ML-KEM is negotiated only in 1.3.
- **In the guest**: a TLS client or server a template configures uses a stack that
  offers `X25519MLKEM768` (OpenSSL 3.5 or later does by default), and SSH keeps
  OpenSSH's hybrid default (`mlkem768x25519-sha256`). A template never pins a
  classical-only group or KEX list.
- **Plaintext is not an exemption.** A new network path that carries customer data
  unencrypted is a roadmap 18 item before it merges, with its accepted risk in the
  threat model.

## Signatures and authentication: post-quantum when the tool has it

A forged signature needs a quantum computer at the time of the forgery, so a classical
signature is not retroactively broken. It is allowed only where the tool quartier uses
offers no ML-DSA (FIPS 204), SLH-DSA (FIPS 205) or hybrid option, and each one (Sigstore
and Cosign, Git commit signing, SPIFFE SVIDs, SSH certificates, OpenPGP package
signatures, X.509 CAs) is listed in roadmap 18's inventory with the trigger that would let
it move. Prefer the post-quantum or hybrid option the moment one exists.

## Hashes and symmetric ciphers

SHA-256 or stronger for every digest (quartier uses SHA-256 and SHA-512 today), and
256-bit keys for symmetric encryption quartier chooses. No MD5 or SHA-1, for anything.

## For every change

- A new TLS client or server: a test that the first group offered is `X25519MLKEM768`.
- A new dependency that does cryptography: its post-quantum support, checked first.
- A new key, certificate or signature: its algorithm, and a roadmap 18 inventory line if
  it is classical.
- The threat-model pass (`rules/threat-modeling.md`) records the cryptography each
  boundary uses.
