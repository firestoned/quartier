<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0014: Post-quantum cryptography

**Status:** Accepted · **Date:** 2026-12-05

## Context

Traffic recorded today can be decrypted once a large enough quantum computer exists
("harvest now, decrypt later"). The key exchange is what such a recording depends on, so
confidentiality cannot wait for that computer. A forged signature, by contrast, needs the
quantum computer at the moment of the forgery: a classical signature made today is not
broken retroactively.

The rule (`.claude/rules/post-quantum.md`, 2026-12-03) and roadmap 18 already apply this
split, and banlieue holds the same rule (its ADR-0170). The rule was never recorded as a
decision. Nothing proved, against a real server, that the controller negotiates a hybrid
group; only a unit test of the provider's order did. And nothing had checked what the
guest's first-boot downloads offer.

Measured on 2026-12-05:

- The controller: rustls 0.23 on `aws-lc-rs` with `prefer-post-quantum` offers
  `X25519MLKEM768` first (`crates/quartier-controller/tests/post_quantum.rs`). The lab
  cluster's API server negotiates it (2026-12-03), as does the API server of the pinned
  kind node image, Kubernetes 1.36. Go has offered the group by default since 1.24.
- The guest (Debian 13): `curl` 8.14 and apt 3.0 both do TLS through OpenSSL 3.5, which
  offers `X25519MLKEM768` first by default. Against a server that accepts only that
  group, each completed a TLS 1.3 handshake. `deb.debian.org` negotiates it.
  `archive.apache.org`, where the Ignite template's distribution lives, refuses it, so
  that download falls back to a classical group. Debian 13's default apt sources are
  plain `http`, with integrity from the archive's OpenPGP signatures.

## Decision

1. **Every key exchange quartier configures offers a hybrid post-quantum group first.**
   This covers the controller, the CLI and anything a template configures in the guest.
   `X25519MLKEM768` comes first, with classical groups kept only as the fallback for a
   peer without ML-KEM. TLS 1.3 throughout, since ML-KEM is negotiated only there. In
   Rust, that means rustls on `aws-lc-rs` with `prefer-post-quantum`, installed
   process-wide before any client exists. `ring` and `openssl-sys` stay banned in
   `deny.toml`. A template never pins a classical-only group or KEX list, and SSH keeps
   OpenSSH's hybrid default.
2. **The controller reports the group it negotiated.** At startup, after building its
   client, the controller completes one TLS handshake with the API server, using the same
   configuration that client uses (`crates/quartier-controller/src/tls.rs`). It logs
   `tls_group`: at `info` when the group is post-quantum, at `warn` when it is classical
   or the check failed. It does not refuse to run against a classical API server. That
   server's key exchange belongs to its operator, and refusing would trade the cluster's
   availability for a protection quartier cannot provide on its own. The warning makes
   the downgrade visible instead.
3. **The negotiation is proven against a real server.** `make kind-e2e-post-quantum`
   reads the controller's startup line in kind and fails unless it reports
   `X25519MLKEM768`. It is part of `make kind-e2e`, which CI runs on every change. A
   change that loses the hybrid group fails there even if the provider's order still
   looks right.
4. **A peer decides what it accepts.** quartier offers the hybrid group first. A host
   that answers only classically (an artifact host, a mirror) is recorded in roadmap 18's
   inventory, together with what that download carries. A public file pinned by SHA-512
   carries no confidentiality and keeps its integrity under quantum search. A path that
   carries customer data in plaintext, or with only a classical key exchange, is a
   roadmap 18 item before it merges, with its accepted risk in the threat model.
5. **Signatures may stay classical only where the tool has no post-quantum option**
   (ML-DSA, SLH-DSA or a hybrid). Each one is a line in roadmap 18's inventory with the
   trigger that would let it move, and an accepted risk in the threat model.
6. **Digests and ciphers.** SHA-256 or stronger for every digest, 256-bit keys for any
   symmetric encryption quartier chooses, and never MD5 or SHA-1.
7. **The inventory is revisited for every release.** A line moves as soon as its tool
   gains post-quantum support. Each roadmap that adds cryptography (09, 10, 11, 13, 14)
   carries its own post-quantum task.

## Consequences

- An operator can find out from one log line whether the controller's API traffic is
  protected against later decryption. A classical API server produces a warning on every
  start rather than a refusal.
- The controller opens one extra TLS connection at startup. When it cannot (a proxy in
  between, for example), it logs a warning and carries on: the check informs and never
  gates reconciliation.
- The kind tier depends on the pinned node image's API server offering ML-KEM. A node
  image built with an older Go, or with `--tls-curve-preferences` set without the hybrid
  group, fails the suite. That is the signal to read the image's release notes before
  bumping the pin.
- Ignite's own ports stay plaintext (threat model R-10) until roadmap 09's mTLS. The JDK
  that Debian 13 ships has no ML-KEM in its TLS stack, so those ports will need a newer
  JDK or a TLS-terminating companion on OpenSSL 3.5. Superseded in part by
  [ADR-0016](0016-tls-with-a-post-quantum-key-exchange-on-ignites-thin-client-port.md):
  the thin client port serves TLS 1.3 with `X25519MLKEM768` first on the Temurin JRE 27,
  and discovery and communication stay on loopback.
- Classical signatures (Debian's archive, Sigstore, Git commit signing) are accepted
  risks with dates of their own. None of them protects confidentiality, so none of them
  is exposed to recorded traffic.
