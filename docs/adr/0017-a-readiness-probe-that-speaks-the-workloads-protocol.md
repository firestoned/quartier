<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0017: A readiness probe that speaks the workload's protocol

**Status:** Accepted · **Date:** 2026-12-07

## Context

ADR-0011 decision 4 says `Ready=True` means serving, and proves it with a TCP connection
from the controller to the workload's first port. For Apache Ignite that proves less than
it says:

- The JVM opens the thin-client port before the node can answer a request. With
  persistence on, the cluster starts inactive until `ignite-activate` activates it, and
  an inactive cluster refuses every cache operation. A TCP connect succeeds on a node
  that cannot serve.
- Since ADR-0016 the port is TLS 1.3 only, with `X25519MLKEM768` first. A TCP connect
  proves nothing about TLS: a node whose JRE fell back to classical groups, or a port
  that came up in plaintext, would still be `Serving`.

Roadmap 15 lists "a health probe that gates `Ready` (the node serves, not merely boots)"
as open. Roadmap 18 asks that each new TLS client offers `X25519MLKEM768` first, with a test.

Checked on 2026-12-07 against Ignite 2.17.0 on the Temurin JRE 27 (`make ignite-tls-check`'s
container, then the lab hypervisor): a thin-client handshake at protocol version 1.0.0
succeeds whether or not the cluster is active, and `OP_CACHE_GET_NAMES` (1050) answers
status 0 on an active cluster and an error status on an inactive one.

## Decision

1. **The probe is named by the workload's builder, from a closed set.** `ServicePort`
   (`quartier-render`) carries a `Probe`: `Tcp` (a connection opens, ADR-0011's probe) or
   `IgniteThinClient`. Each is code in the controller (`crates/quartier-controller/src/probe.rs`);
   neither a template author nor a customer can name one or change what it sends. The
   Ignite builder names `IgniteThinClient` for the thin-client port.
2. **`IgniteThinClient` proves the node serves, over the cryptography customers get.** It
   completes a TLS 1.3 handshake that offers only `X25519MLKEM768` (rustls on `aws-lc-rs`,
   no other group, TLS 1.2 not compiled in), sends the thin-client handshake (version
   1.0.0, client code 2) and `OP_CACHE_GET_NAMES`, and passes only when the handshake
   succeeds and the request answers status 0. A node that negotiates only a classical
   group, or speaks plaintext, never becomes `Ready`.
3. **It does not verify the node's certificate.** The node made it at first boot and no
   one can vouch for it until roadmap 09 (ADR-0016 decision 4). The probe still checks the
   handshake's signature against the certificate's key. An active attacker between the
   controller and the VM could therefore answer the probe and make an instance `Ready`
   early. It could not read anything: the probe sends no customer data and no credential.
4. **The guest is untrusted.** Every read is bounded (a message of 1 to 64 KiB, one
   deadline of 5 seconds for the whole probe), nothing the guest sends is logged or
   written to status, and a failure is one of six fixed reasons in the `ProbeFailing`
   message: no connection, no TLS 1.3 handshake with `X25519MLKEM768`, handshake refused,
   answers but not serving, not the protocol, no answer in time.
5. **The reasons are unchanged.** `ProbeFailing` until the probe passes, then `Serving`.
   The probe runs on every reconcile, as before.

## Consequences

- An Ignite instance is `Ready` only once its cluster is active and its port negotiates
  `X25519MLKEM768`. On the lab hypervisor (2026-12-07) that held a fresh instance at
  `ProbeFailing` for the 17 seconds between the port opening and `ignite-activate`, where
  the TCP probe would have reported `Serving`.
- Every Ignite instance's readiness is now also a post-quantum check of its port, on every
  reconcile, by a client that offers nothing else.
- The controller opens a second TLS client (the first is to the Kubernetes API, ADR-0014).
  It is pinned by a test to `X25519MLKEM768` alone.
- A builder for a new workload must name a probe; `Tcp` stays for a workload whose
  protocol the controller does not speak yet. A new probe kind is a new ADR: it is code
  that talks to an untrusted guest.
- Mutual TLS, and verifying the node's certificate, wait for roadmap 09.
