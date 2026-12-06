<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 09: Workload identity (B3)

**Status: not started.**

## Scope

SPIRE identity for each VM from a one-time bootstrap token, mTLS for companions.

The Ignite template's thin client already serves TLS 1.3 with `X25519MLKEM768` first
(ADR-0016), but from a self-signed certificate made in the guest that no client is given,
so it encrypts without authenticating either side (threat model R-10, narrowed). This
roadmap gives that port a verifiable identity: a certificate from the VM's SVID that a
client can check, and mTLS so the port authenticates its clients.

**Size:** M (3 to 4 weeks, one engineer working focused).

## Exit criteria

> A fresh VM obtains an identity without any secret in user-data

## Tasks

- [ ] SPIFFE ID scheme per tenant, instance and ordinal (ADR)
- [ ] One-time, short-lived bootstrap token minted by the controller per VM, delivered
      outside user-data (user-data is readable by anyone who can read the VM's
      configuration)
- [ ] SPIRE registration entries created and removed with the VM
- [ ] SPIRE agent in the image (roadmap 08); identity obtained at first boot
- [ ] mTLS between companions and their upstreams with the VM's SVID
- [ ] The Ignite thin client's self-signed certificate (ADR-0016) replaced by one a client
      can verify, from the VM's identity, and client authentication on the port (mTLS),
      closing R-10's authentication half (with roadmap 10); same JSSE stack (JDK 27),
      `X25519MLKEM768` kept first
- [ ] Never log the bootstrap token; prove it is single use
- [ ] kind suite with SPIRE; lab hypervisor run, by hand
- [ ] ADR; threat-model pass (new identity, new credential)
- [ ] Post-quantum (`.claude/rules/post-quantum.md`): the companions' mTLS offers
      `X25519MLKEM768` first, tested; the SVIDs' signature algorithm recorded in roadmap
      18's inventory

## Dependencies

Roadmap 03 (VMs exist) and roadmap 08 (the agent baked into the image). Used by roadmap
05 and roadmap 14 (companion mTLS), roadmap 11 (tenant attributes stamped from the
credential) and roadmap 15 (the Ignite thin client's server and client authentication).

## Risks and open questions

- How the bootstrap token reaches the VM without user-data is the design question of
  this roadmap; mediatore's SPIRE work (x509pop and TPM attestation on banlieue VMs) is
  prior art to reuse rather than repeat.
- **Controller compromise**: it mints bootstrap tokens. Mitigation: tokens bound to one
  VM and one SPIFFE ID, short TTL, least privilege on the SPIRE API.
