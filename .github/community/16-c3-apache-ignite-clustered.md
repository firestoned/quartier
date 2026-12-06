<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 16: Apache Ignite, clustered (C3)

**Status: not started.**

## Scope

Ordinal identity bound to a stable consistentId, peer discovery computed by the
controller, disruption budget tied to backup count, rebalance wait.

**Size:** L (6 weeks or more, one engineer working focused).

## Exit criteria

> A three node cluster rebuilds one node at a time with no data loss and no client outage beyond the budget

## Tasks

- [ ] Ordinal identity bound to a stable Ignite consistentId, carried across rebuilds
      with the ordinal's data disk
- [ ] Peer discovery (static IP finder) computed by the controller from the ordinals'
      addresses, rendered as typed XML
- [ ] Disruption budget tied to the cache backup count: never more ordinals down than
      backups allow
- [ ] Rebalance wait: the next ordinal is replaced only after the cluster reports
      rebalance complete
- [ ] Baseline topology handling across a rebuild
- [ ] TLS on discovery (47500) and communication (47100) before either leaves the VM:
      the single-node template binds both to `127.0.0.1` (ADR-0016), so a cluster is the
      first time node-to-node traffic crosses the network. Same JSSE stack as the thin
      client (the Temurin JRE 27), TLS 1.3 with `X25519MLKEM768` first, tested; mutual
      authentication between nodes from roadmap 09's identities; an ADR, and roadmap 18's
      inventory updated (`.claude/rules/post-quantum.md`)
- [ ] Lab hypervisor run: a three node cluster rebuilt one node at a time under client
      load, by hand, result in the PR

## Dependencies

Roadmap 15 (the single node), roadmap 04 (ordinal replicas, rolling replace, readiness
gating), roadmap 07 (retained disks) and roadmap 09 (node identities for inter-node
mTLS). The end of the critical path 07 → 03 → 04 → 16:
a slip in any of them delays the first stateful customer.

## Risks and open questions

- **Ignite rebuild causes data loss or rebalance storms**: the first stateful template
  fails its core promise. Mitigation: stable consistentId per ordinal, one node at a
  time, disruption budget, snapshot before version upgrades.
- Plaintext between nodes is not an option: a cluster whose discovery or communication
  ports leave the VM without TLS breaks roadmap 18's exit criteria (no customer-data path is
  plaintext).
