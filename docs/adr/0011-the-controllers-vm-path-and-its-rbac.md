<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0011: The controller's VM path, and the RBAC it needs

**Status:** Accepted · **Date:** 2026-11-30

## Context

Roadmap 03 (A3) takes one `AppInstance` to one serving VM through banlieue's
`VirtualMachine` API (ADR-0002). banlieue v0.6.1 takes user-data only by reference, from a
Secret or ConfigMap in the VM's namespace, and its admission policy
`banlieue-virtualmachine-userdata-authorization` refuses any write to a `VirtualMachine`,
banlieue's own controller's included, unless the writer may `get` the object the VM names.
Roadmap 07 (B1) is where banlieue's contract is meant to change; quartier has to work with the
contract as it is.

## Decision

1. **Order of a reconcile:** fetch the `AppTemplate`, refuse a version mismatch, check the
   template, validate the values, render; then server-side apply (field manager
   `quartier-controller`) the Secret `<instance>-userdata`, the Role and RoleBinding
   `<instance>-userdata-reader`, and the `VirtualMachine` `<instance>`, in that order. Every
   object carries a controller owner reference to the instance, so deletion is garbage
   collection and the controller holds no finalizer. The Secret, Role and RoleBinding also carry a plain
   (non-controller) owner reference to the current VM, so garbage collection keeps them until
   the VM is gone: banlieue's removal of its own finalizer is a VM write its admission policy
   refuses once its controller can no longer `get` the Secret.
2. **The reader grant is one Secret wide:** the Role allows `get` on `secrets` with
   `resourceNames: [<instance>-userdata]` only, bound to banlieue's controller
   ServiceAccount (`--banlieue-controller-sa`, default `banlieue-system/banlieue-controller`).
3. **A change is a replacement:** the VM carries the SHA-256 of its user-data in the
   annotation `quartier.io/rendered-digest`. A different digest, class or image deletes the VM
   and creates a new one once the old is gone. Rolling and surge replacement, and the
   readiness gate that keeps the old VM serving, are roadmap 04.
4. **Ready means serving:** `Ready=True` (`Serving`) only after the VM reports an address and
   a TCP connection to the template's first port succeeds from the controller (since
   [ADR-0017](0017-a-readiness-probe-that-speaks-the-workloads-protocol.md), the probe
   the workload's builder names, for Ignite an active cluster over TLS 1.3); then the
   Secret `<instance>-connection` is written. Every other state is `Ready=False` with one of
   `TemplateNotFound`, `TemplateVersionMismatch`, `TemplateInvalid`, `ValuesInvalid`,
   `RenderFailed`, `Provisioning`, `WaitingForAddress`, `ProbeFailing`.
5. **The controller's ClusterRole** reads templates and instances, writes instance status,
   manages `VirtualMachines`, Secrets, Roles and RoleBindings in any namespace, and writes
   Events. It needs no `escalate` or `bind`: it already holds `get` on Secrets, which is all
   the Role it creates grants.

## Consequences

- The controller can read every Secret in the cluster and create Roles anywhere (threat
  model R-6). Roadmap 06 (A6) narrows this, for example to labelled namespaces.
- The user-data Secret sits in the customer's namespace: someone who may write Secrets
  there could change it between the controller's apply and banlieue's read (threat model
  R-9). The controller re-applies it on every reconcile; banlieue does not check the digest.
  Revisit with roadmap 07 (B1) or a controller-owned namespace.
- banlieue inlines the rendered user-data into the provider's machine object, so whoever may
  read those objects in the namespace may read it too. No customer value is secret today;
  a template that needs a secret value waits for roadmap 09 or 10.
- On the lab cluster's bridged network, banlieue's Cloud Hypervisor provider learns a
  guest's address from the host's ARP table, which a bridged guest may never populate, so
  an instance can sit at `WaitingForAddress`. That is banlieue's readable-address item in
  roadmap 07 (B1); quartier reports the state honestly and waits.
- A replacement today means downtime and, for a `Stateless` template, an empty node.
