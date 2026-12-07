<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Design

How quartier is built, part by part. The other sections answer different questions:

| Section | Answers |
| --- | --- |
| [ADRs](../adr/0001-record-architecture-decisions.md) | *Why* a decision was taken, and what was rejected |
| [Guides](../guides/getting-started.md) | *How* to deploy, use and test it |
| [Architecture](../architecture/diagrams/system.md) | *What* the components and flows are, as a model (CALM) |
| [Threat model](../security/threat-model.md) | *What can go wrong* at each trust boundary, and what stops it |
| **Design** (this section) | *How the code is organised*: what each part owns, how an instance moves through it, and the rules it keeps |

Where something is planned and not built, the page says so and names the roadmap.

## The workspace

The security core lives in pure crates with no I/O, so it can be fuzzed and tested without a
cluster ([ADR-0008](../adr/0008-security-core-in-pure-crates.md)). The controller is a thin
shell around them.

| Crate | Responsibility | Pure | Roadmap |
| --- | --- | --- | --- |
| `quartier-api` | `AppTemplate` and `AppInstance` types (kube derive, schemars), CRD generation (`make crds`), no logic | yes | 00 |
| `quartier-schema` | Parameter types, bounds, patterns, locked values; `check_template`, `validate` (which alone builds a `Validated`) and `Schema` (a parameter list compiled once); `admission_policy`, which generates a `ValidatingAdmissionPolicy` and its binding in CEL from a template | yes, `forbid(unsafe_code)` | 01 |
| `quartier-render` | Closed primitives (file, directory, user, unit, artifact, package; [ADR-0010](../adr/0010-closed-primitives-and-settings-file-refusals.md)), the Ignite workload builder (its thin client on TLS 1.3 with a post-quantum key exchange, [ADR-0016](../adr/0016-tls-with-a-post-quantum-key-exchange-on-ignites-thin-client-port.md)), cloud-config and Spring XML from typed data, claims and conflict checks, the settings ingest ([ADR-0015](../adr/0015-settings-file-ingest.md)) | yes, `forbid(unsafe_code)` | 02 |
| `quartier-banlieue` | The typed client for banlieue's `VirtualMachine` API on the pinned `banlieue-api`; the only crate that knows banlieue's types ([ADR-0002](../adr/0002-separate-project-one-way-client-of-banlieue.md)). Its `banlieue-crds` binary renders banlieue's CRD for the kind tier | no | 03 |
| `quartier-controller` | The reconciler on the kube-rs runtime: fetch, validate, render, create, probe, status (`lib.rs`); every decision a pure function (`decide.rs`); the Secrets, Role and RoleBinding it writes (`objects.rs`); later lifecycle and rolling replacement | no | 00, 03, 04 |
| `quartier-cli` | The `quartier` binary for template authors: `template lint` and `template render --dry-run` over files; `template publish` refuses until roadmap 13 | no | 13 |
| `quartier-testkit` | The injection corpus (golden snapshots live beside the renderer, in `crates/quartier-render/src/snapshots/`); a dev-dependency only, never in a shipped binary | yes | 01, 02 |

The dependency graph points one way: the controller and the CLI depend on `quartier-render`, which
depends on `quartier-schema`, which depends on `quartier-api`. Only the controller depends on
`quartier-banlieue`. The CLI and the controller share the same validator and renderer, so what
`quartier template render --dry-run` prints is what the controller would put in the Secret.

## From AppInstance to serving VM

```mermaid
flowchart LR
  inst["AppInstance<br/>(customer namespace)"] --> fetch["fetch AppTemplate<br/>name + version"]
  fetch --> val["quartier-schema<br/>validate"]
  val --> ren["quartier-render<br/>render"]
  ren --> sec["Secret<br/>instance-userdata"]
  sec --> rbac["Role + RoleBinding<br/>instance-userdata-reader"]
  rbac --> vm["banlieue<br/>VirtualMachine"]
  sec -.->|"userData secretRef"| vm
  vm --> addr["address<br/>from VM status"]
  addr --> probe["probe<br/>first service port"]
  probe --> ready["Ready=True<br/>+ connection Secret"]
```

1. **Fetch.** The controller reads the `AppTemplate` named by `spec.templateRef.name` and checks
   that its `spec.version` equals `spec.templateRef.version` exactly. An instance never floats to
   a newer template version; an upgrade is an edit to the instance, and a replacement.
2. **Validate.** `quartier-schema` checks the template's own parameter list, then the instance's
   `values` against it, together with any values the settings ingest read from the file the
   instance names in `spec.settingsFrom` (a key of a ConfigMap labelled
   `quartier.io/settings: "true"`, [ADR-0015](../adr/0015-settings-file-ingest.md)): unknown keys refused, types, bounds, patterns, lengths, list sizes,
   required parameters present, locked parameters equal to their default. Defaults fill what the
   instance did not set. The result is a `Validated`, which only the validator can build.
3. **Render.** `quartier-render` builds the cloud-config for the template's workload kind from the
   `Validated` values and a context of names the controller owns (namespace, name, hostname), and
   returns the user-data and the service ports. No customer value is interpolated into a string
   ([ADR-0004](../adr/0004-no-string-template-engine.md)).
4. **Create.** If a `VirtualMachine` for the instance exists and was built from other
   user-data (its `quartier.io/rendered-digest` annotation), another class or another image, the
   controller deletes it and waits until it is gone: a plain delete-then-create, so the old VM
   stops serving before the new one boots (rolling and surge replacement are roadmap 04). It
   then server-side applies, in order: the Secret `<instance>-userdata` holding the user-data
   under the key `userdata`; a Role and RoleBinding `<instance>-userdata-reader` that let
   banlieue's controller ServiceAccount `get` that one Secret, which banlieue's admission policy
   requires before it accepts a VM referencing it; and the banlieue `VirtualMachine`
   `<instance>` from the template's `machine.className` and `machine.imageName`, with its
   user-data taken from the Secret and the digest as its annotation. Every object carries a
   controller owner reference to the `AppInstance`, so deletion cascades. The user-data Secret, Role and
   RoleBinding also carry a plain owner reference to the VM, so they outlive it while banlieue
   removes its finalizer, a VM write its admission policy allows only while banlieue can read
   the Secret. The status records
   the VM's name and the SHA-256 of the rendered user-data.
5. **Probe.** Once banlieue reports the VM `Ready` with an address, the controller probes the
   first service port from its own pod, the way the workload's builder names
   ([ADR-0017](../adr/0017-a-readiness-probe-that-speaks-the-workloads-protocol.md)), within 5 seconds, and tries again every 15 seconds until it
   passes. For Ignite (the thin client port 10800) that is a TLS 1.3 handshake offering only
   `X25519MLKEM768`, a thin-client handshake, and a request that only an active cluster
   answers; a workload whose protocol the controller does not speak gets a TCP connect.
6. **Ready.** The controller writes the Secret `<instance>-connection` in the instance's
   namespace (`host`, `port`, and one key per named port, for Ignite `thin-client`) and the
   instance reports `Ready=True`, `Serving`, with its address.

Every reconcile runs all six steps again: nothing from a previous render is trusted, and the
user-data Secret is re-applied each time. A changed digest, class or image replaces the VM;
from roadmap 04 so does the VM reaching its maximum age
([ADR-0005](../adr/0005-cattle-vms-rebuilt-at-least-weekly.md)).

banlieue's controller ServiceAccount is a flag: `--banlieue-controller-sa` (environment
`QUARTIER_BANLIEUE_CONTROLLER_SA`), `namespace/name`, default
`banlieue-system/banlieue-controller` (`crates/quartier-controller/src/main.rs`).

## Status and conditions

`Ready` is the condition every consumer reads. Its reason says where the instance stopped. A
message names the parameter or the step, never a customer value.

| Reason | `Ready` | Meaning |
| --- | --- | --- |
| `TemplateNotFound` | `False` | No `AppTemplate` has the referenced name |
| `TemplateVersionMismatch` | `False` | The template exists, but its `spec.version` is not the one the instance pins |
| `TemplateInvalid` | `False` | The template's own parameter list fails `check_template`: a platform bug, not the customer's |
| `SettingsNotFound` | `False` | The instance names a settings file in `spec.settingsFrom`, but there is no ConfigMap of that name in its namespace, it has no such key, or it lacks the label `quartier.io/settings: "true"` ([ADR-0015](../adr/0015-settings-file-ingest.md)) |
| `SettingsInvalid` | `False` | The settings ingest refused the file (the message names the place in it and the rule, never a value), or a parameter is set both in the file and in `spec.values` |
| `ValuesInvalid` | `False` | The instance's values fail validation; the message names the parameter and the rule |
| `RenderFailed` | `False` | The renderer refused (a claim conflict, a workload builder error) |
| `Provisioning` | `False` | The Secret and `VirtualMachine` exist; banlieue is creating or booting the VM |
| `WaitingForAddress` | `False` | The VM runs but banlieue has not reported an address yet |
| `ProbeFailing` | `False` | The VM has an address but the application does not answer its probe yet (first-boot install takes minutes, [ADR-0009](../adr/0009-interim-first-boot-install.md)) |
| `Serving` | `True` | The application answers; the address and connection Secret are current |

The reasons are constants in `crates/quartier-controller/src/decide.rs`. A replacement under way
reports `Provisioning` with a message naming the VM being replaced. The controller emits an
Event on the `AppInstance` each time the `Ready` reason changes (a Warning for a refusal or
`ProbeFailing`), and writes status only when it differs from what the instance carries, so a
second pass over the same observations changes nothing. A refusal is looked at again when the
instance or its template changes, or every 5 minutes; an instance on its way to `Serving` every
15 seconds.

The rest of the status (`crates/quartier-api/src/instance.rs`):

| Field | Meaning |
| --- | --- |
| `observedGeneration` | The `metadata.generation` the status was computed from |
| `virtualMachine` | The name of the banlieue `VirtualMachine` serving the instance |
| `address` | The address clients connect to, once the VM reports one |
| `connectionSecret` | The Secret in the instance's namespace with connection details |
| `renderedDigest` | SHA-256 of the user-data the current VM was built from |
| `conditions` | Kubernetes conditions, `Ready` first |

## Rules every part keeps

- **Fail closed.** A capability that is not built refuses, never passes, and an instance is
  never `Ready` before its first port passes its probe. `quartier template publish` exits non-zero, and
  `render` refuses to run without `--dry-run` (`crates/quartier-cli/src/lib.rs`).
- **The instance is data.** No field of an `AppInstance` reaches the VM except through a typed,
  validated parameter slot ([ADR-0003](../adr/0003-trusted-template-untrusted-instance-closed-vocabulary.md)).
- **Never echo a refused value.** Errors and conditions name the parameter and the rule.
- **No string templates.** Every output format is a typed structure and a serializer.
- **The controller asks for what it uses.** Its RBAC grows with each roadmap and no further
  (`deploy/base/rbac.yaml`). Today that includes Secrets, Roles and RoleBindings in every
  namespace, because instances live wherever customers create them; roadmap 06 narrows it
  ([threat model](../security/threat-model.md)).
- **One decision, one record.** A change to a trust boundary, a CRD, the template vocabulary or
  an output format starts with an ADR, then the CALM model, then a failing test, then the code,
  then these pages and the threat model.
