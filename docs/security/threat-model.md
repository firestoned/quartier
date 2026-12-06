<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Threat Model

**Status:** living document, never finished: it is walked in full after every implemented decision.  
**Created:** 2026-11-30  
**Last full pass:** 2026-12-05, against [ADR-0001](../adr/0001-record-architecture-decisions.md) to [ADR-0015](../adr/0015-settings-file-ingest.md)  
**Scope:** what is built, and the planned controls the ADRs commit to, each marked *planned* with its roadmap. A control is cited by file only when that file implements it today.  
**History:** the record of each pass (what changed, what was proven) is in this file's git history.

## 1. What quartier is, in security terms

quartier turns customer data into cloud-init user-data, and cloud-init runs user-data as root on a
VM's first boot. Whoever controls what quartier renders controls root on the VM, and from there
whatever the VM can reach. The whole design exists to keep that power with the platform team:

1. **The template is the code.** An `AppTemplate` is cluster-scoped and platform-authored; its
   workload builder in `quartier-render` decides every command, file and unit on the VM.
2. **The instance is data.** An `AppInstance` sets values for the template's typed parameters
   and nothing else ([ADR-0003](../adr/0003-trusted-template-untrusted-instance-closed-vocabulary.md)).
3. **Output is serialized, never assembled.** No customer value is spliced into text
   ([ADR-0004](../adr/0004-no-string-template-engine.md)).
4. **VMs do not live long.** Each is replaced at least weekly and nobody holds root on it
   ([ADR-0005](../adr/0005-cattle-vms-rebuilt-at-least-weekly.md),
   [ADR-0006](../adr/0006-locked-down-access-recovery-is-a-rebuild.md)).

As of this pass the whole path to a VM is built: the validator (roadmap 01) and the renderer
(roadmap 02) are implemented for the first template, Apache Ignite on one node (roadmap 15), and
the controller (roadmap 03) validates, renders, writes the user-data Secret and creates a
banlieue `VirtualMachine`, then probes it and reports `Ready`. kind proves the path up to the
`VirtualMachine` object, and the whole path has run end to end on a lab hypervisor. Every
value is checked twice: by the template's CEL admission policy, installed with it
([ADR-0012](../adr/0012-admission-policy-installed-with-its-template.md)) and bounded so it
never runs out of the API server's CEL budget on a valid instance
([ADR-0013](../adr/0013-the-parameter-vocabulary-and-its-cost-bound.md)), and by the validator in
the controller. A customer may also bring a settings file in Ignite's own Spring XML; it is
parsed against a closed grammar into values for the same parameters and never reaches the VM
([ADR-0015](../adr/0015-settings-file-ingest.md)). Two controls the ADRs commit to are not in place yet and are the largest gaps:
the controller's RBAC is cluster-wide on Secrets, Roles and RoleBindings until the roadmap 06
split (TB-2, R-6), and the user-data Secret lives in the customer's namespace (TB-2, R-9).

Traffic is also assumed to be recorded today for decryption by a future quantum computer.
Every key exchange quartier configures offers the hybrid `X25519MLKEM768` first, the controller
logs the group the API server chose, and CI proves it against a real API server
([ADR-0014](../adr/0014-post-quantum-cryptography.md)). What is not post-quantum is listed in
section 6's cryptography table: Ignite's own ports carry no TLS at all (R-10), and every
signature in the supply chain is classical (R-12 to R-14).

## 2. Components

| Component | Code / manifest | Runs where | Privilege |
| --- | --- | --- | --- |
| Controller | `crates/quartier-controller`, `deploy/base/deployment.yaml` | a pod in `quartier-system` (Pod Security `restricted`, `deploy/base/namespace.yaml`) | A ClusterRole (`deploy/base/rbac.yaml`): read `apptemplates` and `appinstances`, write `appinstances/status` and `appinstances/finalizers` (for `blockOwnerDeletion` only); get, list, watch, create, patch and delete on banlieue `virtualmachines`, on Secrets and on Roles and RoleBindings in every namespace; get, list and watch (never write) on `validatingadmissionpolicies` and their bindings ([ADR-0012](../adr/0012-admission-policy-installed-with-its-template.md)) and on ConfigMaps, its watch filtered to `quartier.io/settings=true` ([ADR-0015](../adr/0015-settings-file-ingest.md)); create Events. Opens TCP connections to VM addresses for the readiness probe |
| Validator | `crates/quartier-schema` | inside the controller and the CLI | None: pure, no I/O. Also generates each template's admission policy, its digest and its worst-case CEL cost (`admission.rs`) |
| Renderer | `crates/quartier-render` | inside the controller and the CLI | None: pure, no I/O. Also the settings ingest (`ingest.rs`): a customer's settings file into parameter values |
| banlieue client | `crates/quartier-banlieue` | inside the controller | The controller's ServiceAccount |
| CLI | `crates/quartier-cli` | a template author's or customer's machine, CI | None beyond reading local files; never contacts a cluster. `quartier template policy` prints a template's admission policy; `quartier instance from-settings` turns a settings file into an `AppInstance` with plain values |
| Admission policy | `quartier-template-<template>`, a `ValidatingAdmissionPolicy` and binding per template, generated (`quartier template policy`, `examples/*/admission-policy.yaml`) and applied with the template | the Kubernetes API server | Refuses an `AppInstance` create or update whose values break the template's parameters; `failurePolicy: Fail`, `Deny` |
| CRDs | `deploy/base/crds/`, generated from `crates/quartier-api` | the Kubernetes API | `AppTemplate` cluster-scoped, `AppInstance` namespaced |
| banlieue | its own repository | the cluster and its hypervisors | Creates and boots VMs with the user-data it is given; its controller reads each user-data Secret through a per-instance Role quartier writes, which banlieue's admission policy requires |
| The VM | banlieue's `VirtualMachine` | a hypervisor | Runs the rendered user-data as root at first boot |
| OpenBao SSH CA | planned (roadmap 10) | beside the cluster | Signs short-lived SSH certificates |
| SPIRE | planned (roadmap 09) | beside the cluster | Workload identity for each VM |
| OTEL gateway | planned (roadmap 11) | the cluster | Receives VM telemetry, stamps tenant attributes |
| Image pipeline | planned (roadmap 08) | CI in another repository | One signed image per template version |
| Template registry | planned (roadmap 13) | an OCI registry | Holds signed template artifacts |

## 3. Assets

| # | Asset | Where | Impact if stolen / forged |
| --- | --- | --- | --- |
| A-1 | Rendered user-data | the Secret `<instance>-userdata` in the instance's namespace, written by the controller (`crates/quartier-controller/src/objects.rs`), read by banlieue's controller through the Role and RoleBinding `<instance>-userdata-reader`; its SHA-256 on the VM's `quartier.io/rendered-digest` annotation and in `status.renderedDigest` | Forged: root on the VM at first boot. It holds no secret today, so disclosure reveals configuration only |
| A-2 | `AppTemplate` objects | the Kubernetes API, cluster-scoped | Forged or altered: root on every VM built from them |
| A-3 | Connection Secrets | `<instance>-connection` in the instance's namespace | Today `host`, `port` and one key per named port, no credential. When a template enables application authentication, a credential for that application |
| A-4 | The controller's ServiceAccount and RBAC | the pod's projected token; `deploy/base/rbac.yaml` | Read and write every Secret in the cluster; read every ConfigMap; create Roles and RoleBindings in any namespace granting what it holds; create and delete VMs with any user-data. See R-6 |
| A-5 | The controller's OpenBao token | planned (roadmap 10) | Limited by policy to `ssh/roles/quartier-*` and their policies; stolen, it can shape SSH roles for quartier's VMs only |
| A-6 | A VM's SPIRE bootstrap token | planned (roadmap 09), one-time | One VM identity, once |
| A-7 | Application data | the VM's own disk (lost on every replacement today), and from roadmap 04 a retained data disk | The customer's data |
| A-8 | Pinned artifacts and packages | the template's `workload.artifacts` and `packages` ([ADR-0009](../adr/0009-interim-first-boot-install.md)) | A substituted file runs on every VM that installs it |
| A-9 | The controller image | `ghcr.io/firestoned/quartier`, built by `Dockerfile` | A forged image is a forged controller (A-4) |
| A-10 | A template's admission policy | the Kubernetes API, `quartier-template-<template>`, carrying `quartier.io/policy-digest` | Deleted or stale: the controller refuses to build the template's instances (closed). Weakened while keeping its annotation: invalid values are stored, and the controller still refuses them. Writing it is cluster-admin |
| A-11 | A settings ConfigMap | the customer's namespace, labelled `quartier.io/settings: "true"`, named by `spec.settingsFrom` ([ADR-0015](../adr/0015-settings-file-ingest.md)) | Customer data, as untrusted as `values`: altered, it changes the instance's values (and replaces its VM), within the template's parameters. It holds no secret by rule |

## 4. Actors

| Actor | Trust level | Notes |
| --- | --- | --- |
| Customer | Authenticated by the API server, not trusted | Creates `AppInstance`s in namespaces their RBAC allows. Hostile by assumption: every value is a possible injection |
| Template author | Trusted | Writes `AppTemplate`s and workload builders; their output is reviewed code. A mistake here is a vulnerability in every VM of that template |
| Platform operator | Trusted | Installs quartier and banlieue, holds cluster-admin. Out of scope as an attacker |
| Attacker with a guest shell | Hostile | Reached the VM through the application, a stolen login certificate (from roadmap 10) or a malicious client. Wants root, persistence, or a pivot |
| Network attacker on the VM's egress | Hostile | Sits between the VM and a package mirror or artifact host at first boot |
| Recording adversary | Hostile, patient | Records encrypted traffic today to decrypt it once a large enough quantum computer exists ("harvest now, decrypt later"); later, forges classical signatures. Defeated for confidentiality by a post-quantum key exchange on the recorded link |
| Another tenant | Authenticated, not trusted | A customer in another namespace; wants to read or affect someone else's instance |

## 5. Trust boundaries

```mermaid
flowchart TB
  customer(["Customer"])
  author(["Template author"])
  kube["Kubernetes API<br/>(AppTemplate, AppInstance,<br/>Secrets, VirtualMachine)"]
  ctrl["quartier controller<br/>(validate, render)"]
  banlieue["banlieue"]
  vm["VM<br/>(cloud-init as root)"]
  mirror["package mirror,<br/>artifact hosts"]
  client(["Application client"])
  bao["OpenBao SSH CA<br/>(planned)"]
  gw["OTEL gateway<br/>(planned)"]

  customer -- "(TB-1) AppInstance,<br/>settings ConfigMap" --> kube
  author -- "(TB-8) AppTemplate,<br/>admission policy" --> kube
  ctrl <-- "(TB-2) watch, status, Secrets,<br/>Role, RoleBinding, VirtualMachine,<br/>admission policy (read only)" --> kube
  banlieue -- "reads VM, user-data Secret<br/>(per-instance reader Role)" --> kube
  banlieue -- "(TB-3) user-data at first boot" --> vm
  vm -- "(TB-4) https, sha512 pins" --> mirror
  client -- "(TB-5) application protocol" --> vm
  ctrl -- "TCP probe" --> vm
  customer -. "(TB-6) SSH certificate" .-> vm
  ctrl -. "(TB-7) ssh/roles/quartier-*" .-> bao
  vm -. "(TB-9) telemetry" .-> gw
```

## 6. STRIDE, per boundary

Controls cite the file that implements them. *Planned* marks a control an ADR commits to that is
not built; the residue is in section 8 or with the roadmap named.

### TB-1: customer → Kubernetes API (`AppInstance`)

| Threat | S/T/R/I/D/E | Control |
| --- | --- | --- |
| A customer supplies cloud-config, a script, a file or a package directly | E | The `AppInstance` spec has two fields, `templateRef` and `values`; there is nowhere to put them (`crates/quartier-api/src/instance.rs`) |
| A value carries shell, YAML or XML structure meant to become code | E/T | Typed, bounded validation against the template, with control characters, line separators and bidirectional overrides refused in every string (`crates/quartier-schema/src/values.rs`, `rules.rs`); output built from typed data and serialized (TB-3); the injection corpus (`crates/quartier-testkit/src/injection.rs`, 47 entries) run through the validator and every string slot of the renderer by `make check`; the validator and the renderer fuzzed on every change (`fuzz/fuzz_targets/validate.rs`, `render.rs`, the `fuzz` job in `.github/workflows/build.yaml`); parse(render(x)) recovers x for every serializer (property tests in `crates/quartier-render/src`) |
| A settings file (a ConfigMap the instance names) carries an XML entity, an `import`, a bean that instantiates a class, a Spring expression or placeholder, or a property the template has no parameter for | E/T | The settings ingest accepts a closed grammar, the Ignite builder's inverse, and returns only values for the template's own parameters; it refuses doctypes (so every entity declaration), processing instructions, CDATA, text, entities beyond XML's five, any unknown or template-owned element, attribute, property or bean class, duplicates, `#{` and `${`, files over 64 KiB and nesting over 12 (`crates/quartier-render/src/ingest.rs`, [ADR-0015](../adr/0015-settings-file-ingest.md)). The values are validated and rendered like any other; the file never reaches the VM. A unit test per refusal class, the injection corpus through its string slots, a round-trip property, a fuzz target in CI (`fuzz/fuzz_targets/ingest.rs`), and `make kind-e2e-settings` (a Spring expression in a ConfigMap is `SettingsInvalid`, not echoed) |
| Values from a settings ConfigMap skip admission (CEL cannot parse XML) | E | The controller's ingest and validation are the gate in both routes and run on every reconcile; a refusal builds nothing (`prepare` in `crates/quartier-controller/src/decide.rs`). A parameter set both in the file and in `spec.values` is refused (`merge` in `ingest.rs`). A customer who wants admission to see every value converts the file with `quartier instance from-settings` (`crates/quartier-cli/src/lib.rs`) |
| A refusal of a settings file echoes its content | I | Refusals name a place built from the grammar's names, or an unknown name only when it is a plain identifier, and the rule (`Refusal` in `ingest.rs`); `SettingsNotFound` messages refer to the ConfigMap by field. Tests assert no hostile value appears in a refusal (`ingest.rs`, `decide.rs`, `crates/quartier-cli/src/lib.rs`) |
| A value for a parameter the template does not declare, a locked parameter set to something else, or any value outside a parameter's rules | E | Refused twice. At admission, by the template's `ValidatingAdmissionPolicy` (`crates/quartier-schema/src/admission.rs`, `failurePolicy: Fail`, binding `Deny`), installed with the template ([ADR-0012](../adr/0012-admission-policy-installed-with-its-template.md)); and by the validator in the controller on every reconcile, `ValuesInvalid` (`crates/quartier-schema/src/values.rs`, `crates/quartier-controller/src/decide.rs`). One set of invalid values (`dev/examples/apache-ignite-invalid-values.json`) is refused by the validator in a unit test (`crates/quartier-cli/src/lib.rs`) and by the installed policy on a real API server (`make kind-e2e-admission`) |
| An instance stored while the template's policy is absent or stale (created first, or across a template upgrade), so admission never saw it | E | The controller generates the policy itself and builds nothing until the installed policy and binding carry the same `quartier.io/policy-digest` (`AdmissionPolicyMissing`, `AdmissionPolicyStale`, `prepare` in `crates/quartier-controller/src/decide.rs`); it then validates the stored values anyway. Proven by `make kind-e2e-reconcile` (an invalid instance stored before the policy is `ValuesInvalid` once it lands) |
| `spec.templateRef.name` shaped to steer the controller's requests (a path such as `../`) or the policy name it derives | T/I | A DNS subdomain in the CRD schema (`crates/quartier-api/src/instance.rs`, refused by `make kind-e2e-admission`) and checked again before any request is built from it (`template_name_ok` in `crates/quartier-schema/src/admission.rs`, used in `crates/quartier-controller/src/lib.rs` and `decide.rs`) |
| A pattern crafted to make validation slow (ReDoS) | D | Patterns are written by trusted template authors and run on the `regex` crate in linear time, at most 1024 bytes and 1 MiB compiled (`crates/quartier-schema/src/check.rs`); syntax whose meaning differs between Rust and RE2/CEL is refused so the admission policy cannot drift from the controller |
| A valid instance denied at admission because the template's policy runs out of the API server's CEL budget, so admission and the controller disagree and the template is unusable | D | The template check bounds the policy's worst-case cost for valid values at half the API server's per-expression limit and per-policy budget (`bound_violations` in `crates/quartier-schema/src/admission.rs`, called from `compile` in `check.rs`), so `quartier template lint`, `quartier template policy` and the controller refuse such a template ([ADR-0013](../adr/0013-the-parameter-vocabulary-and-its-cost-bound.md)). Each denial measured on a real API server is a unit test, and `make kind-e2e-admission` admits the largest instance of a template at the bound (`dev/examples/cel-cost-bound.yaml`) |
| An instance sized to exhaust the API server's CEL budget (a huge string for an `Enum`, thousands of unknown keys) | D | Only an invalid instance can exceed the bound, and exhausting the budget is a denial: the policy fails closed (`failurePolicy: Fail`, `crates/quartier-schema/src/admission.rs`). The API server's own request-size and per-expression limits cap the work one request costs it |
| An instance pins a template version that does not exist, hoping to float to another | T | Exact version match or `TemplateVersionMismatch`, nothing built (`prepare` in `crates/quartier-controller/src/decide.rs`) |
| A refused value echoed into a condition, an event or a log, carrying hostile text to whoever reads it | I/T | No `Rule` variant carries a value (`crates/quartier-schema/src/rules.rs`); unknown keys that are not valid names print as a placeholder; tests assert no refusal echoes a corpus value (`crates/quartier-schema/src/values.rs`, `crates/quartier-render/src/lib.rs`); conditions and Events carry those messages only (`crates/quartier-controller/src/decide.rs`); `make kind-e2e-reconcile` checks the refused value is absent from status. The admission policy's messages are fixed strings naming the parameter and rule, never a `messageExpression` (`crates/quartier-schema/src/admission.rs`); `make kind-e2e-admission` checks no denial echoes the refused value. Values and user-data are never logged (`crates/quartier-controller/src/lib.rs`) |
| A customer reads or edits another tenant's instance | I/T | Kubernetes RBAC on the namespace; `AppInstance` is namespaced, and everything the controller builds for it sits in the same namespace |
| An instance names another tenant's ConfigMap as its settings, to read it through the controller | I | The controller reads the ConfigMap only in the instance's own namespace (`settings_file` in `crates/quartier-controller/src/lib.rs`), only when it carries `quartier.io/settings: "true"`, and never writes its content to status, an Event or a log; a refusal names a place in the file, not its content |
| An instance reports `Ready` for a VM that was never built or does not serve | S | `Ready=True` only after banlieue reports the VM `Ready` with an address and a TCP connection to the first service port succeeds (`next_step` in `crates/quartier-controller/src/decide.rs`, `probe` in `lib.rs`). A TCP accept says the port is open, not that the application is healthy: an application-level probe is roadmap 15 |

### TB-2: controller ↔ Kubernetes API

| Threat | S/T/R/I/D/E | Control |
| --- | --- | --- |
| The controller's token used to do more than reconcile | E | Partial. The role holds only the resources the VM path uses (`deploy/base/rbac.yaml`), but Secrets, Roles and RoleBindings are granted in every namespace, because instances live wherever customers create them, and ConfigMaps are readable in every namespace for the same reason; the Secret watch is filtered to `app.kubernetes.io/managed-by=quartier` and the ConfigMap watch to `quartier.io/settings=true`, the grants are not. Planned (roadmap 06): the RBAC split, a Role per tenant namespace as it opts in. Until then R-6 |
| A compromised controller pod escalates on the node | E | Non-root (65532), read-only root filesystem, all capabilities dropped, no privilege escalation, `RuntimeDefault` seccomp (`deploy/base/deployment.yaml`); namespace enforces Pod Security `restricted` (`deploy/base/namespace.yaml`); static binary on a distroless base (`Dockerfile`) |
| The customer, or anyone with write on Secrets in the instance's namespace, rewrites the user-data Secret before banlieue reads it | E | Partial. The controller server-side applies the Secret on every reconcile, and a change to it triggers one (the controller watches the Secrets it labels); the VM carries the digest of what the controller rendered (`quartier.io/rendered-digest`, `crates/quartier-banlieue/src/lib.rs`). banlieue does not verify that digest against the Secret, so a write that lands between the controller's apply and banlieue's read reaches first boot. Accepted as R-9 |
| A customer edits the `VirtualMachine` directly (another image, other user-data) | E | The controller replaces a VM whose digest annotation, class or image differs from what it rendered (`vm_plan` in `crates/quartier-controller/src/decide.rs`), but a customer who can write VMs can also write that annotation. Planned (roadmap 06): RBAC split so customer roles cannot touch `VirtualMachine`s; until then R-3 |
| The per-instance reader Role grants banlieue's controller more than one Secret | I | The Role names exactly `<instance>-userdata` with verb `get` and binds only the ServiceAccount given by `--banlieue-controller-sa` (`crates/quartier-controller/src/objects.rs`), checked by `make kind-e2e-reconcile`. A cleaner grant, banlieue reading user-data on its own authority, belongs in the banlieue contract (roadmap 07) |
| The controller's token used to delete or weaken admission policies, quartier's own or banlieue's `banlieue-virtualmachine-userdata-authorization` | E/T | The controller only reads admission policies and bindings (`deploy/base/rbac.yaml`); the template's installer writes them ([ADR-0012](../adr/0012-admission-policy-installed-with-its-template.md)). RBAC could not have narrowed writes to `quartier-template-*`, which is why the controller holds none |
| Status forged by someone other than the controller | S/T | `appinstances/status` is a subresource; Kubernetes RBAC decides who patches it |
| Objects left behind after an instance is deleted | D/I | Every object the controller writes carries a controller owner reference to the instance; garbage collection removes them, no finalizer (`crates/quartier-controller/src/lib.rs`), proven by `make kind-e2e-reconcile` |
| The controller's API traffic (status, user-data Secrets, Events) recorded now and decrypted later | I | TLS 1.3 on rustls with `aws-lc-rs`, `X25519MLKEM768` offered first and classical groups only as a fallback (`Cargo.toml`, `install_crypto_provider` in `crates/quartier-controller/src/tls.rs`, order pinned by `crates/quartier-controller/tests/post_quantum.rs`); `ring` and `openssl-sys` banned (`deny.toml`). The controller logs the group the API server negotiated at startup and warns when it is classical (`report_api_server_group` in `tls.rs`); `make kind-e2e-post-quantum` fails unless a real API server negotiates `X25519MLKEM768` ([ADR-0014](../adr/0014-post-quantum-cryptography.md)). An API server that offers no ML-KEM is the operator's: the warning says so, and the controller runs |
| Controller unavailable | D | One replica (`deploy/base/deployment.yaml`); a VM keeps serving without it. Leader election and more replicas are roadmap 06 (R-8) |

### TB-3: rendered user-data → the VM's first boot (the load-bearing one)

| Threat | S/T/R/I/D/E | Control |
| --- | --- | --- |
| A customer value becomes a command, a unit or a cloud-config key | E | No string templates ([ADR-0004](../adr/0004-no-string-template-engine.md)): cloud-config is a typed struct serialized by serde-saphyr, file contents travel base64 in `write_files`, `runcmd` is fixed argv arrays built from primitives only, beginning `set -e` (`crates/quartier-render/src/cloud_config.rs`); `serde_yaml` banned (`deny.toml`). The closed primitive set ([ADR-0010](../adr/0010-closed-primitives-and-settings-file-refusals.md)): paths normalized and allow-listed per application, modes never setuid or world-writable (`crates/quartier-render/src/primitives.rs`); units serialized by the renderer, `ExecStart` an argv vector, control characters refused, never root, a fixed hardening block (`crates/quartier-render/src/unit.rs`). Golden snapshots pin the output (`crates/quartier-render/src/snapshots/`) |
| A value in Spring XML evaluated as an expression or placeholder | E | The Ignite settings file is built element by element with quick-xml, which escapes it, and a value holding `#{`, `${`, a control character or a Unicode noncharacter, or over 255 bytes, is refused (`crates/quartier-render/src/ignite.rs`, ADR-0010) |
| A settings upload carries an XML entity, an `import` or a bean that runs code | E | The upload becomes values, never output: the ingest returns values for the template's parameters only, and the Spring XML on the VM is the builder's, written by quick-xml (TB-1; `crates/quartier-render/src/ingest.rs`, [ADR-0015](../adr/0015-settings-file-ingest.md), [ADR-0003](../adr/0003-trusted-template-untrusted-instance-closed-vocabulary.md)) |
| A renderer bug that only the fuzzer would find | E | Property tests on the validator (`crates/quartier-schema/src/values.rs`) and renderer (`crates/quartier-render/src/lib.rs`); parse(render(x)) recovers x for every serializer (property tests in `crates/quartier-render/src`); cargo-fuzz targets on the validator and the renderer (`fuzz/fuzz_targets/validate.rs`, `render.rs`), run on every change (the `fuzz` job in `.github/workflows/build.yaml`). `#![forbid(unsafe_code)]` in both crates and `unsafe_code = "forbid"` workspace-wide (`Cargo.toml`) |
| Rendered cloud-config that cloud-init reads differently from what the renderer meant | T | `make cloud-init-schema` renders every example and runs cloud-init's own `cloud-init schema` on it in a Debian 13 container, in CI (`e2e.yaml`, `generated` job); cloud-init's parsing quirks (headers, Jinja, merge keys, document markers) are corpus entries |
| A render context field (namespace, name, hostname) carrying structure | E/T | Refused unless DNS-shaped (`crates/quartier-render/src/lib.rs`); the corpus runs through every context field |
| A secret placed in user-data, readable to anyone who can read the Secret or the VM's metadata | I | Rule: user-data carries no secret, and the Ignite template's carries none. Identity arrives through SPIRE with a one-time token (planned, roadmap 09) |
| Two workloads on one VM claim the same port, path, user or unit | T/D | Claims collected and conflicts refused before anything is emitted (`crates/quartier-render/src/claims.rs`); one workload per VM today, companions are roadmap 05 |

### TB-4: VM → package mirror and artifact hosts (first boot)

| Threat | S/T/R/I/D/E | Control |
| --- | --- | --- |
| A substituted artifact | T/E | `curl` restricted to `https` (redirects included) and TLS 1.2 or later, then `sha512sum --check --strict` against the template's pin before the archive is unpacked; `set -e` stops the boot on a mismatch (`crates/quartier-render/src/cloud_config.rs`, [ADR-0009](../adr/0009-interim-first-boot-install.md)). The download itself is R-1 |
| A substituted package | T/E | The distribution's repository signatures; R-1 |
| A download recorded now and decrypted later | I | Nothing confidential crosses: packages and artifacts are public files. `curl` and apt both do TLS through OpenSSL 3.5 on Debian 13 and offer `X25519MLKEM768` first (verified 2026-12-05, roadmap 18); the host decides (`archive.apache.org` answers classically). Debian 13's default apt sources are plain `http`, with integrity from the archive's signatures |
| A substituted package or artifact once classical signatures can be forged | T/E | Artifacts: SHA-512 pins, which quantum search does not break. Packages: the archive's OpenPGP signatures are classical, R-12 |
| Mirror or host unreachable | D | The workload never starts and the instance stays `ProbeFailing`. A replacement deletes the old VM first today, so the outage covers the old VM too; rolling replacement is roadmap 04 |

### TB-5: application client → the VM

| Threat | S/T/R/I/D/E | Control |
| --- | --- | --- |
| Clients from anywhere reach the application | I/T | None in quartier yet. The Ignite node's thin client (10800), discovery (47500) and communication (47100) ports listen on the VM's address without authentication or TLS, and the readiness probe needs the VM reachable from the cluster's pods, so any pod on that path can read and write the cache. Accepted as R-10 |
| A client exploits the application into a guest shell | E | Ignite runs as the `ignite` system user with no login shell, under the unit hardening block (`crates/quartier-render/src/unit.rs`); root login and password SSH disabled in cloud-config; replacement on every change ([ADR-0005](../adr/0005-cattle-vms-rebuilt-at-least-weekly.md)); R-4 |

### TB-6: login user → the VM over SSH (planned, roadmap 10)

| Threat | S/T/R/I/D/E | Control |
| --- | --- | --- |
| A long-lived or stolen key | S | Planned: 30-minute OpenBao certificates mapped from OIDC groups, no static keys |
| A login escalates or copies files | E/I | Planned: no root, sudo, SFTP or forwarding; polkit rules for the operator role; a fixed set of readable files ([ADR-0006](../adr/0006-locked-down-access-recovery-is-a-rebuild.md)) |
| A user denies having logged in, or what they did | R | Planned: OpenBao and sshd audit logs retained (roadmap 12) |

Today the rendered user-data creates no login user and installs no key: the VMs have no
interactive access through quartier at all.

### TB-7: controller → OpenBao (planned, roadmap 10)

| Threat | S/T/R/I/D/E | Control |
| --- | --- | --- |
| A controller bug creates an arbitrary role or policy | E | Planned: the token's policy covers `ssh/roles/quartier-*` and their policies only |

### TB-8: template author → `AppTemplate`

| Threat | S/T/R/I/D/E | Control |
| --- | --- | --- |
| A customer writes a template | E | `AppTemplate` is cluster-scoped (`crates/quartier-api/src/template.rs`); only cluster-level RBAC grants write |
| A template that is not self-consistent (a parameter without bounds, a lock without a default, a non-portable pattern, a `List` of `Bool`) | T | `check_template` (`crates/quartier-schema/src/check.rs`), run by `quartier template lint` (`crates/quartier-cli/src/lib.rs`) and by the controller on every reconcile (`TemplateInvalid`, `crates/quartier-controller/src/decide.rs`) |
| A template whose admission policy would exceed the API server's CEL limits, or be too long for `kubectl apply` | D | `check_template` refuses it, naming the parameter (`ExpressionTooCostly`) or the template (`PolicyTooCostly`, `PolicyTooLarge`) (`crates/quartier-schema/src/admission.rs`, [ADR-0013](../adr/0013-the-parameter-vocabulary-and-its-cost-bound.md)) |
| A template that does not fit its workload kind (a missing artifact, a parameter of the wrong type) | T | The workload builder refuses it, `RenderFailed` (`crates/quartier-render/src/ignite.rs`) |
| A template installed without its admission policy, or upgraded without regenerating it | T | The controller refuses its instances, `AdmissionPolicyMissing` or `AdmissionPolicyStale`, and builds nothing (`crates/quartier-controller/src/decide.rs`); the committed example policy is checked fresh by a unit test (`crates/quartier-cli/src/lib.rs`, `make policies`) |
| An installed admission policy edited by hand while keeping its `quartier.io/policy-digest` | T | Only whoever may write admission policies can, a cluster administrator (a trusted actor, section 4); the controller still validates every value ([ADR-0012](../adr/0012-admission-policy-installed-with-its-template.md)) |
| A template from an unreviewed source | T/E | Planned (roadmap 13): signed OCI artifacts from an allow-listed registry; until then R-2 |

### TB-9: VM → OTEL gateway (planned, roadmap 11)

| Threat | S/T/R/I/D/E | Control |
| --- | --- | --- |
| A VM claims another tenant's telemetry attributes | S | Planned: the gateway stamps tenant and VM attributes from the credential, not the payload |
| Telemetry flood | D | Planned: rate and cardinality limits at the gateway |

### Cryptography on each link

What each link uses today, for harvest now, decrypt later (confidentiality, which a recording
defeats later) and for signatures (integrity, which a quantum computer defeats only from the
day it exists) ([ADR-0014](../adr/0014-post-quantum-cryptography.md), roadmap 18's inventory).

| Link | Key exchange | Authentication and integrity | Post-quantum today |
| --- | --- | --- | --- |
| Controller → Kubernetes API (TB-2) | TLS 1.3, `X25519MLKEM768` first (rustls on `aws-lc-rs`), logged at startup, proven in kind | The API server's certificate (the cluster's CA); the ServiceAccount token | Key exchange yes, when the API server offers ML-KEM (Kubernetes on Go 1.24 or later does by default); certificates classical |
| Customer, author → Kubernetes API (TB-1, TB-8) | Whatever their client offers (kubectl on Go 1.24 or later offers `X25519MLKEM768`) | The cluster's authentication | Not quartier's to configure (section 9) |
| banlieue → the VM (TB-3) | banlieue's (its ADR-0170) | banlieue's | banlieue's |
| VM → artifact hosts (TB-4) | TLS 1.2 or later from `curl` on OpenSSL 3.5, `X25519MLKEM768` first; the host decides | SHA-512 pin per artifact | Offered; `archive.apache.org` answers classically. Pins hold |
| VM → Debian mirror (TB-4) | None: `http` by default (apt's https offers `X25519MLKEM768` first) | OpenPGP signatures on the archive | No; nothing confidential crosses. Signatures classical, R-12 |
| Controller → VM, readiness probe | None: a TCP connect, no data | None | Nothing to protect |
| Application client → VM (TB-5) | None: Ignite's ports are plaintext | None | No, R-10 |
| Release images and binaries | n/a | Cosign keyless signatures and build provenance (Sigstore, ECDSA) | No, R-13 |
| Source | n/a | Signed commits (the maintainer's OpenPGP key) | No, R-14 |
| Digests | n/a | SHA-256 (policy and user-data digests), SHA-512 (artifact pins) | Yes |

## 7. Hardening that exists today

- Fail closed: `Ready=True` only after the first service port answers; every refusal builds
  nothing; `quartier template publish` exits non-zero (`crates/quartier-controller/src/decide.rs`,
  `crates/quartier-cli/src/lib.rs`).
- `quartier template render` requires `--dry-run` and never contacts a cluster
  (`crates/quartier-cli/src/lib.rs`).
- The `AppInstance` type has no field that could carry code (`crates/quartier-api/src/instance.rs`).
- Values validated against the template on every reconcile, nothing trusted from a previous
  render; refusals name the parameter and the rule, never the value
  (`crates/quartier-schema`, `crates/quartier-controller/src/decide.rs`).
- Values refused at admission too, by each template's generated `ValidatingAdmissionPolicy`
  (fails closed, denies); the controller builds nothing for a template whose installed policy
  is missing or not the one it generates, and never writes admission objects
  ([ADR-0012](../adr/0012-admission-policy-installed-with-its-template.md)). A template whose
  policy could cost a valid instance more than half the API server's CEL limits is refused, so
  admission never denies what the controller accepts
  ([ADR-0013](../adr/0013-the-parameter-vocabulary-and-its-cost-bound.md)).
- The validator, the renderer and the settings ingest are fuzzed in CI on every change
  (`fuzz/`, `.github/workflows/build.yaml`).
- A settings file is parsed against a closed grammar into parameter values and never reaches
  the VM; it is read only from a labelled ConfigMap in the instance's own namespace
  (`crates/quartier-render/src/ingest.rs`, `crates/quartier-controller/src/lib.rs`,
  [ADR-0015](../adr/0015-settings-file-ingest.md)).
- User-data built from closed primitives and serialized, file contents base64, `runcmd` fixed
  and `set -e`, units never root and always hardened, Spring openers refused, artifacts checked
  by SHA-512 before use (`crates/quartier-render`), with golden snapshots, the injection corpus,
  property tests and `cloud-init schema` in CI.
- Everything the controller builds is owned by the instance and garbage-collected with it; the
  banlieue reader grant is one `get` on one Secret (`crates/quartier-controller/src/objects.rs`).
- The controller pod runs as non-root with a read-only root filesystem, no capabilities and
  `RuntimeDefault` seccomp, in a `restricted` namespace (`deploy/base/`).
- Post-quantum key exchange on the controller's one network link: rustls on `aws-lc-rs`,
  `X25519MLKEM768` first, the negotiated group logged at startup and proven against a real
  API server in CI (`crates/quartier-controller/src/tls.rs`, `make kind-e2e-post-quantum`,
  [ADR-0014](../adr/0014-post-quantum-cryptography.md)); no MD5 or SHA-1 anywhere.
- No `unsafe` in the workspace (`Cargo.toml`), forbidden again in the security core.
- Supply chain: a license allow-list, unknown registries and git sources denied, `openssl-sys`,
  `ring` and `serde_yaml` banned (`deny.toml`), CycloneDX SBOMs (`make sbom`), release manifests
  pinned by image digest (`make release-assets`).

## 8. Accepted risks

| # | Risk | Why accepted | Revisit when |
| --- | --- | --- | --- |
| R-1 | First-boot install: integrity rests on distribution signatures and SHA-512 pins, VMs need egress at boot, and two VMs a week apart may get different package versions ([ADR-0009](../adr/0009-interim-first-boot-install.md)) | Proves the controller and first template without waiting for the image pipeline | Roadmap 08 delivers signed per-template images |
| R-2 | Whoever can write cluster-scoped `AppTemplate`s is root on every VM built from them | Template authors are the trusted party by design; write is a cluster-admin grant | Roadmap 13: templates only from an allow-listed, signed registry |
| R-3 | Until the RBAC split, a customer whose role reaches banlieue's `VirtualMachine`s in their namespace can edit one directly, annotation included | Operators grant customer roles; the default namespace roles in a deployment should exclude them | Roadmap 06 |
| R-4 | Local privilege escalation in the guest undoes the locks | Minimal install, replacement on every change, fast patch cadence bound the window | Roadmaps 08 and 10 (noexec mounts, user namespaces off, sshd hardening); roadmap 04 adds the weekly rebuild |
| R-5 | Network exposure of the application is the machine class's and the application's, not quartier's | quartier does not own the VM network | When a template needs a network policy of its own |
| R-6 | A compromised controller can read and write every Secret in the cluster, read every ConfigMap, create Roles and RoleBindings in any namespace granting what it holds (Secrets, Roles, RoleBindings, VMs) to any subject, and create VMs with any user-data (`deploy/base/rbac.yaml`) | The controller writes beside instances in whatever namespace customers use, and is the one trust point that renders; its watches are label-filtered and its pod is locked down | Roadmap 06 (RBAC split: a Role per tenant namespace) and 13 (signed templates) |
| R-7 | The `Dockerfile`'s build and runtime bases are moving tags until pinned by digest | Pre-release; no image has been published | Before the first release |
| R-8 | One controller replica, no leader election | Availability only: running VMs are unaffected | Roadmap 06 |
| R-9 | The user-data Secret sits in the customer's namespace: a customer able to write Secrets there could alter it between the controller's apply and banlieue's read, and it would run as root on first boot. The controller re-applies it each reconcile and the VM carries the digest annotation, but banlieue does not verify it | The VM is the customer's own, in their own namespace; the window is short; no other tenant is reachable through it | Roadmap 07 (B1: banlieue verifying the digest, or reading user-data on its own authority) or a controller-owned namespace for user-data, whichever lands first |
| R-10 | Ignite's thin client, discovery and communication ports listen unauthenticated and unencrypted on the VM's address; anything that can reach it, any pod on the cluster network included, can read and write the node's data | The first slice proves the path; the network the machine class attaches bounds who can reach it | Roadmaps 09 and 10 (workload identity, mTLS and access) |
| R-11 | Closed 2026-12-05 by [ADR-0013](../adr/0013-the-parameter-vocabulary-and-its-cost-bound.md). It read: a template whose policy exceeds the API server's CEL budget, with no estimate up front. Measured, such a policy installs and then denies valid instances at runtime; the template check now bounds the cost and refuses it (TB-1, TB-8) | n/a | n/a |
| R-12 | Debian's archive is signed with classical OpenPGP keys; once those can be forged, a party on the VM's egress could serve a substituted package (TB-4) | A forgery needs a quantum computer at the time of the attack, not a recording; nothing post-quantum exists in Debian's signing yet | Debian's archive keys gain a post-quantum algorithm, or roadmap 08's images (installed at build time, not at boot) |
| R-13 | Release images and binaries are signed with Cosign keyless signatures and GitHub build provenance, both classical (ECDSA through Sigstore) | Same reason; Sigstore offers no ML-DSA or hybrid signature yet | Sigstore issues and verifies ML-DSA or hybrid signatures |
| R-14 | Commits are signed with the maintainer's classical OpenPGP key | Same reason; GnuPG's post-quantum keys are not verified by GitHub | GitHub verifies OpenPGP post-quantum (or hybrid) commit signatures |

## 9. Assumptions and out of scope

- banlieue, the Kubernetes API server, the hypervisors and the platform operator are trusted.
- The key exchange of clients quartier does not build (kubectl, operators' tools) and of the
  API server itself is their operators' to configure; quartier offers the hybrid group first and
  reports what it got.
- VMs owned by other teams, an in-guest agent and arbitrary manifests rendered into the cluster
  are out of scope for quartier.
- The application's own vulnerabilities are the template's to track; the weekly rebuild is how a
  fix reaches every VM.
