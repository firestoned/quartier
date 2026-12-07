<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Testing tiers

quartier is tested in tiers. Each one proves something the tier below cannot, and each one runs
the same way locally and in CI: workflows call `make` targets. Nothing in any tier needs a real
cluster address, hostname or credential in a tracked file.

| Tier | Command | What it proves | Where it runs |
| --- | --- | --- | --- |
| Unit, property, golden | `make check` | Each crate's contract; the validator and renderer over generated inputs; the rendered output of the template, byte for byte; the controller's decisions; the CRDs are fresh | everywhere, every commit |
| Injection corpus | `make check` | No hostile value reaches rendered output as anything but inert data | everywhere, every commit |
| cloud-init schema | `make cloud-init-schema` | cloud-init itself accepts the rendered example | CI (`e2e.yaml`, `generated` job), any machine with a container runtime |
| Fuzzing | `make fuzz` | The validator never panics and never accepts what its rules refuse, and the renderer never refuses a validated instance except by rule, never changes the output's shape, and carries every string back exactly, over inputs nobody wrote | every change (the build workflow's `fuzz` job), and on demand |
| kind | `make kind-e2e` | The CRDs, the controller image, its RBAC and the manifests behave as designed on a real API server, up to the banlieue `VirtualMachine` object; the controller negotiates a post-quantum key exchange with it | CI on every PR, any laptop with a container runtime |
| Ignite TLS, booted | `make ignite-tls-check` | The rendered Ignite user-data, booted by real cloud-init and systemd, brings up a node whose thin client negotiates `X25519MLKEM768` over TLS 1.3, refuses plaintext and TLS 1.2, and activates over TLS | by hand, on a Linux host with rootless podman; not in CI |
| Lab hypervisor | by hand | One `AppInstance` becomes a working VM through banlieue, reports `Ready`, and serves a client | before a change to the VM path merges, on a lab cluster with banlieue |

## Unit, property and golden: `make check`

`cargo fmt`, clippy with pedantic lints as errors, every test, `cargo deny`.

- **Unit tests** sit beside the code. The controller's decisions are pure functions in
  `crates/quartier-controller/src/decide.rs` (which reason an instance gets, whether a VM is
  replaced, what to do with the state banlieue reports, the status that follows) and the
  objects it writes are built in `objects.rs`, all tested without a cluster. The readiness probe (`probe.rs`,
  [ADR-0017](../adr/0017-a-readiness-probe-that-speaks-the-workloads-protocol.md)) is tested against local servers: a TCP listener, and
  fake Ignite nodes over rustls that serve, refuse the handshake, answer with an inactive
  cluster, offer only classical groups, speak plaintext, answer too much or not at all.
- **Post-quantum TLS.** `crates/quartier-controller/tests/post_quantum.rs` pins the rustls
  provider the controller installs: `X25519MLKEM768` is the first key-exchange group it
  offers (`.claude/rules/post-quantum.md`, roadmap 18), and `src/tls.rs` tests the startup
  check that reports the group the API server chose, against loopback servers offering the
  hybrid group, only X25519, and an untrusted certificate
  ([ADR-0014](../adr/0014-post-quantum-cryptography.md)).
- **Ignite's TLS and Java** ([ADR-0016](../adr/0016-tls-with-a-post-quantum-key-exchange-on-ignites-thin-client-port.md)).
  `crates/quartier-render/src/ignite.rs` tests that a template without a `java` artifact, or
  with one that is not a Temurin JRE 27 or later, is refused; that the JRE is digest-checked
  and unpacked into `/opt/ignite/jre` and no Java package remains; that the node runs on it
  with `-Djdk.tls.namedGroups` offering `X25519MLKEM768` first; and that the `ignite-tls`
  oneshot makes the key once, as `ignite`. The golden snapshots pin the connector's TLS in the
  Spring XML and the three units. `primitives.rs` pins the fixed argv of a zip and a gzip
  tarball unpack and bounds `--strip-components`; `claims.rs` refuses an unpack target the
  workload does not declare and a unit condition path outside its allow-list; `unit.rs` tests
  that `ConditionPathExists=!` is written once, before `[Service]`, and only when set; the
  settings ingest refuses every TLS property of the connector as set by the template.
- **CRD freshness.** `quartier-api` fails a test when `deploy/base/crds/` differs from what the types
  generate; run `make crds` and commit the result.
- **Property tests** (proptest). On `quartier-schema` (`crates/quartier-schema/src/values.rs`):
  arbitrary strings never panic, accepted values satisfy every rule (a locked parameter only
  ever holds its default), unknown keys are always refused, forbidden characters are always
  refused. Unit tests add that a refusal never echoes the value. On `quartier-render`
  (`crates/quartier-render/src/lib.rs`): a `clusterName` the pattern admits changes nothing in the
  rendered document but its own slot, and an arbitrary string is either refused or inert. And
  parse(render(x)) recovers x for every serializer, each read back by an independent parser:
  every valid instance renders the same twice and every value comes back out of the user-data,
  the Spring XML and the unit file (`lib.rs`); arbitrary bytes through base64, and a hostname
  that comes back from cloud-init's YAML as the same string, checked against PyYAML's YAML 1.1
  implicit types (`cloud_config.rs`); argv words and environment values through systemd's
  quoting, with no live escape, specifier or variable (`unit.rs`); any cluster name the renderer
  accepts through the Spring XML and attribute normalization (`ignite.rs`). The settings ingest
  (`ingest.rs`, [ADR-0015](../adr/0015-settings-file-ingest.md)): any set of the values a file can
  carry, written as a customer would, comes back exactly; arbitrary bytes never panic it; every
  refusal class (doctype, entity, processing instruction, CDATA, text, an unknown or
  template-owned property, a foreign bean class, a duplicate, a Spring opener, size, depth,
  encoding) has a unit test asserting its rule; and the injection corpus goes through its string
  slots, refused or inert.
- **Golden snapshots** (insta) pin the Ignite template's rendered user-data, its three systemd
  units (`ignite-tls`, `ignite`, `ignite-activate`) and its Spring XML (`crates/quartier-render/src/snapshots/`). A change shows as a snapshot diff in
  review; `cargo insta review` accepts it. `crates/quartier-render/tests/ignite_example.rs` renders
  the shipped `examples/apache-ignite/` files themselves.
- **The CLI fails closed.** Tests run `lint` and `render` over the example and over broken
  inputs, and assert that `publish` and a `render` without `--dry-run` fail
  (`crates/quartier-cli/src/lib.rs`).

## The injection corpus

`crates/quartier-testkit/src/injection.rs` holds 47 customer-shaped values that try to become
structure: shell substitution, separators and newlines; YAML that closes its scalar, opens a key
or a document, or starts a `#cloud-config` or Jinja header; XML that opens an element, an entity
or a CDATA section; Spring's `#{` and `${`; systemd specifiers and line continuations; path
traversal; control characters, separators, bidirectional overrides and over-long values.

Every entry runs through the validator (`crates/quartier-schema/src/values.rs`) and through every
string-typed slot of the Ignite template and every field of the render context
(`crates/quartier-render/src/lib.rs`). The test either sees it refused, naming the parameter and
never the value, or parses the rendered output and asserts that nothing changed but the slot the
value fills, and that the raw value appears nowhere in the user-data (it travels base64 inside
its file).

It is the regression suite for every later template
([ADR-0008](../adr/0008-security-core-in-pure-crates.md)). A new class of trick found anywhere
(a review, a fuzz crash, an advisory in a serializer) is added here first, then fixed.

## Fuzzing: `make fuzz`

Three cargo-fuzz targets live in `fuzz/`. `validate` (`fuzz/fuzz_targets/validate.rs`) feeds
arbitrary bytes, as JSON values, through `quartier_schema::validate` against a fixed parameter set,
and checks that it never panics and that anything accepted keeps every string rule. `render`
(`fuzz/fuzz_targets/render.rs`) builds an instance of the Ignite example from the bytes (a few
choose the numbers, the rest is `clusterName`, widened to any string the XML accepts), validates
and renders it, and checks that the only refusal is the renderer's rule for `clusterName`, that
the cloud-config keeps its shape, and that the Spring XML parses with no doctype, comment, CDATA
or processing instruction and carries `clusterName` back exactly. `ingest`
(`fuzz/fuzz_targets/ingest.rs`) feeds the bytes to the settings ingest, either as a whole file
or inside one of the grammar's beans, with `fuzz/ingest.dict` naming the grammar for libFuzzer,
and checks that anything accepted is values of the right types for the parameters a file may set,
which then validate and render or are refused by rule. They need a nightly toolchain;
`make fuzz` installs the pinned `cargo-fuzz` if it is missing:

```bash
make fuzz                      # each target for FUZZ_SECONDS (60 by default)
make fuzz FUZZ_SECONDS=600
```

CI runs every target for 60 seconds on every change (the `fuzz` job in
`.github/workflows/build.yaml`) and keeps a crashing input as the `fuzz-artifacts` artifact. A
target's `fuzz/<target>.dict`, when there is one, is passed as its dictionary. A crash is minimised, added as a regression test (and to the
injection corpus if it is a new class), then fixed.

## Rendered cloud-config against cloud-init's schema: `make cloud-init-schema`

Every `examples/*/apptemplate.yaml` is rendered by the CLI with the `appinstance.yaml` beside it,
then checked with `cloud-init schema --annotate` in a Debian 13 container (the release the
templates boot), so a renderer change that produces a document cloud-init would reject is caught
before any VM boots. CI runs it in the `generated` job of `e2e.yaml`.

## Ignite's TLS, booted: `make ignite-tls-check`

The unit and golden tests prove what the renderer writes; they cannot prove that the JVM then
negotiates what the configuration asks for. `make ignite-tls-check` (`dev/ignite/tls-check.sh`)
does, without a hypervisor
([ADR-0016](../adr/0016-tls-with-a-post-quantum-key-exchange-on-ignites-thin-client-port.md)).
It renders the example template with the example instance using the repository's own CLI,
byte for byte what the controller would put in the user-data Secret, and boots it with real
cloud-init and systemd as PID 1 in a rootless podman container (`dev/ignite/Containerfile`,
Debian 13). First boot downloads and checks the Ignite distribution and the Temurin JRE, makes
the certificate and starts the node. The script then checks, printing PASS or FAIL for each:

1. `ignite.service` is active, `ignite-activate` succeeded, and `control.sh --state` over
   TLS 1.3 reports the cluster `ACTIVE`;
2. the thin client port negotiates `X25519MLKEM768`, both when the client offers only that
   group and with OpenSSL's default list;
3. a plaintext client gets no thin-client handshake;
4. TLS 1.2 is refused;
5. the controller's own readiness probe ([ADR-0017](../adr/0017-a-readiness-probe-that-speaks-the-workloads-protocol.md)), run as the ignored test
   `crates/quartier-controller/tests/ignite_probe_live.rs` copied into the container and
   run against the port on loopback, sees the node serving, not serving once `control.sh` deactivates the cluster,
   and serving again once it is reactivated.

It exits non-zero on any failure and never prints the user-data, the values or the node's
logs. It needs podman (docker cannot boot systemd this way) and downloads about 210 MB (a
Debian base image and its packages, the Ignite distribution and the JRE), so it runs by
hand, not in CI: on every change to the Ignite builder's TLS, Java or units, and on every
JRE or Ignite bump of the template.
`IGNITE_CHECK_KEEP=1` leaves the container running for inspection.

## kind: `make kind-e2e`

`make kind-up` creates a one-node kind cluster (`dev/kind/cluster.yaml`, the node image pinned by
digest in the `Makefile`), builds the controller image from the shipped `Dockerfile`'s runtime
stage, loads it, installs banlieue's `VirtualMachine` CRD (rendered from the pinned `banlieue-api`
by the `banlieue-crds` binary, `make kind-banlieue-crds`), applies quartier's CRDs and then
`deploy/base` through `dev/kind/overlay`. `make kind-e2e` runs every live suite;
`make kind-e2e-ci` is the CI shape (the suites, the controller's logs and every `AppInstance` on
failure, the cluster deleted after).

| Target | Suite |
| --- | --- |
| `make kind-e2e-reconcile` | `dev/kind/e2e-reconcile.sh`: `dev/examples/empty-appinstance.yaml` (a template that does not exist) reports `TemplateNotFound`; before the template's admission policy is installed, the example and `dev/examples/appinstance-invalid-values.yaml` (`heapMiB` above its maximum) report `AdmissionPolicyMissing` with nothing built; once it is, the invalid instance, stored before the policy existed, reports `ValuesInvalid` (the controller validates again whatever admission did), with no VM or user-data Secret and the refused value absent from status; the Ignite example reports `Provisioning` with the user-data Secret, the reader Role and RoleBinding for banlieue's controller and the `VirtualMachine`, all owned by the instance, the VM referencing the Secret and carrying the status's digest; deleting the instance garbage-collects all four. Each at the instance's generation, never `Ready` |
| `make kind-e2e-settings` | `dev/kind/e2e-settings.sh` ([ADR-0015](../adr/0015-settings-file-ingest.md)): `examples/apache-ignite/appinstance-settings.yaml`, an instance whose settings are Ignite XML in a labelled ConfigMap, is built with exactly the user-data the CLI renders for the same file (`quartier instance from-settings`, then `template render`); removing the label gives `SettingsNotFound`; an edit to the labelled ConfigMap re-renders it; a file with a Spring expression gives `SettingsInvalid` without the expression in status |
| `make kind-e2e-post-quantum` | `dev/kind/e2e-post-quantum.sh` ([ADR-0014](../adr/0014-post-quantum-cryptography.md)): the controller's startup line reports that the kind API server negotiated `X25519MLKEM768`, logged at `info`; a classical group or no line fails the suite |
| `make kind-e2e-admission` | `dev/kind/e2e-admission.sh` (ADR-0012): with `examples/apache-ignite/admission-policy.yaml` installed, the policy type-checks against the `AppInstance` schema without a warning; every case in `dev/examples/apache-ignite-invalid-values.json` is refused on create with the denial the case names and without its value echoed (the same cases the validator refuses in `crates/quartier-cli`'s unit tests); an update to an invalid value is refused; the example is admitted; a `templateRef.name` that is no object name is refused by the CRD schema; and the largest valid instance of `dev/examples/cel-cost-bound.yaml`, a template at the CEL cost bound, is admitted (ADR-0013) |

kind runs no banlieue controller and no hypervisor, so no VM boots here: this tier proves
everything up to the `VirtualMachine` object and nothing past it, and the admission policy on a
real API server. Suites grow with the roadmap.

## Lab hypervisor, end to end

The whole path on real hardware, by hand, because CI cannot reach a hypervisor. Each run is
recorded in the pull request that changes the path, and no address, host name or cluster name
from it is committed.

1. Build the controller image on the build host (`make image`) and load it onto the lab
   cluster's nodes, rather than pushing a test image to a registry.
2. Apply `deploy/base` through a private overlay that sets that image and, if needed,
   `QUARTIER_BANLIEUE_CONTROLLER_SA`. The overlay lives outside this repository.
3. Apply `examples/apache-ignite/apptemplate.yaml` with `machine.className` and
   `machine.imageName` patched to the lab's `VMClass` and `VMImage`, and its admission policy
   (`examples/apache-ignite/admission-policy.yaml`).
4. Apply an `AppInstance` whose VM lands on a network the cluster's pods can reach, and follow
   its `Ready` reason through `Provisioning`, `WaitingForAddress` and `ProbeFailing` to
   `Serving`.
5. From a pod, connect an Ignite thin client over TLS (`SslMode.REQUIRED`; see
   [Getting started](getting-started.md#5-connect)) to the `host` and `port` the connection
   Secret gives, put a value into a cache and get it back, and check with `openssl s_client`
   that the port negotiates `X25519MLKEM768`.
6. Delete the instance and check that the VM, both Secrets, the Role and the RoleBinding go
   with it.

The first run for roadmap 03 passed on 2026-11-30: the Ignite example reached `Serving`
about three minutes after its VM was scheduled, a thin client in a pod wrote and read a key
on an `ACTIVE` cluster, and a changed value replaced the VM, which served again. The run
found two things now fixed or recorded: deleting an instance must keep banlieue's read grant
until the VM is gone (ADR-0011), and on a bridged network banlieue's Cloud Hypervisor
provider may not learn the guest's address until the host has talked to it (roadmap 07),
so an instance can wait at `WaitingForAddress`. From roadmap 04 the same
run includes a forced rebuild with the data intact.

The run for ADR-0012 passed on 2026-11-30: the example instance, applied before its
template's admission policy, stayed `AdmissionPolicyMissing` with nothing built; once the
policy was applied it reached `Serving` in four and a half minutes (the
`WaitingForAddress` gap above included), a thin client in a pod found the cluster `ACTIVE`
and wrote and read a key, the API server refused an invalid instance and an update to a
locked value, and deleting the instance removed everything it had built.
