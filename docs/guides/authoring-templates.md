<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Authoring templates

A template is trusted platform code: every parameter it declares is a door a customer can push
on, so declare as few as the application needs, bound every one, and lock what the customer
should see but not change. The format is described field by field in
[Templates and instances](../design/templates.md).

## The layout

A template is a directory with three files. `examples/apache-ignite/` is the reference:

```
examples/apache-ignite/
├── apptemplate.yaml        the AppTemplate
├── admission-policy.yaml   its generated admission policy (make policies), installed with it
└── appinstance.yaml        an AppInstance that uses it; its spec.values are what the dry run renders with
```

`make cloud-init-schema` and the CI job that runs it pick up every `examples/*/apptemplate.yaml`
and render it with the `appinstance.yaml` beside it, so keep both names.

## Choosing parameters

- **Prefer `Enum` and `Bool`.** A closed set cannot carry an injection.
- **Bound every `Int`** with `minimum` and `maximum` that the application and the machine class can
  actually take.
- **A `String` needs a `maxLength`, and should have a `pattern`.** Write the narrowest pattern
  that admits real values (a hostname, an identifier), never `.*`; it is anchored to the whole
  value for you. Patterns run in linear time, with no backreferences or lookaround, and must
  mean the same to the controller (Rust's `regex`) and the API server (RE2): `\d`, `\w`, `\s`,
  `\b`, their negations and the `x` flag are refused, so write `[0-9]` and `[a-z0-9-]`.
  Control characters, line separators and bidirectional overrides are refused in every string
  whatever the pattern says.
- **A `List` needs `items` and `maxItems`.** Elements are `Int`, `String` or `Enum`, with the same
  rules as a scalar; a `List` of `Bool` is refused.
- **Lock** what a customer should see and not set (persistence on for a stateful template, an
  exporter endpoint). A locked parameter needs a default.
- **Every parameter has a default or is required.** The template is refused otherwise.
- **Keep the admission policy affordable.** The API server limits what the policy's CEL may
  cost, and the cost of a string check grows with `maxLength` times the pattern's length (times
  `maxItems` in a list). The template check refuses a parameter whose check could cost more than
  half the API server's per-expression limit (`ExpressionTooCostly`), a template whose whole
  policy could cost more than half its budget (`PolicyTooCostly`), and a policy too long for
  `kubectl apply` (`PolicyTooLarge`), so `lint` tells you before anything is installed.
  As a guide, a 1 KiB pattern allows a `String` of about 19 KiB, a 64-byte one about 270 KiB.

What a parameter becomes on the VM is decided by the workload builder in `quartier-render`, not by
the template: there is no string template to write.

## Pinning what the VM downloads

Until per-template images exist, list
the distribution packages the workload needs and every artifact with an `https://` URL and the
SHA-512 its publisher states. Verify the digest yourself from a second source before committing
it. A new upstream release is a new template version with a new pin.

## Lint

```bash
cargo run -q -p quartier-cli -- template lint examples/apache-ignite/apptemplate.yaml
```

`lint` takes one `AppTemplate` file (`apiVersion: quartier.io/v1alpha1`, `kind: AppTemplate`; any
other kind is refused) and runs the same `check_template` the controller runs: names, types and
the fields allowed for each, defaults that pass their own rules, locked parameters with a
default, bounded strings and lists, portable patterns. It exits non-zero listing every problem it
found, each naming the parameter and the rule; on success it prints the template's name and
version.

## Render, without a cluster

```bash
cargo run -q -p quartier-cli -- template render examples/apache-ignite/apptemplate.yaml \
  --values examples/apache-ignite/appinstance.yaml --dry-run
```

`render` takes the template file and, with `--values`, an `AppInstance` file whose
`spec.values` it renders with; the instance must pin the template's exact version. Without
`--values` every parameter takes its default. It checks the template, validates the values
exactly as the controller would and prints the cloud-config the controller would store in the
user-data Secret. `--dry-run` is required: the CLI never touches a cluster. Read the output the
way the VM will: file contents are base64 in `write_files`, so decode them, and every customer
value should appear only inside the file or field its parameter fills.

Check the result against cloud-init's own schema, as CI does (the `generated` job of
`e2e.yaml`): this renders every example and runs `cloud-init schema` in a Debian 13 container.

```bash
make cloud-init-schema
```

## Admission policy

```bash
cargo run -q -p quartier-cli -- template policy examples/apache-ignite/apptemplate.yaml
make policies   # regenerates every examples/*/admission-policy.yaml
```

`policy` prints the `ValidatingAdmissionPolicy` and binding `quartier-template-<name>` that
enforce the template's parameters on the API server, in CEL, before an `AppInstance` is stored.
It is generated from the same parameter list the validator reads, refuses with a fixed message
naming the parameter and rule (never the value), and fails closed. Both objects
carry `quartier.io/policy-digest`; the controller generates the same pair itself and builds
nothing for the template's instances until the installed one carries the same digest
(`AdmissionPolicyMissing`, `AdmissionPolicyStale`). So a new template version means a new
policy, applied with it, and the policy is never edited by hand. A unit test fails when a
committed `admission-policy.yaml` is stale.

## Test

Each template gets golden snapshots of its rendered output per version (insta, in
`crates/quartier-render/src/snapshots/`), and runs the injection corpus
(`crates/quartier-testkit/src/injection.rs`) through every string slot on every change
([Testing tiers](testing.md)). `crates/quartier-render/tests/ignite_example.rs` also renders the
shipped example files themselves. A template is not done until all of them pass in `make check`.

## Publish

`quartier template publish` (signed OCI artifacts with semver and a license field, admitted from an
allow-listed registry) is roadmap 13 and exits non-zero until then. Today a template is applied
with `kubectl apply -f`, a platform action.
