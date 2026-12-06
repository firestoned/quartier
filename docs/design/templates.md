<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Templates and instances

The two resources of the `quartier.io` API, field by field. Both are served as `v1alpha1` and
their CRDs are generated from the Rust types in `crates/quartier-api` (`make crds`); this page
describes those types, and the CRD is the authority when they differ.

| | `AppTemplate` | `AppInstance` |
| --- | --- | --- |
| Scope | Cluster | Namespaced |
| Written by | The platform team | A customer |
| Trust | Trusted code, reviewed and versioned | Untrusted data |
| Short name | `atpl` | `app` |
| Source | `crates/quartier-api/src/template.rs` | `crates/quartier-api/src/instance.rs` |

Why the split, and why the vocabulary is closed:
[ADR-0003](../adr/0003-trusted-template-untrusted-instance-closed-vocabulary.md).

## AppTemplate

The vetted Apache Ignite template, `examples/apache-ignite/apptemplate.yaml`, as committed
(its license header and opening comment left out):

```yaml
apiVersion: quartier.io/v1alpha1
kind: AppTemplate
metadata:
  name: apache-ignite
spec:
  version: 2.17.0-2
  description: Apache Ignite 2.17, single server node
  license: Apache-2.0
  # The node's state lives on the VM's own disk for now, so a rebuild starts empty; this
  # becomes VolumeBacked once retained data disks land (roadmap 04, A4).
  stateClass: Stateless
  parameters:
    - name: clusterName
      type: String
      description: A label for the cluster, carried as an Ignite user attribute.
      pattern: "[a-z][a-z0-9-]{0,30}"
      maxLength: 31
      default: ignite
    - name: heapMiB
      type: Int
      description: The JVM heap, in MiB.
      minimum: 512
      maximum: 16384
      default: 1024
    - name: dataRegionMiB
      type: Int
      description: The default data region's maximum size, in MiB (off-heap).
      minimum: 256
      maximum: 65536
      default: 512
    - name: persistence
      type: Bool
      description: Native persistence for the default data region.
      default: true
    - name: walMode
      type: Enum
      description: The write-ahead log mode, when persistence is on.
      values: [LOG_ONLY, FSYNC, BACKGROUND]
      default: LOG_ONLY
    - name: thinClientPort
      type: Int
      description: The thin client port. Locked.
      minimum: 1024
      maximum: 65535
      default: 10800
      locked: true
  workload:
    kind: Ignite
    packages:
      - unzip
      - curl
      - ca-certificates
    artifacts:
      - name: distribution
        url: https://archive.apache.org/dist/ignite/2.17.0/apache-ignite-2.17.0-bin.zip
        # From apache-ignite-2.17.0-bin.zip.sha512 beside the zip, and checked against
        # the downloaded file.
        sha512: cd14c9344cc91e9d328a4c4478d9686edc9e1065a0b558e345389a6241afcdfc29f927644cecaf1243a0db7e02113e4dd81ba2df44b65c75c8ec08cab3d405a1
      - name: java
        url: https://github.com/adoptium/temurin27-binaries/releases/download/jdk-27.0.1.1%2B4/OpenJDK27U-jre_x64_linux_hotspot_27.0.1.1_4.tar.gz
        # Eclipse Temurin JRE 27.0.1.1+4, Linux x64. Adoptium publishes a SHA-256 beside
        # the tarball (9e15835ca3451a0089aac2c3667c009bc2743b9cb15030a14c6f5ec05f8d5aaf);
        # the downloaded file matched it, and this SHA-512 was computed from that file.
        # JDK 27 or later is required: its TLS stack offers X25519MLKEM768 (JEP 527).
        sha512: 1313a6f61f86d193a9bd8d21b96856150547829e698f5011a6e3f21aed14504418d913bda2828b655aaad490699b16693a17ed6e8355bcd5972d23c4032429bd
  machine:
    className: ignite-small
    imageName: debian-13-cloud
```

`machine.className` and `machine.imageName` are placeholders: an operator overlays the names of
the banlieue `VMClass` and `VMImage` their cluster has. `stateClass` is `Stateless` for now
because the node's state lives on the VM's own disk, so a rebuild starts empty; it becomes
`VolumeBacked` once retained data disks land (roadmap 04).

What the Ignite builder (`crates/quartier-render/src/ignite.rs`) makes of it:

| Parameter | Lands in |
| --- | --- |
| `clusterName` | A user attribute `quartier.io/cluster-name` in `/etc/ignite/ignite.xml`, written by quick-xml; a value holding `#{` or `${` (Spring expression and placeholder openers) is refused ([ADR-0010](../adr/0010-closed-primitives-and-settings-file-refusals.md)) |
| `heapMiB` | `-Xms` and `-Xmx` in the `JVM_OPTS` environment of `ignite.service` |
| `dataRegionMiB` | The default data region's `maxSize`, in bytes |
| `persistence` | The default data region's `persistenceEnabled`; when on, the renderer also installs `ignite-activate.service` (below) |
| `walMode` | The data storage configuration's `walMode` |
| `thinClientPort` | The thin client connector's port (TLS 1.3 only, below), the readiness probe's port and the connection Secret's `port` and `thin-client` keys |

A customer may also write the first five in Ignite's own Spring XML, in a labelled ConfigMap the
instance names in `spec.settingsFrom`, or through `quartier instance from-settings`
([ADR-0015](../adr/0015-settings-file-ingest.md)). The settings ingest
(`crates/quartier-render/src/ingest.rs`) is this table read backwards: `maxSize` must be a whole
number of MiB, and anything the table does not list is refused, never dropped, including what
the builder sets itself. `heapMiB` is a JVM option, not XML, so it stays in `spec.values`. The
file never reaches the VM: the values taken from it are validated and rendered like any other.

The settings file also sets `clusterStateOnStart` to `ACTIVE`, but Ignite ignores it on a
persistent node's first start and leaves the cluster inactive. So when `persistence` is on, a
oneshot `ignite-activate.service` runs `control.sh --set-state ACTIVE --yes` against the node's
own thin client port on loopback, over TLS, retrying until the node answers.

The builder also sets what no parameter reaches
([ADR-0016](../adr/0016-tls-with-a-post-quantum-key-exchange-on-ignites-thin-client-port.md)):

- **Java.** The template must name an artifact `java`: a Temurin JRE tarball
  (`OpenJDK<major>U-jre_x64_linux_hotspot_<version>.tar.gz`) of major version 27 or later,
  or the template is refused, because an older JRE has no ML-KEM in its TLS stack. It is
  unpacked to `/opt/ignite/jre`, which every unit uses as `JAVA_HOME`; no `openjdk` package
  is installed.
- **Thin client TLS.** The connector has `sslEnabled` and an `SslContextFactory` with TLS 1.3
  as its only protocol, and the JVM runs with
  `-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1,secp384r1`, so the hybrid group is
  offered first and the classical ones only as a fallback. A plaintext client is refused.
- **The certificate.** A oneshot `ignite-tls.service`, which `ignite.service` requires, runs
  `keytool` to make an EC P-256 key and a self-signed `SHA256withECDSA` certificate for
  `CN=quartier-ignite`, valid 90 days, in the PKCS12 keystore
  `/var/lib/ignite/tls/node.p12` (directory mode `0700`, owned by `ignite`). The unit carries
  `ConditionPathExists=!/var/lib/ignite/tls/node.p12`, so it does nothing once the keystore
  exists. The keystore password is a fixed constant in the builder, not a secret: the
  directory's mode protects the key, which never leaves the VM. The certificate is given to
  no client, so it does not authenticate the node (threat model R-10).
- **Discovery and communication** bind `127.0.0.1`: a single node's internal traffic never
  leaves the VM.

A settings file cannot change any of this: the ingest refuses `sslEnabled`,
`useIgniteSslContextFactory`, `sslContextFactory` and `sslClientAuth` as set by the template.

All three units run as the `ignite` system user, never root, with the renderer's fixed
hardening block.

| Field | Required | Meaning |
| --- | --- | --- |
| `version` | yes | The template's semantic version. An instance pins it exactly; an upgrade is a replacement ([ADR-0005](../adr/0005-cattle-vms-rebuilt-at-least-weekly.md)) |
| `description` | no | One line for catalogues |
| `license` | no | SPDX expression of the application the template installs |
| `stateClass` | yes | `Stateless`, `VolumeBacked` (a retained data disk outlives each VM) or `Clustered` (ordinal members rebuilt one at a time) |
| `parameters` | no | What a customer may set. Nothing else is accepted |
| `workload` | yes | What the template runs |
| `machine` | yes | The banlieue shape of the VM |

### Parameters

A parameter is flat (one struct, not one variant per type) so the CRD schema stays structural;
`quartier-schema` refuses a parameter whose fields do not fit its `type`.

| Field | Applies to | Meaning |
| --- | --- | --- |
| `name` | all | The key in an instance's `values`: `^[a-z][a-zA-Z0-9]{0,62}$` |
| `type` | all | `Bool`, `Int`, `Enum`, `String` or `List` |
| `description` | all | Help for the customer |
| `minimum`, `maximum` | `Int`, `List` of `Int` | Inclusive bounds |
| `values` | `Enum`, `List` of `Enum` | The allowed values, exactly |
| `pattern` | `String`, `List` of `String` | A pattern the whole value must match (anchored as `^(?:pattern)$`), at most 1024 bytes. The controller runs it on Rust's linear-time `regex` crate, the generated admission policy on the API server's RE2; syntax whose meaning differs between the two (`\d`, `\w`, `\s`, `\b`, their negations, the `x` flag) is refused, so write `[0-9]` rather than `\d` |
| `maxLength` | `String`, `List` of `String` | Maximum length in bytes; required for strings |
| `items` | `List` | The element type: `Int`, `String` or `Enum` (a `List` of `Bool` or of `List` is refused) |
| `maxItems` | `List` | Maximum number of elements; required for lists |
| `default` | all | The value when the instance sets none; it must pass the parameter's own rules |
| `required` | all | The instance must set it |
| `locked` | all | The default is the only accepted value: visible to the customer, not theirs to change. Needs a default |

A parameter with neither `default` nor `required: true` is refused when the template is checked,
so every parameter has a value after validation; a required parameter with a default is refused
too, since the default could never apply. A `String` with no `maxLength`, or a `List` with no
`maxItems`, is refused: there is no unbounded customer input. A field that does not fit the
type (`pattern` on an `Int`, say) is refused rather than ignored, and every string value, whatever
its pattern, is refused if it holds a control character, a line or paragraph separator, or a
bidirectional override (`crates/quartier-schema/src/rules.rs`).

`check_template` reports every problem it finds, each naming the parameter and the rule, and
never the value.

### Workload

| Field | Meaning |
| --- | --- |
| `kind` | The workload builder in `quartier-render`, from a closed set. Today: `Ignite` (Apache Ignite 2.x, one server node, roadmap 15; `crates/quartier-render/src/ignite.rs`). A new kind is Rust code, not a template field |
| `artifacts[]` | Downloads the workload needs: `name` (what the builder refers to, for Ignite `distribution` and `java`), `url` (`https://` only), `sha512` (lowercase hex). Fetched with `curl` restricted to https and checked with `sha512sum --check` before use; `runcmd` starts with `set -e`, so a mismatch stops the boot. Only then does the builder unpack it, if it says so, into a directory the workload declares, with a fixed argv: a zip with `unzip -q -o`, a gzip tarball with `tar --extract --gzip --no-same-owner --strip-components <n>` (at most 4; GNU tar refuses `..` members, and every file stays owned by root). The template chooses neither the method nor the target |
| `packages[]` | Distribution packages installed at first boot. Platform-chosen, never customer-settable |

`artifacts` and `packages` are the interim install path until per-template images exist
(roadmap 08, [ADR-0009](../adr/0009-interim-first-boot-install.md)).

### Machine

| Field | Meaning |
| --- | --- |
| `className` | The banlieue `VMClass`: CPU, memory, disk |
| `imageName` | The banlieue `VMImage`; it must boot cloud-init |

A customer never chooses either. A bigger machine is a different template version (or, later,
a bounded parameter the template maps to one of its classes).

## AppInstance

The example instance, `examples/apache-ignite/appinstance.yaml`:

```yaml
apiVersion: quartier.io/v1alpha1
kind: AppInstance
metadata:
  name: orders-cache
  namespace: default
spec:
  templateRef:
    name: apache-ignite
    version: 2.17.0-2
  values:
    clusterName: orders
    heapMiB: 2048
    dataRegionMiB: 1024
    persistence: true
    walMode: LOG_ONLY
```

| Field | Meaning |
| --- | --- |
| `templateRef.name` | The `AppTemplate`'s name |
| `templateRef.version` | The template version, exactly as its `spec.version` states it |
| `values` | Values for the template's parameters, by name. Any JSON value is stored as sent; the controller validates it on every reconcile, and the template's admission policy (`quartier template policy`, installed with the template, ADR-0012) refuses an invalid value at the API server before it is stored |

There is no other field. An instance cannot name packages, files, images, machine classes,
cloud-config or commands; all of that is the template's. In the example, `thinClientPort` is
locked at 10800 and is left out. Setting a locked parameter to anything
but its default, or a key the template does not declare, is refused.

The status the controller writes is described in [Design](index.md#status-and-conditions).
