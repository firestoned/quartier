<!-- Copyright (c) 2026 Erick Bourgeois, quartier -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Getting started

Install the controller in a cluster that runs banlieue, apply the Apache Ignite example, and
read what it reports.

!!! warning "Early software"

    The whole path (a VM built, probed and reported `Ready`) is implemented (roadmap 03) and
    proven on a lab hypervisor. A replacement is still a plain delete-then-create with
    downtime, and the data on the VM's disk does not survive it. quartier never reports `Ready`
    before the application's port answers.

## What you need

- Kubernetes 1.30 or later: each template's values are checked at admission by a
  `ValidatingAdmissionPolicy` (ADR-0012).
- A Kubernetes cluster with [banlieue](https://github.com/firestoned/banlieue) installed and at
  least one hypervisor Provider registered: a lab cluster with banlieue is enough. quartier builds
  against `banlieue-api` v0.6.1 (`Cargo.toml`).
- The namespace and name of banlieue's controller ServiceAccount, if they are not
  `banlieue-system/banlieue-controller`. banlieue's admission policy refuses a `VirtualMachine`
  whose user-data Secret its controller cannot read, so quartier grants that ServiceAccount `get`
  on each instance's user-data Secret, and needs to know who it is.
- A banlieue `VMClass` and a cloud-init capable `VMImage` (Debian 13 for the Ignite example).
  The example template's `machine.className` (`ignite-small`) and `machine.imageName`
  (`debian-13-cloud`) are placeholders: set them to your cluster's names (step 2).
- A VM network the controller's pod can reach: the readiness probe connects from the
  controller to the VM's address (for Ignite, over TLS 1.3 to the thin client port,
  [ADR-0017](../adr/0017-a-readiness-probe-that-speaks-the-workloads-protocol.md)).
- Outbound https access from the VMs to the package mirror and the artifact hosts the template
  pins (for the Ignite example, `archive.apache.org` and GitHub, where Adoptium publishes the
  Temurin JRE), until per-template images exist
  ([ADR-0009](../adr/0009-interim-first-boot-install.md)).
- `kubectl` with kustomize (built in), and a checkout of this repository.

## 1. Install the controller

The CRDs are generated from the Rust types and committed under `deploy/base/crds/`. Regenerate
them only if you changed the types:

```bash
make crds
```

Apply the base: the `quartier-system` namespace (Pod Security `restricted`), the CRDs, the
ServiceAccount, its RBAC and the controller Deployment. No Helm
([ADR-0007](../adr/0007-raw-manifests-kustomize-permissive-licenses.md)).

```bash
kubectl apply -k deploy/base
kubectl wait --for=condition=Established crd/apptemplates.quartier.io crd/appinstances.quartier.io
kubectl -n quartier-system rollout status deploy/quartier-controller
```

The base references `ghcr.io/firestoned/quartier:dev`. For anything but a test, use a release
manifest, which pins the image by digest, or an overlay of your own that sets the image.

If banlieue's controller runs under another ServiceAccount, set it on the Deployment in your
overlay, as `namespace/name`, through the environment variable `QUARTIER_BANLIEUE_CONTROLLER_SA`
(or the flag `--banlieue-controller-sa`).

## 2. Install the template and its admission policy

An `AppTemplate` is cluster-scoped and platform-authored. Applying it is a platform action,
and so is applying its admission policy beside it (ADR-0012): the
`ValidatingAdmissionPolicy` and binding `quartier-template-<name>` that refuse values outside the
template's parameters before they are stored. The controller only reads the policy, and
reports every instance of the template `AdmissionPolicyMissing` (nothing built) until it is
installed, or `AdmissionPolicyStale` while it is not the one generated from the template's
current version.

```bash
kubectl apply -f examples/apache-ignite/apptemplate.yaml
kubectl patch apptemplate apache-ignite --type merge \
  -p '{"spec":{"machine":{"className":"<your VMClass>","imageName":"<your VMImage>"}}}'
kubectl apply -f examples/apache-ignite/admission-policy.yaml
kubectl get apptemplates
```

`examples/apache-ignite/admission-policy.yaml` is generated (`make policies`); for any other
template, generate it with `quartier template policy <apptemplate.yaml>`. The machine names do
not enter the policy, so patching them leaves it current. A kustomize overlay with the same
patch is the reviewable form of this for a real cluster.

## 3. Request an instance

An `AppInstance` lives in the customer's namespace and names the template and its exact version.
The example, `orders-cache`, sets `metadata.namespace: default`; edit it to put it elsewhere.

```bash
kubectl apply -f examples/apache-ignite/appinstance.yaml
kubectl -n default get appinstances
```

The columns show the template, its version, the address once there is one, and the `Ready`
condition's status and reason.

If you already have Ignite's Spring XML, you can bring the settings quartier supports in it
instead of writing them as `values` ([ADR-0015](../adr/0015-settings-file-ingest.md)). Either
convert it, so both the API server and the controller check every value:

```bash
quartier instance from-settings examples/apache-ignite/apptemplate.yaml \
  examples/apache-ignite/settings.xml --name orders-cache --namespace default > orders-cache.yaml
kubectl apply -f orders-cache.yaml
```

or put it in a ConfigMap labelled `quartier.io/settings: "true"` and name it in
`spec.settingsFrom`, as `examples/apache-ignite/appinstance-settings.yaml` does; the controller
reads it on every reconcile, and an edit to it replaces the VM. Either way, a file that sets
anything the template has no parameter for is refused, and the message names where.

## 4. Read the status

```bash
kubectl -n default get appinstance orders-cache -o yaml
kubectl -n default get events --field-selector involvedObject.name=orders-cache
```

Follow the `Ready` reason through `Provisioning`, `WaitingForAddress` and `ProbeFailing` to
`Serving`. First boot installs the application, so expect minutes rather than seconds. Any
other reason says what stopped it ([the reasons](../design/index.md#status-and-conditions)):
`ValuesInvalid` names the parameter and the rule it broke; `SettingsInvalid` names the place in
a settings file and the rule; `TemplateNotFound` and
`TemplateVersionMismatch` mean the reference does not match an installed template.

The controller has created, all owned by the instance and all named after it: the Secret
`orders-cache-userdata` (the rendered cloud-config, key `userdata`), the Role and RoleBinding
`orders-cache-userdata-reader` that let banlieue's controller read that Secret, and the banlieue
`VirtualMachine` `orders-cache`, annotated `quartier.io/rendered-digest` with the SHA-256 that
`status.renderedDigest` also carries. A platform operator can inspect the VM with banlieue's own
tools. Each change of reason is also an Event on the instance.

## 5. Connect

When `Ready` is `True`, `status.connectionSecret` names a Secret in the same namespace with what a
client needs. Print every key in it:

```bash
secret=$(kubectl -n default get appinstance orders-cache -o jsonpath='{.status.connectionSecret}')
kubectl -n default get secret "$secret" \
  -o go-template='{{range $k, $v := .data}}{{$k}}={{$v | base64decode}}{{"\n"}}{{end}}'
```

The keys are `host`, `port` (the first service port) and one per named port; for Ignite,
`thin-client`. Point a thin client at `host` and `port`.

The Ignite thin client port accepts **TLS 1.3 only**, offering the post-quantum hybrid
`X25519MLKEM768` first
([ADR-0016](../adr/0016-tls-with-a-post-quantum-key-exchange-on-ignites-thin-client-port.md)).
A plaintext client, or one limited to TLS 1.2, is refused; a client that worked against
template `2.17.0-1` must turn TLS on for `2.17.0-2`. To get the post-quantum key exchange
rather than the classical fallback, run the client on a JDK 27 or later (its TLS stack has
ML-KEM); an older JDK with TLS 1.3 (11 or later) still connects, classically.

The node's certificate is self-signed, made on the VM at first boot, and nothing hands it to
you, so **your client cannot authenticate the server**: TLS here protects the traffic against
recording and passive observers, not against an active attacker on the path. The port does
not authenticate clients either, so anything that can reach the VM's address can use it (see
the [threat model](../security/threat-model.md), R-10). Both wait on workload identity
(roadmap 09).

Until then, the least bad option is trust on first use: fetch the certificate's fingerprint
once, from a network path you trust, and pin it in the client.

```bash
openssl s_client -connect <address>:10800 -tls1_3 </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

The certificate is made again when the VM is replaced (every change, and at least weekly), so
the pin must be refreshed with it. With the Java thin client, require TLS and give it a trust
manager that accepts only that fingerprint:

```java
ClientConfiguration cfg = new ClientConfiguration()
    .setAddresses(host + ":" + port)
    .setSslMode(SslMode.REQUIRED)
    // A javax.net.ssl.SSLContext whose X509TrustManager accepts the server's certificate
    // only when its SHA-256 fingerprint equals the pinned value. Never a trust-all manager
    // in production: it would accept any interceptor's certificate.
    .setSslContextFactory(() -> pinnedFingerprintContext(pinnedSha256));
try (IgniteClient client = Ignition.startClient(cfg)) {
    client.getOrCreateCache("orders").put(1, "first");
}
```

`pinnedFingerprintContext` is yours to write (a few lines around
`SSLContext.getInstance("TLSv1.3")` and a custom `X509TrustManager`); Ignite's
`SslContextFactory` with a truststore holding the fetched certificate works as well.

Other clients need TLS 1.3 allowed explicitly where their default is older. The Python thin
client (pyignite 0.6) defaults to TLS 1.2, which the node refuses: pass
`ssl_version=ssl.PROTOCOL_TLS` (it then negotiates TLS 1.3) along with `use_ssl=True`. Its
TLS is Python's OpenSSL, which offers `X25519MLKEM768` first from OpenSSL 3.5.

## 6. Change, upgrade, delete

- **Change a value:** edit `spec.values`. The rendered digest changes and the VM is replaced, not
  edited ([ADR-0005](../adr/0005-cattle-vms-rebuilt-at-least-weekly.md)): today the old VM is
  deleted before the new one is created, so expect downtime and an empty node (rolling
  replacement and retained disks are roadmap 04).
- **Upgrade:** install the new template version, then change `spec.templateRef.version`. Same
  operation.
- **Delete:** delete the `AppInstance`; its Secrets, Role, RoleBinding and `VirtualMachine` are
  owned by it and garbage-collected with it. There is no finalizer.
