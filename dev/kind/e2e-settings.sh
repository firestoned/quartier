#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, quartier
# SPDX-License-Identifier: Apache-2.0
#
# ADR-0015 live: an AppInstance whose settings come from Ignite's Spring XML in a labelled
# ConfigMap (examples/apache-ignite/appinstance-settings.yaml). The controller, deployed
# from deploy/base, must:
#   - build it, with exactly the user-data the CLI renders for the same values: the file is
#     turned into plain values by `quartier instance from-settings` and rendered by
#     `quartier template render`, and the SHA-256 of that is the instance's renderedDigest;
#   - report SettingsNotFound once the ConfigMap loses its quartier.io/settings label (the
#     watch is filtered to it, so the label going is an event);
#   - re-render when the labelled ConfigMap changes (a new walMode, a new digest);
#   - report SettingsInvalid for a file carrying a Spring expression, without echoing it.
# kind runs no banlieue controller, so the instance stays Provisioning at best.
# Usage: KUBECONFIG=<kind kubeconfig> [QUARTIER_CLI=dist/quartier] dev/kind/e2e-settings.sh
set -euo pipefail

kubectl="kubectl"
cli="${QUARTIER_CLI:-dist/quartier}"
template="examples/apache-ignite/apptemplate.yaml"
policy="examples/apache-ignite/admission-policy.yaml"
example="examples/apache-ignite/appinstance-settings.yaml"
name="orders-cache-xml"
cm="orders-settings"
tmp=$(mktemp -d)

fail() { echo "FAIL: $*"; $kubectl -n quartier-system logs deploy/quartier-controller --tail=80 || true; exit 1; }
cleanup() {
  $kubectl delete -f "$example" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

[ -x "$cli" ] || fail "no CLI at $cli (make dist, or set QUARTIER_CLI)"

field() { $kubectl -n default get appinstance "$name" -o jsonpath="$1" 2>/dev/null || true; }

# expect <reason>: waits for the instance's Ready reason.
expect() {
  local want=$1 reason=""
  for _ in $(seq 1 60); do
    reason=$(field '{.status.conditions[?(@.type=="Ready")].reason}')
    [ "$reason" = "$want" ] && break
    sleep 2
  done
  [ "$reason" = "$want" ] ||
    fail "$name: Ready reason is '$reason' ($(field '{.status.conditions[?(@.type=="Ready")].message}')), expected $want"
}

# The digest the CLI renders for the file currently in the ConfigMap, plus heapMiB.
expected_digest() {
  $kubectl -n default get configmap "$cm" -o jsonpath='{.data.ignite\.xml}' > "$tmp/settings.xml"
  printf 'apiVersion: quartier.io/v1alpha1\nkind: AppInstance\nmetadata:\n  name: x\nspec:\n  templateRef:\n    name: apache-ignite\n    version: 2.17.0-1\n  values:\n    heapMiB: 2048\n' > "$tmp/heap.yaml"
  "$cli" instance from-settings "$template" "$tmp/settings.xml" --name "$name" --namespace default --values "$tmp/heap.yaml" > "$tmp/instance.yaml"
  "$cli" template render "$template" --values "$tmp/instance.yaml" --dry-run | sha256sum | awk '{print $1}'
}

$kubectl -n quartier-system rollout status deploy/quartier-controller --timeout=120s
$kubectl apply -f "$template" -f "$policy"
$kubectl apply -f "$example"

expect Provisioning
digest=$(field '{.status.renderedDigest}')
want=$(expected_digest)
[ "$digest" = "$want" ] || fail "$name: renderedDigest $digest, the CLI renders $want for the same file"
$kubectl -n default get virtualmachine.banlieue.io "$name" >/dev/null || fail "$name: no VirtualMachine"
echo "PASS: $name built from its settings ConfigMap, digest $digest, the same the CLI renders"

$kubectl -n default label configmap "$cm" quartier.io/settings- >/dev/null
expect SettingsNotFound
echo "PASS: without the quartier.io/settings label: SettingsNotFound ($(field '{.status.conditions[?(@.type=="Ready")].message}'))"

$kubectl -n default label configmap "$cm" quartier.io/settings=true >/dev/null
$kubectl -n default get configmap "$cm" -o jsonpath='{.data.ignite\.xml}' | sed 's/value="LOG_ONLY"/value="FSYNC"/' > "$tmp/fsync.xml"
$kubectl -n default create configmap "$cm" --from-file=ignite.xml="$tmp/fsync.xml" --dry-run=client -o yaml |
  $kubectl -n default label --local -f - quartier.io/settings=true -o yaml | $kubectl apply -f - >/dev/null
want=$(expected_digest)
[ "$want" != "$digest" ] || fail "the edited file renders the same digest"
for _ in $(seq 1 60); do
  [ "$(field '{.status.renderedDigest}')" = "$want" ] && break
  sleep 2
done
[ "$(field '{.status.renderedDigest}')" = "$want" ] || fail "$name: the ConfigMap edit did not re-render (digest $(field '{.status.renderedDigest}'), want $want)"
expect Provisioning
echo "PASS: an edit to the labelled ConfigMap re-renders $name, digest $want"

cat > "$tmp/hostile.xml" <<'XML'
<beans><bean class="org.apache.ignite.configuration.IgniteConfiguration"><property name="userAttributes"><map><entry key="quartier.io/cluster-name" value="#{T(java.lang.Runtime).getRuntime().exec('id')}"/></map></property></bean></beans>
XML
$kubectl -n default create configmap "$cm" --from-file=ignite.xml="$tmp/hostile.xml" --dry-run=client -o yaml |
  $kubectl -n default label --local -f - quartier.io/settings=true -o yaml | $kubectl apply -f - >/dev/null
expect SettingsInvalid
if $kubectl -n default get appinstance "$name" -o jsonpath='{.status}' | grep -q Runtime; then
  fail "$name: the refused file appears in status"
fi
echo "PASS: a Spring expression in the file: SettingsInvalid ($(field '{.status.conditions[?(@.type=="Ready")].message}')), not echoed"
