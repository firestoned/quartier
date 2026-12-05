#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, quartier
# SPDX-License-Identifier: Apache-2.0
#
# Roadmap 18 live (ADR-0014): the controller, deployed from deploy/base, negotiates the
# hybrid post-quantum group X25519MLKEM768 with a real API server. At startup it completes
# one TLS handshake with the API server, using the configuration its kube client uses, and
# logs the group (crates/quartier-controller/src/tls.rs). This suite reads that line from
# the running pod and fails unless the group is X25519MLKEM768, so CI proves the
# negotiation itself and not only the provider's order (tests/post_quantum.rs).
#
# A failure here after a kind node image bump means that image's API server stopped
# offering the hybrid group: read its release notes before moving the pin.
# Usage: KUBECONFIG=<kind kubeconfig> dev/kind/e2e-post-quantum.sh
set -euo pipefail

kubectl="kubectl"
want='"tls_group":"X25519MLKEM768"'

logs() { $kubectl -n quartier-system logs deploy/quartier-controller 2>/dev/null || true; }
fail() { echo "FAIL: $*"; $kubectl -n quartier-system logs deploy/quartier-controller --tail=40 || true; exit 1; }

$kubectl -n quartier-system rollout status deploy/quartier-controller --timeout=120s

# The check runs once, right after the client is built: give a fresh pod a moment.
for _ in $(seq 1 30); do
  line=$(logs | grep -F 'Kubernetes API key exchange' || true)
  [ -n "$line" ] && break
  sleep 1
done
[ -n "$line" ] || fail "the controller logged no key exchange check within 30s"
echo "$line"
echo "$line" | grep -qF "$want" || fail "the controller did not negotiate X25519MLKEM768 with the API server"
echo "$line" | grep -q '"level":"INFO"' || fail "the key exchange line is not at info level"

echo "PASS: the controller negotiates X25519MLKEM768 with the kind API server"
