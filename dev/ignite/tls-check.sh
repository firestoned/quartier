#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, quartier
# SPDX-License-Identifier: Apache-2.0
#
# By hand, never in CI (it downloads a few hundred MB and needs systemd in podman): render
# the apache-ignite example's user-data with the repo's own CLI, boot it with real cloud-init
# and systemd in a rootless podman container (dev/ignite/Containerfile), then check the live
# node:
#   1. ignite.service is active and the node started; ignite-activate succeeded and
#      `control.sh --state` over TLS 1.3 reports the cluster ACTIVE;
#   2. the thin-client port (10800) negotiates X25519MLKEM768, forced and by default;
#   3. a plaintext client gets no thin-client handshake;
#   4. TLS 1.2 is refused;
#   5. the controller's own readiness probe (ADR-0017) passes against the active node,
#      reports it not serving once the cluster is deactivated, and passes again once it is
#      reactivated (a cargo test, crates/quartier-controller/tests/ignite_probe_live.rs).
# Prints PASS/FAIL per check and exits non-zero on any FAIL. It never prints the user-data,
# the values or the node's logs.
#
# Usage: [QUARTIER_CLI=target/debug/quartier] [CONTAINER_CLI=podman] [IGNITE_CHECK_KEEP=1]
#        [IGNITE_CHECK_TIMEOUT=2400] [IGNITE_TLS_PASSWORD=...] [CARGO=cargo]
#        dev/ignite/tls-check.sh
# IGNITE_CHECK_KEEP=1 leaves the container running for inspection (podman exec -it <name> bash).
set -euo pipefail

cd "$(dirname "$0")/../.."
start=$(date +%s)
cli="${QUARTIER_CLI:-target/debug/quartier}"
ccli="${CONTAINER_CLI:-podman}"
template="examples/apache-ignite/apptemplate.yaml"
instance="examples/apache-ignite/appinstance.yaml"
image="localhost/quartier-ignite-check:dev"
name="quartier-ignite-check-$$"
timeout_s="${IGNITE_CHECK_TIMEOUT:-2400}"
port=10800
keystore=/var/lib/ignite/tls/node.p12
tmp=$(mktemp -d)
failures=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }
die() { echo "FAIL: $*"; exit 1; }
elapsed() { echo "$(($(date +%s) - start))s"; }
cleanup() {
  if [ "${IGNITE_CHECK_KEEP:-}" = 1 ]; then
    echo "kept: container $name (podman rm -f $name when done)"
  else
    "$ccli" rm -f -t 5 "$name" >/dev/null 2>&1 || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

# --systemd=always is podman's: docker cannot boot systemd as PID 1 this way.
[ "$(basename "$ccli")" = podman ] || die "CONTAINER_CLI=$ccli: this check needs podman (systemd as PID 1)"
[ -x "$cli" ] || die "no CLI at $cli (cargo build -p quartier-cli, or set QUARTIER_CLI)"

# ----- Render: the CLI's output, byte for byte, is the seed -----------------------------
mkdir -p "$tmp/seed"
"$cli" template render "$template" --values "$instance" --dry-run > "$tmp/seed/user-data" ||
  die "the CLI does not render $template with $instance"
printf 'instance-id: quartier-ignite-check\n' > "$tmp/seed/meta-data"
chmod 0755 "$tmp" "$tmp/seed"
chmod 0644 "$tmp/seed/user-data" "$tmp/seed/meta-data"
echo "rendered: $template with $instance ($(wc -c < "$tmp/seed/user-data") bytes, sha256 $(sha256sum "$tmp/seed/user-data" | cut -c1-16)...)"

# ----- Boot ------------------------------------------------------------------------------
"$ccli" build -q -t "$image" -f dev/ignite/Containerfile dev/ignite >/dev/null
# Container-only: CAP_SYS_ADMIN inside the container's user namespace, which is what lets
# the container's systemd build the mount, UTS and device namespaces the units' hardening
# asks for (PrivateTmp, PrivateDevices, ProtectSystem, ProtectKernel*, ProtectHostname),
# as PID 1 on a VM can. The rendered units are run unmodified.
"$ccli" run -d --name "$name" --hostname quartier-ignite-check --systemd=always \
  --cap-add SYS_ADMIN \
  -v "$tmp/seed:/var/lib/cloud/seed/nocloud:ro,Z" \
  "$image" >/dev/null
x() { "$ccli" exec "$name" "$@"; }
echo "booted: container $name, waiting for cloud-init (up to ${timeout_s}s)"

# `--wait` prints progress dots on the status line, so the status is matched anywhere.
ci_status=$(timeout "$timeout_s" "$ccli" exec "$name" cloud-init status --wait 2>/dev/null | grep -Eo 'status: [a-z]+' | tail -n1 | cut -d' ' -f2 || true)
if [ "$ci_status" = "done" ]; then
  # `status --long` exits 2 on "degraded done" (recoverable errors): only its line is wanted.
  extended=$({ x cloud-init status --long 2>/dev/null || true; } | grep -E '^extended_status:' || true)
  pass "cloud-init finished: ${extended:-status: done} ($(elapsed))"
else
  fail "cloud-init status '${ci_status:-timeout}' ($(elapsed)); failed units: $(x systemctl list-units --failed --plain --no-legend 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
fi

# ignite-activate is a oneshot that retries until the node answers: wait for its result.
activate_result=""
deadline=$(($(date +%s) + 300))
while [ "$(date +%s)" -lt "$deadline" ]; do
  exited=$(x systemctl show -p ExecMainExitTimestampMonotonic --value ignite-activate.service 2>/dev/null || true)
  activate_result=$(x systemctl show -p Result --value ignite-activate.service 2>/dev/null || true)
  active=$(x systemctl is-active ignite-activate.service 2>/dev/null || true)
  if [ -n "$exited" ] && [ "$exited" != 0 ] && [ "$active" != activating ] && [ "$active" != activating-auto-restart ]; then
    break
  fi
  sleep 5
done

# ----- 1. The node runs and the cluster is ACTIVE ----------------------------------------
if [ "$(x systemctl is-active ignite.service 2>/dev/null || true)" = active ]; then
  pass "ignite.service is active"
else
  fail "ignite.service is $(x systemctl is-active ignite.service 2>/dev/null || true) (Result $(x systemctl show -p Result --value ignite.service 2>/dev/null || true), exit $(x systemctl show -p ExecMainStatus --value ignite.service 2>/dev/null || true))"
fi
if x journalctl -u ignite.service --no-pager -o cat 2>/dev/null | grep -q 'Ignite node started OK'; then
  pass "the node logged 'Ignite node started OK'"
else
  fail "the node never logged 'Ignite node started OK'"
fi
status=$(x systemctl show -p ExecMainStatus --value ignite-activate.service 2>/dev/null || true)
if [ "$activate_result" = success ] && [ "$status" = 0 ] && [ "${exited:-0}" != 0 ]; then
  pass "ignite-activate succeeded"
else
  fail "ignite-activate: Result '${activate_result}', exit '${status}', state $(x systemctl is-active ignite-activate.service 2>/dev/null || true)"
fi

# control.sh, as the ignite user, the way ignite-activate runs it, with its own work dir.
ignite_home=$(x sh -c 'ls -d /opt/ignite/apache-ignite-*-bin 2>/dev/null | head -n1' || true)
# The renderer's JAVA_HOME constant when the node has a java there (the JRE artifact);
# otherwise control.sh finds java on PATH (a distribution JRE package).
java_home=$(sed -nE 's/.*const JAVA_HOME: &str = "([^"]+)".*/\1/p' crates/quartier-render/src/ignite.rs | head -n1)
if [ -z "$java_home" ] || ! x test -x "$java_home/bin/java"; then java_home=""; fi
control() {
  x runuser -u ignite -- env IGNITE_HOME="$ignite_home" ${java_home:+JAVA_HOME="$java_home"} \
    IGNITE_WORK_DIR=/tmp/quartier-ignite-check-work \
    CONTROL_JVM_OPTS="-Xms64m -Xmx256m -Djava.net.preferIPv4Stack=true" \
    timeout 90 "$ignite_home/bin/control.sh" --host 127.0.0.1 --port "$port" "$@"
}
x install -d -o ignite -g ignite -m 0700 /tmp/quartier-ignite-check-work >/dev/null 2>&1 || true

# The keystore password is a constant of the renderer (the keystore guards nothing the
# node's file permissions do not already); IGNITE_TLS_PASSWORD overrides it.
password="${IGNITE_TLS_PASSWORD:-$(sed -nE 's/.*const [A-Z_]*PASSWORD[A-Z_]*: &str = "([^"]+)".*/\1/p' crates/quartier-render/src/ignite.rs | head -n1)}"
tls_state_ok=0
if ! x test -f "$keystore"; then
  fail "no keystore at $keystore (the node was not set up for TLS)"
elif [ -z "$password" ]; then
  fail "no keystore password: no *PASSWORD* constant in crates/quartier-render/src/ignite.rs (or set IGNITE_TLS_PASSWORD)"
else
  pass "keystore present at $keystore"
fi
if [ -z "$ignite_home" ]; then
  fail "no Ignite under /opt/ignite: cannot run control.sh"
elif x test -f "$keystore" && [ -n "$password" ]; then
  out=$(control --keystore-type PKCS12 --keystore "$keystore" --keystore-password "$password" \
    --truststore-type PKCS12 --truststore "$keystore" --truststore-password "$password" \
    --ssl-protocol TLSv1.3 --state 2>&1) && rc=0 || rc=$?
  if [ "$rc" = 0 ] && grep -Eq 'Cluster (state: ACTIVE|is active)' <<<"$out"; then
    tls_state_ok=1
    pass "control.sh --state over TLS 1.3: cluster ACTIVE"
  else
    fail "control.sh --state over TLS 1.3 (exit $rc): $(grep -Eo 'Cluster state: [A-Z_]+|Cluster is [a-z]+|SSL[A-Za-z]*Exception|Connection refused|Failed to [a-z ]+' <<<"$out" | head -n1)"
  fi
fi

# ----- 2. X25519MLKEM768 on the thin-client port -----------------------------------------
s_client() { x sh -c "timeout 20 openssl s_client -connect 127.0.0.1:$port $* </dev/null 2>&1" || true; }
group() { grep -Eo 'Negotiated TLS1.3 group: [A-Za-z0-9_]+' <<<"$1" | head -n1; }
echo "client: $(x openssl version 2>/dev/null || echo 'no openssl')"
out=$(s_client -tls1_3 -groups X25519MLKEM768)
if grep -q 'Negotiated TLS1.3 group: X25519MLKEM768' <<<"$out"; then
  tls13_ok=1
  pass "TLS 1.3 with -groups X25519MLKEM768: negotiated X25519MLKEM768"
else
  tls13_ok=0
  fail "TLS 1.3 with -groups X25519MLKEM768: $(group "$out" || true)$(grep -Eo 'Cipher is \(NONE\)|alert [a-z ]+|errno=[0-9]+|wrong version number|connect:[A-Za-z ]+' <<<"$out" | head -n1)"
fi
out=$(s_client)
if grep -q 'Negotiated TLS1.3 group: X25519MLKEM768' <<<"$out"; then
  pass "default client groups: negotiated X25519MLKEM768"
else
  fail "default client groups: '$(group "$out" || true)', not X25519MLKEM768 $(grep -Eo 'Protocol *: *[A-Za-z0-9.]+|Cipher is \(NONE\)|wrong version number' <<<"$out" | head -n1)"
fi

# ----- 3. No plaintext thin-client handshake ---------------------------------------------
# A thin-client handshake (version 1.0.0, client code 2) over raw TCP. A thin-client answer
# is a little-endian length then a success byte (0 or 1); a TLS alert or a closed socket is
# not. Only meaningful if the port accepts TCP at all, which the check proves first.
raw=$(x bash -c "exec 3<>/dev/tcp/127.0.0.1/$port || exit 7
  printf '\x08\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x02' >&3
  timeout 10 head -c 5 <&3 | od -An -tx1 | tr -d ' \n'" 2>/dev/null) && rc=0 || rc=$?
if [ "$rc" = 7 ]; then
  fail "port $port does not accept TCP: the plaintext check proves nothing"
else
  len=-1
  if [[ "$raw" =~ ^[0-9a-f]{10}$ ]]; then len=$((16#${raw:6:2}${raw:4:2}${raw:2:2}${raw:0:2})); fi
  if [ "$len" -ge 1 ] && [ "$len" -lt 1048576 ] && { [ "${raw:8:2}" = 00 ] || [ "${raw:8:2}" = 01 ]; }; then
    fail "a plaintext thin-client handshake got a thin-client answer (success byte ${raw:8:2})"
  else
    pass "a plaintext thin-client handshake got no thin-client answer (${#raw} hex chars back${raw:+, first bytes ${raw:0:10}})"
  fi
fi
if [ -n "$ignite_home" ]; then
  out=$(control --state 2>&1) && rc=0 || rc=$?
  if [ "$rc" = 0 ] && grep -Eq 'Cluster (state: |is )' <<<"$out"; then
    fail "control.sh --state without TLS reached the node: $(grep -Eo 'Cluster state: [A-Z_]+|Cluster is [a-z]+' <<<"$out" | head -n1)"
  elif [ "$tls_state_ok" = 1 ] || [ "$tls13_ok" = 1 ]; then
    pass "control.sh --state without TLS fails (exit $rc) while TLS answers"
  else
    fail "control.sh --state without TLS fails (exit $rc), but nothing answers over TLS either"
  fi
fi

# ----- 4. TLS 1.2 refused ----------------------------------------------------------------
out=$(s_client -tls1_2)
if grep -Eq 'Protocol *: *TLSv1\.2|New, TLSv1\.2' <<<"$out" && ! grep -q 'Cipher is (NONE)' <<<"$out"; then
  fail "TLS 1.2 was negotiated"
elif [ "$tls13_ok" = 1 ]; then
  pass "TLS 1.2 refused while TLS 1.3 is served"
else
  fail "TLS 1.2 not negotiated, but TLS 1.3 is not served either"
fi

# ----- 5. The controller's readiness probe ------------------------------------------------
# The controller's code, as the ignored test binary, copied into the container (the build
# host and the container are both Debian 13) and run against the port on loopback: a rootless
# container has no address the host can reach.
cargo_cli="${CARGO:-cargo}"
probe_bin=$("$cargo_cli" test -q --no-run -p quartier-controller --test ignite_probe_live \
  --message-format=json 2>/dev/null | grep -Eo '"executable":"[^"]*ignite_probe_live[^"]*"' |
  cut -d'"' -f4 | tail -n1 || true)
if [ -n "$probe_bin" ] && "$ccli" cp "$probe_bin" "$name:/tmp/quartier-probe-live" >/dev/null 2>&1; then
  published="127.0.0.1:$port"
else
  published=""
fi
probe() {
  x env QUARTIER_IGNITE_PROBE="$published" QUARTIER_IGNITE_PROBE_EXPECT="$1" \
    /tmp/quartier-probe-live --ignored >/dev/null 2>&1
}
set_state() {
  control --keystore-type PKCS12 --keystore "$keystore" --keystore-password "$password" \
    --truststore-type PKCS12 --truststore "$keystore" --truststore-password "$password" \
    --ssl-protocol TLSv1.3 --set-state "$1" --yes >/dev/null 2>&1
}
if [ -z "$published" ]; then
  fail "no probe test binary in the container (cargo test --no-run -p quartier-controller --test ignite_probe_live)"
elif [ "$tls_state_ok" != 1 ]; then
  fail "the cluster is not ACTIVE over TLS: the probe has nothing to read"
else
  if probe serving; then
    pass "the controller's probe: serving (active cluster, X25519MLKEM768)"
  else
    fail "the controller's probe does not see the active node as serving"
  fi
  if set_state INACTIVE && probe not-serving; then
    pass "the controller's probe: not serving once the cluster is deactivated"
  else
    fail "the controller's probe does not report a deactivated cluster as not serving"
  fi
  if set_state ACTIVE && probe serving; then
    pass "the controller's probe: serving again once the cluster is reactivated"
  else
    fail "the controller's probe does not see the reactivated cluster as serving"
  fi
fi

echo "elapsed: $(elapsed)"
if [ "$failures" -gt 0 ]; then
  echo "FAIL: $failures check(s) failed"
  exit 1
fi
echo "PASS: every check"
