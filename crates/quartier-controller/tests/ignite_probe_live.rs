// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0
//! The controller's Ignite readiness probe against a real node (ADR-0017).
//!
//! Live, by hand: `dev/ignite/tls-check.sh` (`make ignite-tls-check`) boots the Ignite
//! example's user-data in a container, copies this test's binary into it and runs it with
//! `QUARTIER_IGNITE_PROBE=<host>:<port>` and `QUARTIER_IGNITE_PROBE_EXPECT` set to
//! `serving` or `not-serving`. Ignored by `cargo test`; it fails, never skips, when
//! either variable is missing.

use quartier_controller::decide::ProbeFailure;
use quartier_controller::probe;
use quartier_render::Probe;

#[test]
#[ignore = "live: needs an Ignite node, see dev/ignite/tls-check.sh"]
fn the_probe_reads_a_real_node() {
    let target = std::env::var("QUARTIER_IGNITE_PROBE")
        .expect("QUARTIER_IGNITE_PROBE=<host>:<port> names the node to probe");
    let expect = std::env::var("QUARTIER_IGNITE_PROBE_EXPECT")
        .expect("QUARTIER_IGNITE_PROBE_EXPECT is serving or not-serving");
    let (host, port) = target
        .rsplit_once(':')
        .expect("QUARTIER_IGNITE_PROBE is <host>:<port>");
    let port: u16 = port.parse().expect("a port number");
    let result = probe::run(host, port, Probe::IgniteThinClient);
    match expect.as_str() {
        "serving" => assert_eq!(result, Ok(())),
        "not-serving" => assert_eq!(result, Err(ProbeFailure::NotServing)),
        other => panic!("QUARTIER_IGNITE_PROBE_EXPECT={other}: serving or not-serving"),
    }
}
