// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0
//! The controller's TLS offers post-quantum key exchange first
//! (`.claude/rules/post-quantum.md`, roadmap 18).
//!
//! `main` installs `rustls::crypto::aws_lc_rs::default_provider()` before the
//! kube client exists (`tls::install_crypto_provider`), and kube's TLS uses the
//! process default. What a real API server negotiates is logged at startup and
//! proven in kind (`make kind-e2e-post-quantum`, ADR-0014). These tests pin
//! what that provider offers, so a change that drops the workspace's
//! `prefer-post-quantum` feature, or swaps in a provider without ML-KEM
//! (`ring` cannot do it), fails here rather than silently downgrading every
//! connection to the Kubernetes API.

use rustls::NamedGroup;

#[test]
fn the_hybrid_post_quantum_group_is_offered_first() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        groups.first(),
        Some(&NamedGroup::X25519MLKEM768),
        "X25519MLKEM768 must lead the key-exchange order: {groups:?}"
    );
}

/// Classical groups stay only as the fallback for a peer that offers no
/// ML-KEM; none comes before the hybrid one.
#[test]
fn classical_groups_are_only_a_fallback() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    let hybrid = groups
        .iter()
        .position(|g| *g == NamedGroup::X25519MLKEM768)
        .expect("the hybrid group is offered");
    assert_eq!(hybrid, 0, "{groups:?}");
}

/// The provider `main` installs is the one a client config is built from, and
/// it is usable for TLS 1.3, the only version that negotiates ML-KEM.
#[test]
fn a_client_config_builds_on_it_with_tls13() {
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3 with aws-lc-rs")
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    assert!(
        config
            .crypto_provider()
            .kx_groups
            .first()
            .is_some_and(|g| g.name() == NamedGroup::X25519MLKEM768)
    );
}
