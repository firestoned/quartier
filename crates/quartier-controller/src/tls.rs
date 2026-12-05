// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! The key exchange the controller's TLS negotiates with the Kubernetes API
//! ([ADR-0014](../../../docs/adr/0014-post-quantum-cryptography.md), roadmap 18).
//!
//! [`install_crypto_provider`] makes rustls on `aws-lc-rs`, which offers `X25519MLKEM768`
//! first, the process default before any client exists; kube builds its TLS from that
//! default. [`api_server_group`] then completes one handshake with the API server, using the
//! configuration kube's own client uses, and returns the group the server chose, so the
//! controller can log whether its API traffic is post-quantum. It informs and never gates:
//! a classical server is the operator's to change.

use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use kube::client::ConfigExt;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, NamedGroup};

/// How long the handshake may take, connection included.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Makes rustls on `aws-lc-rs` the process default (a no-op when one is already installed).
/// `ring` is banned (`deny.toml`), so this is the only provider in the graph.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Whether `group` has a post-quantum half: one of the ML-KEM groups, alone or hybrid.
pub fn is_post_quantum(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM512
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

/// Why no group was learned. None of these carries a credential.
#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    /// The cluster URL is not `https://`.
    #[error("the API server URL is not https")]
    NotTls,
    /// The cluster URL has no host, or the host is no valid TLS server name.
    #[error("the API server URL has no usable host")]
    NoHost,
    /// kube could not build its TLS configuration from the kubeconfig.
    #[error("building the TLS configuration: {0}")]
    Config(#[from] kube::Error),
    /// The connection or the handshake failed (an untrusted certificate included).
    #[error("the TLS handshake: {0}")]
    Handshake(#[from] io::Error),
    /// The handshake finished without a key exchange group (it cannot in TLS 1.3).
    #[error("the handshake reported no key exchange group")]
    NoGroup,
}

/// The group the API server in `config` negotiates with the controller's TLS
/// configuration. Runs the blocking handshake off the async runtime.
pub async fn api_server_group(config: &kube::Config) -> Result<NamedGroup, ProbeError> {
    let url = &config.cluster_url;
    if url.scheme_str() != Some("https") {
        return Err(ProbeError::NotTls);
    }
    // An IPv6 literal comes back in brackets; the socket address and the server name want
    // it bare.
    let host = url
        .host()
        .ok_or(ProbeError::NoHost)?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = url.port_u16().unwrap_or(443);
    let name = config
        .tls_server_name
        .clone()
        .unwrap_or_else(|| host.clone());
    let server_name = ServerName::try_from(name).map_err(|_| ProbeError::NoHost)?;
    let tls = Arc::new(config.rustls_client_config()?);
    tokio::task::spawn_blocking(move || {
        handshake_group(tls, server_name, &host, port, PROBE_TIMEOUT)
    })
    .await
    .map_err(|e| ProbeError::Handshake(io::Error::other(e)))?
}

/// Logs the group [`api_server_group`] learns: `info` when it is post-quantum, `warn` when it
/// is classical or the handshake failed. Never fails: the controller runs either way.
pub async fn report_api_server_group(config: &kube::Config) {
    match api_server_group(config).await {
        Ok(group) if is_post_quantum(group) => tracing::info!(
            tls_group = ?group,
            "the Kubernetes API key exchange is post-quantum"
        ),
        Ok(group) => tracing::warn!(
            tls_group = ?group,
            "the Kubernetes API key exchange is classical: the API server offers no ML-KEM group, so its traffic could be decrypted later"
        ),
        Err(error) => tracing::warn!(
            %error,
            "could not check the Kubernetes API key exchange"
        ),
    }
}

/// One TLS handshake with `host:port`, presenting `server_name`; the group it settled on.
pub fn handshake_group(
    tls: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<NamedGroup, ProbeError> {
    let addr = (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or(ProbeError::NoHost)?;
    let mut sock = TcpStream::connect_timeout(&addr, timeout)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let mut conn = ClientConnection::new(tls, server_name).map_err(io::Error::other)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    let group = conn
        .negotiated_key_exchange_group()
        .map(rustls::crypto::SupportedKxGroup::name)
        .ok_or(ProbeError::NoGroup)?;
    conn.send_close_notify();
    // Best effort: the group is already known.
    let _ = conn.complete_io(&mut sock);
    Ok(group)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use rustls::crypto::{CryptoProvider, aws_lc_rs};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};

    use super::*;

    struct Server {
        port: u16,
        cert: CertificateDer<'static>,
        handle: thread::JoinHandle<()>,
    }

    /// A TLS 1.3 server on loopback for `localhost`, accepting only `groups`, that serves
    /// one handshake.
    fn server(groups: &[&'static dyn rustls::crypto::SupportedKxGroup]) -> Server {
        let key = rcgen::KeyPair::generate().expect("a key");
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("params")
            .self_signed(&key)
            .expect("a certificate");
        let cert = cert.der().clone();
        let provider = CryptoProvider {
            kx_groups: groups.to_vec(),
            ..aws_lc_rs::default_provider()
        };
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("the server config");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("a client");
            let mut conn = ServerConnection::new(Arc::new(config)).expect("a connection");
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    return;
                }
            }
        });
        Server { port, cert, handle }
    }

    /// The kubeconfig a controller would hold for `server`: its CA, and `localhost` as the
    /// TLS server name while the URL names the loopback address (as a kind kubeconfig or an
    /// in-cluster config names the API server by IP).
    fn kube_config(server: &Server) -> kube::Config {
        let mut config = kube::Config::new(
            format!("https://127.0.0.1:{}", server.port)
                .parse()
                .expect("a URL"),
        );
        config.root_cert = Some(vec![server.cert.to_vec()]);
        config.tls_server_name = Some("localhost".to_owned());
        config
    }

    #[tokio::test]
    async fn the_api_server_negotiates_the_hybrid_group_when_it_offers_it() {
        install_crypto_provider();
        let s = server(aws_lc_rs::default_provider().kx_groups.as_slice());
        let group = api_server_group(&kube_config(&s)).await.expect("a group");
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        assert!(is_post_quantum(group));
        s.handle.join().unwrap();
    }

    /// A classical-only server is reported as classical, never hidden: the fallback is
    /// what the warning is about.
    #[tokio::test]
    async fn a_classical_server_is_reported_as_classical() {
        install_crypto_provider();
        let s = server(&[aws_lc_rs::kx_group::X25519]);
        let group = api_server_group(&kube_config(&s)).await.expect("a group");
        assert_eq!(group, NamedGroup::X25519);
        assert!(!is_post_quantum(group));
        s.handle.join().unwrap();
    }

    /// The probe trusts what kube trusts and nothing more: an unknown CA fails the
    /// handshake rather than reporting a group from an unauthenticated server.
    #[tokio::test]
    async fn an_untrusted_certificate_fails_the_probe() {
        install_crypto_provider();
        let s = server(aws_lc_rs::default_provider().kx_groups.as_slice());
        let other = server(aws_lc_rs::default_provider().kx_groups.as_slice());
        let mut config = kube_config(&s);
        config.root_cert = Some(vec![other.cert.to_vec()]);
        let err = api_server_group(&config).await.expect_err("refused");
        assert!(matches!(err, ProbeError::Handshake(_)), "{err:?}");
        s.handle.join().unwrap();
        drop(other);
    }

    #[tokio::test]
    async fn a_plain_http_url_is_no_tls() {
        install_crypto_provider();
        let config = kube::Config::new("http://127.0.0.1:8080".parse().unwrap());
        assert!(matches!(
            api_server_group(&config).await,
            Err(ProbeError::NotTls)
        ));
    }

    #[test]
    fn the_ml_kem_groups_are_post_quantum_and_the_classical_ones_are_not() {
        for g in [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp256r1MLKEM768,
            NamedGroup::MLKEM768,
        ] {
            assert!(is_post_quantum(g), "{g:?}");
        }
        for g in [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
            NamedGroup::FFDHE2048,
        ] {
            assert!(!is_post_quantum(g), "{g:?}");
        }
    }
}
