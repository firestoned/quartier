// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! The readiness probe: whether a workload's first port serves
//! ([ADR-0017](../../../docs/adr/0017-a-readiness-probe-that-speaks-the-workloads-protocol.md)).
//!
//! The workload's builder names the probe ([`Probe`]); this module is the code behind
//! each name. Everything the guest sends is untrusted: every read is bounded, nothing it
//! sends is logged or reaches the instance's status, and the only results are
//! [`ProbeFailure`]'s fixed variants.
//!
//! [`Probe::IgniteThinClient`] completes a TLS 1.3 handshake that offers only
//! `X25519MLKEM768`, so a node that would fall back to a classical group fails it. It does
//! not verify the node's certificate, which the node made for itself at first boot and no
//! one can vouch for until roadmap 09 (ADR-0016, decision 4); it does verify the
//! handshake's signature with that certificate's key. Then it speaks Ignite's binary
//! thin-client protocol: a handshake (version 1.0.0, the thin-client code), and one
//! request that an Ignite node answers with an error while its cluster is not active.
//! It sends no customer data and no credential.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quartier_render::Probe;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, NamedGroup, SignatureScheme};

use crate::decide::ProbeFailure;

/// How long one probe may take, from the TCP connect to the last answer.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The largest thin-client message the probe reads. Its answers are a few bytes; a node
/// that refuses the handshake adds its versions and a short error message.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// The thin-client handshake: code 1, version 1.0.0, client code 2 (a thin client).
const HANDSHAKE: [u8; 8] = [1, 1, 0, 0, 0, 0, 0, 2];
/// `OP_CACHE_GET_NAMES`: a request without arguments that an inactive cluster refuses.
const OP_CACHE_GET_NAMES: i16 = 1050;
/// The request id the probe sends and expects back.
const REQUEST_ID: i64 = 0x0071_7561_7274_6965;

/// Whether `address:port` passes `probe` within [`PROBE_TIMEOUT`]. Blocking; the controller
/// runs it off the async runtime.
pub fn run(address: &str, port: u16, probe: Probe) -> Result<(), ProbeFailure> {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let addr = (address, port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .ok_or(ProbeFailure::Connect)?;
    let sock = connect(addr, deadline)?;
    match probe {
        Probe::Tcp => Ok(()),
        Probe::IgniteThinClient => ignite_thin_client(sock, addr, deadline),
    }
}

/// The async form of [`run`], on a blocking thread.
pub async fn run_async(address: String, port: u16, probe: Probe) -> Result<(), ProbeFailure> {
    tokio::task::spawn_blocking(move || run(&address, port, probe))
        .await
        .unwrap_or(Err(ProbeFailure::Timeout))
}

fn connect(addr: SocketAddr, deadline: Instant) -> Result<TcpStream, ProbeFailure> {
    let left = remaining(deadline)?;
    TcpStream::connect_timeout(&addr, left).map_err(|e| match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ProbeFailure::Timeout,
        _ => ProbeFailure::Connect,
    })
}

fn remaining(deadline: Instant) -> Result<Duration, ProbeFailure> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ProbeFailure::Timeout)
}

fn ignite_thin_client(
    mut sock: TcpStream,
    addr: SocketAddr,
    deadline: Instant,
) -> Result<(), ProbeFailure> {
    let mut conn = ClientConnection::new(Arc::new(client_config()), ServerName::from(addr.ip()))
        .map_err(|_| ProbeFailure::Tls)?;
    while conn.is_handshaking() {
        set_timeouts(&sock, deadline)?;
        conn.complete_io(&mut sock)
            .map_err(|e| io_failure(&e, ProbeFailure::Tls))?;
    }
    // The configuration offers nothing else, but the group is the point of the probe.
    if conn
        .negotiated_key_exchange_group()
        .map(rustls::crypto::SupportedKxGroup::name)
        != Some(NamedGroup::X25519MLKEM768)
    {
        return Err(ProbeFailure::Tls);
    }
    // A second handle on the same socket, to move its deadline while `tls` borrows it.
    let timer = sock.try_clone().map_err(|_| ProbeFailure::Connect)?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    write_message(&mut tls, &HANDSHAKE, &timer, deadline)?;
    let answer = read_message(&mut tls, &timer, deadline)?;
    match answer.first() {
        Some(1) => {}
        Some(0) => return Err(ProbeFailure::HandshakeRefused),
        _ => return Err(ProbeFailure::Protocol),
    }

    let mut request = Vec::with_capacity(10);
    request.extend_from_slice(&OP_CACHE_GET_NAMES.to_le_bytes());
    request.extend_from_slice(&REQUEST_ID.to_le_bytes());
    write_message(&mut tls, &request, &timer, deadline)?;
    let answer = read_message(&mut tls, &timer, deadline)?;
    let (Some(id), Some(status)) = (answer.get(..8), answer.get(8..12)) else {
        return Err(ProbeFailure::Protocol);
    };
    if id != REQUEST_ID.to_le_bytes() {
        return Err(ProbeFailure::Protocol);
    }
    if status != [0, 0, 0, 0] {
        return Err(ProbeFailure::NotServing);
    }
    tls.conn.send_close_notify();
    // Best effort: the answer is already in.
    let _ = tls.flush();
    Ok(())
}

fn set_timeouts(sock: &TcpStream, deadline: Instant) -> Result<(), ProbeFailure> {
    let left = remaining(deadline)?;
    sock.set_read_timeout(Some(left))
        .and_then(|()| sock.set_write_timeout(Some(left)))
        .map_err(|_| ProbeFailure::Connect)
}

fn io_failure(e: &io::Error, otherwise: ProbeFailure) -> ProbeFailure {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ProbeFailure::Timeout,
        _ => otherwise,
    }
}

/// One thin-client message: a little-endian `i32` length, then the payload.
fn write_message(
    w: &mut impl Write,
    payload: &[u8],
    sock: &TcpStream,
    deadline: Instant,
) -> Result<(), ProbeFailure> {
    set_timeouts(sock, deadline)?;
    let len = i32::try_from(payload.len()).map_err(|_| ProbeFailure::Protocol)?;
    w.write_all(&len.to_le_bytes())
        .and_then(|()| w.write_all(payload))
        .and_then(|()| w.flush())
        .map_err(|e| io_failure(&e, ProbeFailure::Protocol))
}

/// One thin-client message, refused unless its length is 1 to [`MAX_MESSAGE`] bytes.
fn read_message(
    r: &mut impl Read,
    sock: &TcpStream,
    deadline: Instant,
) -> Result<Vec<u8>, ProbeFailure> {
    set_timeouts(sock, deadline)?;
    let mut len = [0; 4];
    r.read_exact(&mut len)
        .map_err(|e| io_failure(&e, ProbeFailure::Protocol))?;
    let len = usize::try_from(i32::from_le_bytes(len))
        .ok()
        .filter(|n| (1..=MAX_MESSAGE).contains(n))
        .ok_or(ProbeFailure::Protocol)?;
    let mut payload = vec![0; len];
    set_timeouts(sock, deadline)?;
    r.read_exact(&mut payload)
        .map_err(|e| io_failure(&e, ProbeFailure::Protocol))?;
    Ok(payload)
}

/// TLS 1.3 only, `X25519MLKEM768` only, on `aws-lc-rs`; any certificate, but a verified
/// handshake signature.
///
/// # Panics
///
/// Never: `aws-lc-rs` supports TLS 1.3 and `X25519MLKEM768`, which the tests pin.
pub fn client_config() -> ClientConfig {
    let base = aws_lc_rs::default_provider();
    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..base
    };
    let verifier = AnyCertificate(provider.signature_verification_algorithms);
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("aws-lc-rs supports TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth()
}

/// Accepts the node's self-signed certificate (nothing can vouch for it until roadmap 09)
/// and still checks that the handshake was signed with its key.
#[derive(Debug)]
struct AnyCertificate(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // The configuration is TLS 1.3 only; a TLS 1.2 signature is never acceptable.
        Err(rustls::Error::General("TLS 1.2 is not offered".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection};

    use super::*;

    /// How a fake node answers the thin-client protocol.
    #[derive(Clone, Copy)]
    enum Node {
        /// Accepts the handshake and answers the request with `status`.
        Answers { status: i32 },
        /// Refuses the handshake.
        RefusesHandshake,
        /// Answers the handshake with a length no thin-client message has.
        Oversized,
        /// Answers the request with another request id.
        WrongId,
        /// Completes TLS and then says nothing.
        Silent,
    }

    /// A TLS server on loopback with a self-signed certificate, accepting only `groups` and
    /// `versions`, that serves one client as `node`.
    fn server(
        groups: &[&'static dyn SupportedKxGroup],
        versions: &[&'static rustls::SupportedProtocolVersion],
        node: Node,
    ) -> u16 {
        let key = rcgen::KeyPair::generate().expect("a key");
        let cert = rcgen::CertificateParams::new(vec!["quartier-ignite".to_owned()])
            .expect("params")
            .self_signed(&key)
            .expect("a certificate");
        let provider = CryptoProvider {
            kx_groups: groups.to_vec(),
            ..aws_lc_rs::default_provider()
        };
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("the server config");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("a client");
            sock.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut conn = ServerConnection::new(Arc::new(config)).expect("a connection");
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let Ok(handshake) = read(&mut tls) else {
                return;
            };
            assert_eq!(handshake, HANDSHAKE, "the probe's thin-client handshake");
            match node {
                Node::Silent => {
                    thread::sleep(PROBE_TIMEOUT + Duration::from_secs(1));
                    return;
                }
                Node::RefusesHandshake => {
                    // Failure, then the server's version (1.7.0) and an error string.
                    let mut m = vec![0, 1, 0, 7, 0, 0, 0, 9];
                    m.extend_from_slice(&[0, 0, 0, 0]);
                    write(&mut tls, &m);
                    return;
                }
                Node::Oversized => {
                    tls.write_all(&i32::MAX.to_le_bytes()).unwrap();
                    tls.flush().unwrap();
                    return;
                }
                Node::Answers { .. } | Node::WrongId => write(&mut tls, &[1]),
            }
            let request = read(&mut tls).expect("a request");
            assert_eq!(request[..2], OP_CACHE_GET_NAMES.to_le_bytes());
            let mut id = request[2..10].to_vec();
            let status = if let Node::Answers { status } = node {
                status
            } else {
                id = 7_i64.to_le_bytes().to_vec();
                0
            };
            let mut answer = id;
            answer.extend_from_slice(&status.to_le_bytes());
            answer.extend_from_slice(&0_i32.to_le_bytes());
            write(&mut tls, &answer);
        });
        port
    }

    fn read(r: &mut impl Read) -> io::Result<Vec<u8>> {
        let mut len = [0; 4];
        r.read_exact(&mut len)?;
        let mut m = vec![0; usize::try_from(i32::from_le_bytes(len)).unwrap()];
        r.read_exact(&mut m)?;
        Ok(m)
    }

    fn write(w: &mut impl Write, m: &[u8]) {
        w.write_all(&i32::try_from(m.len()).unwrap().to_le_bytes())
            .unwrap();
        w.write_all(m).unwrap();
        w.flush().unwrap();
    }

    const PQ: &[&dyn SupportedKxGroup] = &[aws_lc_rs::kx_group::X25519MLKEM768];
    const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

    fn ignite(port: u16) -> Result<(), ProbeFailure> {
        run("127.0.0.1", port, Probe::IgniteThinClient)
    }

    #[test]
    fn the_tls_offers_only_the_hybrid_group() {
        let config = client_config();
        let groups: Vec<NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups, [NamedGroup::X25519MLKEM768]);
        // TLS 1.2 is not even compiled in: the workspace's rustls has no `tls12` feature.
    }

    #[test]
    fn tcp_sees_an_open_port_and_a_closed_one() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(run("127.0.0.1", port, Probe::Tcp), Ok(()));
        drop(listener);
        assert_eq!(
            run("127.0.0.1", port, Probe::Tcp),
            Err(ProbeFailure::Connect)
        );
    }

    #[test]
    fn an_active_node_serves() {
        assert_eq!(
            ignite(server(PQ, TLS13, Node::Answers { status: 0 })),
            Ok(())
        );
    }

    #[test]
    fn a_node_whose_cluster_is_not_active_does_not_serve() {
        assert_eq!(
            ignite(server(PQ, TLS13, Node::Answers { status: 1 })),
            Err(ProbeFailure::NotServing)
        );
    }

    #[test]
    fn a_closed_port_is_no_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert_eq!(ignite(port), Err(ProbeFailure::Connect));
    }

    #[test]
    fn a_classical_only_node_fails_the_tls_handshake() {
        let classical: &[&dyn SupportedKxGroup] =
            &[aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
        assert_eq!(
            ignite(server(classical, TLS13, Node::Answers { status: 0 })),
            Err(ProbeFailure::Tls)
        );
    }

    #[test]
    fn a_plaintext_node_fails_the_tls_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut hello = [0; 5];
            let _ = sock.read_exact(&mut hello);
            // A thin-client handshake answer, in the clear.
            let _ = sock.write_all(&[1, 0, 0, 0, 1]);
        });
        assert_eq!(ignite(port), Err(ProbeFailure::Tls));
    }

    #[test]
    fn a_refused_handshake_is_reported() {
        assert_eq!(
            ignite(server(PQ, TLS13, Node::RefusesHandshake)),
            Err(ProbeFailure::HandshakeRefused)
        );
    }

    #[test]
    fn an_oversized_answer_is_refused_unread() {
        assert_eq!(
            ignite(server(PQ, TLS13, Node::Oversized)),
            Err(ProbeFailure::Protocol)
        );
    }

    #[test]
    fn an_answer_to_another_request_is_refused() {
        assert_eq!(
            ignite(server(PQ, TLS13, Node::WrongId)),
            Err(ProbeFailure::Protocol)
        );
    }

    #[test]
    fn a_silent_node_times_out() {
        let started = Instant::now();
        assert_eq!(
            ignite(server(PQ, TLS13, Node::Silent)),
            Err(ProbeFailure::Timeout)
        );
        assert!(started.elapsed() < PROBE_TIMEOUT + Duration::from_secs(1));
    }
}
