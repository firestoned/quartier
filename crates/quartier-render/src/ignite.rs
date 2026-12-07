// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! The Apache Ignite 2.x builder ([`WorkloadKind::Ignite`](quartier_api::WorkloadKind)): one
//! server node, state on the VM's disk.
//!
//! The settings file is Spring XML built with quick-xml's writer, element by element, so
//! the writer escapes every attribute and text (ADR-0004). A string that reaches the XML
//! is also refused if it carries a control character (XML 1.0 cannot hold most of them,
//! and attribute normalization would rewrite the rest) or a Spring expression or
//! placeholder opener (`#{`, `${`): Spring evaluates those inside bean property values,
//! and escaping does not stop it.
//!
//! Parameters the template declares: `clusterName` (String), `heapMiB`, `dataRegionMiB`
//! and `thinClientPort` (Int), `persistence` (Bool), `walMode` (Enum `LOG_ONLY`, `FSYNC`,
//! `BACKGROUND`). The template's artifact named `distribution` is the binary zip,
//! `apache-ignite-<version>-bin.zip`; the one named `java` is a Temurin JRE tarball,
//! `OpenJDK<major>U-jre_x64_linux_hotspot_<version>.tar.gz`, unpacked into [`JAVA_HOME`].
//!
//! The thin-client port serves TLS 1.3 only, and the JVM offers `X25519MLKEM768` first
//! ([ADR-0016](../../../docs/adr/0016-tls-with-a-post-quantum-key-exchange-on-ignites-thin-client-port.md)).
//! The JDK negotiates ML-KEM from release 27 (JEP 527), so a template whose `java`
//! artifact is older is refused rather than rendered with a classical-only key exchange.
//! The certificate is self-signed and generated in the guest at first boot by the
//! `ignite-tls` oneshot ([`KEYSTORE_PATH`]), so no key is ever in user-data. Clients do
//! not authenticate the server yet (roadmap 09); what this closes is passive recording of
//! the thin-client traffic for later decryption. Discovery and communication bind
//! loopback only and stay plaintext.

use std::io;

use quartier_api::AppTemplateSpec;
use quick_xml::Writer;
use quick_xml::events::{BytesDecl, BytesText, Event};

use crate::claims::Workload;
use crate::primitives::{
    AccountName, AppName, Artifact, Directory, File, HttpsUrl, Mode, Package, SafePath, Sha512,
    StripComponents, UnitName, Unpack, User,
};
use crate::unit::{Restart, ServiceType, Unit};
use crate::values::{self, Values};
use crate::{Error, Probe, RenderContext, ServicePort};

/// The template artifact the builder installs.
pub const DISTRIBUTION: &str = "distribution";
/// The template artifact that supplies the Java runtime: a Temurin JRE tarball.
pub const JAVA: &str = "java";
/// The oldest Java feature release whose TLS stack offers `X25519MLKEM768` (JEP 527).
pub const MIN_JAVA_MAJOR: u32 = 27;
/// Where the JRE is unpacked; `JAVA_HOME` for the node and the control utility. Under
/// `/opt/ignite`, the workload's own prefix, so the allow-list and claims cover it.
pub const JAVA_HOME: &str = "/opt/ignite/jre";
/// The JVM's TLS key-exchange groups, in preference order: the hybrid post-quantum group
/// first, the classical ones only as a fallback for a client without ML-KEM. Set
/// explicitly (`-Djdk.tls.namedGroups`) so the order is the template's, not a JDK default.
pub const TLS_NAMED_GROUPS: &str = "X25519MLKEM768,x25519,secp256r1,secp384r1";
/// The only TLS protocol the thin-client port speaks (ML-KEM is negotiated only in 1.3).
pub const TLS_PROTOCOL: &str = "TLSv1.3";
/// The directory holding the node's keystore: `ignite:ignite`, mode `0700`.
pub const TLS_DIRECTORY: &str = "/var/lib/ignite/tls";
/// The node's PKCS12 keystore (key and self-signed certificate), also its truststore.
pub const KEYSTORE_PATH: &str = "/var/lib/ignite/tls/node.p12";
/// The PKCS12 keystore's password. **Not a secret**: it is a fixed string, written in
/// `ignite.xml` and the activation unit, because Ignite and `control.sh` both need one
/// and keytool refuses an empty one. What protects the key is [`TLS_DIRECTORY`], mode
/// `0700` and owned by the `ignite` user, on a VM no customer logs in to as that user.
pub const KEYSTORE_PASSWORD_NOT_A_SECRET: &str = "quartier-self-signed";
/// The self-signed certificate's subject.
pub const CERTIFICATE_SUBJECT: &str = "CN=quartier-ignite";
/// The self-signed certificate's lifetime, in days. VMs are rebuilt at least weekly
/// (ADR-0005), and a rebuild generates a new key, so 90 days is ample.
pub const CERTIFICATE_VALIDITY_DAYS: u32 = 90;
/// Discovery's port (the static finder covers `47500..47509`).
pub const DISCOVERY_PORT: u16 = 47500;
/// Communication's port.
pub const COMMUNICATION_PORT: u16 = 47100;
/// Where the settings file is written.
pub const CONFIG_PATH: &str = "/etc/ignite/ignite.xml";
/// The node's work directory (persistence, WAL, logs).
pub const WORK_DIRECTORY: &str = "/var/lib/ignite/work";
/// The user attribute that carries `clusterName`.
pub const CLUSTER_NAME_ATTRIBUTE: &str = "quartier.io/cluster-name";

/// Ignite's write-ahead-log mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WalMode {
    LogOnly,
    Fsync,
    Background,
}

impl WalMode {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "LOG_ONLY" => Some(Self::LogOnly),
            "FSYNC" => Some(Self::Fsync),
            "BACKGROUND" => Some(Self::Background),
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::LogOnly => "LOG_ONLY",
            Self::Fsync => "FSYNC",
            Self::Background => "BACKGROUND",
        }
    }
}

/// The typed settings the XML is built from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IgniteConfig {
    /// `igniteInstanceName` and `consistentId`: the instance name.
    pub instance_name: String,
    /// The customer's cluster name, as a user attribute.
    pub cluster_name: String,
    pub persistence: bool,
    pub data_region_bytes: i64,
    pub wal_mode: WalMode,
    pub thin_client_port: u16,
}

/// Refuses a string Spring would not take as inert data.
fn spring_value(name: &str, value: &str) -> Result<(), Error> {
    let refuse = |reason| {
        Err(Error::Value {
            name: name.to_owned(),
            reason,
        })
    };
    if value.len() > 255 {
        return refuse("longer than the renderer accepts in XML");
    }
    if value
        .chars()
        .any(|c| c.is_control() || c == '\u{fffe}' || c == '\u{ffff}')
    {
        return refuse("contains a character XML cannot carry as data");
    }
    if value.contains("${") || value.contains("#{") {
        return refuse("contains a Spring placeholder or expression opener");
    }
    Ok(())
}

/// An `Int` parameter within the renderer's own bounds.
fn bounded(values: &Values, name: &str, min: i64, max: i64) -> Result<i64, Error> {
    let v = values::int(values, name)?;
    if (min..=max).contains(&v) {
        Ok(v)
    } else {
        Err(Error::Value {
            name: name.to_owned(),
            reason: "outside the renderer's bounds",
        })
    }
}

/// Reads the typed settings from the values and the context.
pub(crate) fn config(values: &Values, ctx: &RenderContext) -> Result<IgniteConfig, Error> {
    let cluster_name = values::string(values, "clusterName")?;
    spring_value("clusterName", cluster_name)?;
    spring_value("name", &ctx.name)?;
    let wal_mode = WalMode::parse(values::string(values, "walMode")?).ok_or(Error::Value {
        name: "walMode".to_owned(),
        reason: "not one of LOG_ONLY, FSYNC, BACKGROUND",
    })?;
    let data_region_mib = bounded(values, "dataRegionMiB", 16, 1 << 22)?;
    let thin_client_port =
        u16::try_from(bounded(values, "thinClientPort", 1024, 65535)?).map_err(|_| {
            Error::Value {
                name: "thinClientPort".to_owned(),
                reason: "outside the renderer's bounds",
            }
        })?;
    Ok(IgniteConfig {
        instance_name: ctx.name.clone(),
        cluster_name: cluster_name.to_owned(),
        persistence: values::boolean(values, "persistence")?,
        data_region_bytes: data_region_mib << 20,
        wal_mode,
        thin_client_port,
    })
}

type XmlWriter = Writer<Vec<u8>>;

fn property(w: &mut XmlWriter, name: &str, value: &str) -> io::Result<()> {
    w.create_element("property")
        .with_attribute(("name", name))
        .with_attribute(("value", value))
        .write_empty()?;
    Ok(())
}

fn bean_property(
    w: &mut XmlWriter,
    name: &str,
    class: &str,
    body: impl FnOnce(&mut XmlWriter) -> io::Result<()>,
) -> io::Result<()> {
    w.create_element("property")
        .with_attribute(("name", name))
        .write_inner_content(|w| {
            w.create_element("bean")
                .with_attribute(("class", class))
                .write_inner_content(body)?;
            Ok(())
        })?;
    Ok(())
}

/// Builds the Spring XML settings file.
pub(crate) fn xml(c: &IgniteConfig) -> Result<String, Error> {
    let mut w = Writer::new_with_indent(Vec::new(), b' ', 4);
    let result = (|| -> io::Result<()> {
        w.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))?;
        w.create_element("beans")
            .with_attribute(("xmlns", "http://www.springframework.org/schema/beans"))
            .with_attribute(("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance"))
            .with_attribute((
                "xsi:schemaLocation",
                "http://www.springframework.org/schema/beans \
                 http://www.springframework.org/schema/beans/spring-beans.xsd",
            ))
            .write_inner_content(|w| {
                w.create_element("bean")
                    .with_attribute(("id", "ignite.cfg"))
                    .with_attribute((
                        "class",
                        "org.apache.ignite.configuration.IgniteConfiguration",
                    ))
                    .write_inner_content(|w| ignite_configuration(w, c))?;
                Ok(())
            })?;
        Ok(())
    })();
    result.map_err(|e| Error::Serialize {
        format: "ignite xml",
        message: e.to_string(),
    })?;
    let mut text = String::from_utf8(w.into_inner()).map_err(|e| Error::Serialize {
        format: "ignite xml",
        message: e.to_string(),
    })?;
    text.push('\n');
    Ok(text)
}

fn ignite_configuration(w: &mut XmlWriter, c: &IgniteConfig) -> io::Result<()> {
    property(w, "igniteInstanceName", &c.instance_name)?;
    property(w, "consistentId", &c.instance_name)?;
    property(w, "workDirectory", WORK_DIRECTORY)?;
    property(w, "clusterStateOnStart", "ACTIVE")?;
    w.create_element("property")
        .with_attribute(("name", "userAttributes"))
        .write_inner_content(|w| {
            w.create_element("map").write_inner_content(|w| {
                w.create_element("entry")
                    .with_attribute(("key", CLUSTER_NAME_ATTRIBUTE))
                    .with_attribute(("value", c.cluster_name.as_str()))
                    .write_empty()?;
                Ok(())
            })?;
            Ok(())
        })?;
    bean_property(
        w,
        "dataStorageConfiguration",
        "org.apache.ignite.configuration.DataStorageConfiguration",
        |w| {
            property(w, "walMode", c.wal_mode.as_str())?;
            bean_property(
                w,
                "defaultDataRegionConfiguration",
                "org.apache.ignite.configuration.DataRegionConfiguration",
                |w| {
                    property(w, "name", "default")?;
                    property(w, "persistenceEnabled", bool_str(c.persistence))?;
                    property(w, "maxSize", &c.data_region_bytes.to_string())
                },
            )
        },
    )?;
    bean_property(
        w,
        "clientConnectorConfiguration",
        "org.apache.ignite.configuration.ClientConnectorConfiguration",
        |w| {
            property(w, "port", &c.thin_client_port.to_string())?;
            thin_client_tls(w)
        },
    )?;
    bean_property(
        w,
        "communicationSpi",
        "org.apache.ignite.spi.communication.tcp.TcpCommunicationSpi",
        |w| {
            property(w, "localAddress", "127.0.0.1")?;
            property(w, "localPort", &COMMUNICATION_PORT.to_string())
        },
    )?;
    bean_property(
        w,
        "discoverySpi",
        "org.apache.ignite.spi.discovery.tcp.TcpDiscoverySpi",
        |w| {
            property(w, "localAddress", "127.0.0.1")?;
            property(w, "localPort", &DISCOVERY_PORT.to_string())?;
            bean_property(
                w,
                "ipFinder",
                "org.apache.ignite.spi.discovery.tcp.ipfinder.vm.TcpDiscoveryVmIpFinder",
                |w| {
                    w.create_element("property")
                        .with_attribute(("name", "addresses"))
                        .write_inner_content(|w| {
                            w.create_element("list").write_inner_content(|w| {
                                w.create_element("value")
                                    .write_text_content(BytesText::new(&format!(
                                        "127.0.0.1:{DISCOVERY_PORT}..{}",
                                        DISCOVERY_PORT + 9
                                    )))?;
                                Ok(())
                            })?;
                            Ok(())
                        })?;
                    Ok(())
                },
            )
        },
    )
}

/// TLS 1.3 on the thin-client port, from the keystore `ignite-tls` generates. Ignite's
/// own `sslContextFactory` on the connector (not the node-wide one), with the same
/// PKCS12 file as keystore and truststore. Clients are not asked for a certificate.
fn thin_client_tls(w: &mut XmlWriter) -> io::Result<()> {
    property(w, "sslEnabled", "true")?;
    property(w, "useIgniteSslContextFactory", "false")?;
    bean_property(
        w,
        "sslContextFactory",
        "org.apache.ignite.ssl.SslContextFactory",
        |w| {
            property(w, "keyStoreFilePath", KEYSTORE_PATH)?;
            property(w, "keyStorePassword", KEYSTORE_PASSWORD_NOT_A_SECRET)?;
            property(w, "keyStoreType", "PKCS12")?;
            property(w, "trustStoreFilePath", KEYSTORE_PATH)?;
            property(w, "trustStorePassword", KEYSTORE_PASSWORD_NOT_A_SECRET)?;
            property(w, "trustStoreType", "PKCS12")?;
            w.create_element("property")
                .with_attribute(("name", "protocols"))
                .write_inner_content(|w| {
                    w.create_element("list").write_inner_content(|w| {
                        w.create_element("value")
                            .write_text_content(BytesText::new(TLS_PROTOCOL))?;
                        Ok(())
                    })?;
                    Ok(())
                })?;
            Ok(())
        },
    )
}

fn bool_str(b: bool) -> &'static str {
    if b { "true" } else { "false" }
}

/// The version in `apache-ignite-<version>-bin.zip`.
fn distribution_version(url: &HttpsUrl) -> Result<&str, Error> {
    url.file_name()
        .strip_prefix("apache-ignite-")
        .and_then(|rest| rest.strip_suffix("-bin.zip"))
        .filter(|v| {
            !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && !v.starts_with('.')
                && !v.ends_with('.')
        })
        .ok_or_else(|| {
            Error::Template(format!(
                "artifact {DISTRIBUTION} is not an apache-ignite-<version>-bin.zip"
            ))
        })
}

/// Checks the `java` artifact is a Temurin JRE tarball of release [`MIN_JAVA_MAJOR`] or
/// later: `OpenJDK<major>U-jre_x64_linux_hotspot_<version>.tar.gz`.
fn check_java(url: &HttpsUrl) -> Result<(), Error> {
    let shape = || {
        Error::Template(format!(
            "artifact {JAVA} is not an OpenJDK<major>U-jre_x64_linux_hotspot_<version>.tar.gz"
        ))
    };
    let (major, version) = url
        .file_name()
        .strip_prefix("OpenJDK")
        .and_then(|rest| rest.strip_suffix(".tar.gz"))
        .and_then(|rest| rest.split_once("U-jre_x64_linux_hotspot_"))
        .ok_or_else(shape)?;
    let well_formed = !major.is_empty()
        && major.len() <= 4
        && major.bytes().all(|b| b.is_ascii_digit())
        && version.split(['.', '_']).next() == Some(major)
        && version
            .split(['.', '_'])
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    if !well_formed {
        return Err(shape());
    }
    let major: u32 = major.parse().map_err(|_| shape())?;
    if major < MIN_JAVA_MAJOR {
        return Err(Error::Template(format!(
            "artifact {JAVA} is Java {major}: X25519MLKEM768 needs JDK {MIN_JAVA_MAJOR} or \
             later (ADR-0016)"
        )));
    }
    Ok(())
}

/// `CONTROL_JVM_OPTS` and the node's `JVM_OPTS` both name the key-exchange groups.
fn named_groups_option() -> String {
    format!("-Djdk.tls.namedGroups={TLS_NAMED_GROUPS}")
}

/// The first-boot oneshot that generates the node's key and self-signed certificate with
/// the JRE's keytool: EC P-256, signed `SHA256withECDSA`. Skipped once the keystore exists,
/// so the key is made once per VM and never leaves it.
fn tls_unit(user: &AccountName, data: &SafePath) -> Result<Unit, Error> {
    let java_home = SafePath::new(JAVA_HOME)?;
    Ok(Unit {
        name: UnitName::new("ignite-tls")?,
        description: "Generate the Apache Ignite node's TLS key once (quartier)".to_owned(),
        service_type: ServiceType::Oneshot,
        requires: vec![],
        start_limit_interval_sec: Some(0),
        skip_if_exists: Some(SafePath::new(KEYSTORE_PATH)?),
        user: user.clone(),
        group: user.clone(),
        exec_start: vec![
            java_home.join("bin")?.join("keytool")?.to_string(),
            "-genkeypair".to_owned(),
            "-alias".to_owned(),
            "node".to_owned(),
            "-keyalg".to_owned(),
            "EC".to_owned(),
            "-groupname".to_owned(),
            "secp256r1".to_owned(),
            "-sigalg".to_owned(),
            "SHA256withECDSA".to_owned(),
            "-dname".to_owned(),
            CERTIFICATE_SUBJECT.to_owned(),
            "-validity".to_owned(),
            CERTIFICATE_VALIDITY_DAYS.to_string(),
            "-keystore".to_owned(),
            KEYSTORE_PATH.to_owned(),
            "-storetype".to_owned(),
            "PKCS12".to_owned(),
            "-storepass".to_owned(),
            KEYSTORE_PASSWORD_NOT_A_SECRET.to_owned(),
            "-keypass".to_owned(),
            KEYSTORE_PASSWORD_NOT_A_SECRET.to_owned(),
        ],
        environment: vec![("JAVA_HOME".to_owned(), JAVA_HOME.to_owned())],
        working_directory: Some(data.clone()),
        restart: Restart::OnFailure,
        restart_sec: 10,
        limit_nofile: None,
        read_write_paths: vec![data.clone()],
    })
}

/// The oneshot that activates a persistent node once it answers.
///
/// With native persistence, a node's first start ignores `clusterStateOnStart` and stays
/// inactive until something activates it (later starts restore the stored state). This
/// unit runs `control.sh --set-state ACTIVE --yes` against the node's own thin-client
/// port on loopback, retrying every 10 seconds until the node answers; on later boots it
/// is a harmless no-op. 2.17's control utility speaks the thin-client protocol, so the
/// deprecated REST/GridClient connector (11211) is not needed; it connects over TLS 1.3
/// and needs both the keystore and the truststore flags (the same self-signed PKCS12
/// file), or it refuses to start. Neither `ignite.sh` nor the
/// node writes under `/opt` once `workDirectory` is set; `control.sh` would (its log goes
/// to `IGNITE_HOME/work`), so it gets `IGNITE_WORK_DIR`.
fn activate_unit(node: &Unit, home: &SafePath, thin_client_port: u16) -> Result<Unit, Error> {
    Ok(Unit {
        name: UnitName::new("ignite-activate")?,
        description: "Activate the Apache Ignite node once it answers (quartier)".to_owned(),
        service_type: ServiceType::Oneshot,
        requires: vec![node.name.clone()],
        start_limit_interval_sec: Some(0),
        skip_if_exists: None,
        user: node.user.clone(),
        group: node.group.clone(),
        exec_start: vec![
            home.join("bin")?.join("control.sh")?.to_string(),
            "--host".to_owned(),
            "127.0.0.1".to_owned(),
            "--port".to_owned(),
            thin_client_port.to_string(),
            "--keystore-type".to_owned(),
            "PKCS12".to_owned(),
            "--keystore".to_owned(),
            KEYSTORE_PATH.to_owned(),
            "--keystore-password".to_owned(),
            KEYSTORE_PASSWORD_NOT_A_SECRET.to_owned(),
            "--truststore-type".to_owned(),
            "PKCS12".to_owned(),
            "--truststore".to_owned(),
            KEYSTORE_PATH.to_owned(),
            "--truststore-password".to_owned(),
            KEYSTORE_PASSWORD_NOT_A_SECRET.to_owned(),
            "--ssl-protocol".to_owned(),
            TLS_PROTOCOL.to_owned(),
            "--set-state".to_owned(),
            "ACTIVE".to_owned(),
            "--yes".to_owned(),
        ],
        environment: vec![
            ("IGNITE_HOME".to_owned(), home.to_string()),
            ("JAVA_HOME".to_owned(), JAVA_HOME.to_owned()),
            // control.sh logs under its work directory, IGNITE_HOME/work by default,
            // which ProtectSystem=strict keeps read-only: point it at the node's.
            ("IGNITE_WORK_DIR".to_owned(), WORK_DIRECTORY.to_owned()),
            (
                "CONTROL_JVM_OPTS".to_owned(),
                format!(
                    "-Xms64m -Xmx256m -Djava.net.preferIPv4Stack=true {}",
                    named_groups_option()
                ),
            ),
        ],
        working_directory: node.working_directory.clone(),
        restart: Restart::OnFailure,
        restart_sec: 10,
        limit_nofile: None,
        read_write_paths: node.read_write_paths.clone(),
    })
}

/// The `java` artifact: a Temurin JRE 27 or later, digest-checked, then unpacked into
/// [`JAVA_HOME`] with its top directory (`jdk-<version>-jre/`) stripped.
fn java_artifact(template: &AppTemplateSpec, opt: &SafePath) -> Result<Artifact, Error> {
    let spec = template
        .workload
        .artifacts
        .iter()
        .find(|a| a.name == JAVA)
        .ok_or_else(|| {
            Error::Template(format!(
                "no artifact named {JAVA}: X25519MLKEM768 needs JDK {MIN_JAVA_MAJOR} or later \
                 (ADR-0016)"
            ))
        })?;
    let url = HttpsUrl::new(&spec.url)?;
    check_java(&url)?;
    Ok(Artifact {
        dest: opt.join(url.file_name())?,
        sha512: Sha512::new(&spec.sha512)?,
        unpack: Some(Unpack::TarGz {
            into: SafePath::new(JAVA_HOME)?,
            strip_components: StripComponents::new(1)?,
        }),
        url,
    })
}

/// The node itself: `ignite.sh` on the JRE, after `ignite-tls` has made its key.
fn node_unit(
    user: &AccountName,
    home: &SafePath,
    data: &SafePath,
    config_path: &SafePath,
    heap_mib: i64,
    tls: &UnitName,
) -> Result<Unit, Error> {
    Ok(Unit {
        name: UnitName::new("ignite")?,
        description: "Apache Ignite server node (quartier)".to_owned(),
        service_type: ServiceType::Simple,
        requires: vec![tls.clone()],
        start_limit_interval_sec: None,
        skip_if_exists: None,
        user: user.clone(),
        group: user.clone(),
        exec_start: vec![
            home.join("bin")?.join("ignite.sh")?.to_string(),
            config_path.to_string(),
        ],
        environment: vec![
            ("IGNITE_HOME".to_owned(), home.to_string()),
            ("JAVA_HOME".to_owned(), JAVA_HOME.to_owned()),
            (
                "JVM_OPTS".to_owned(),
                format!(
                    "-Xms{heap_mib}m -Xmx{heap_mib}m -Djava.net.preferIPv4Stack=true {}",
                    named_groups_option()
                ),
            ),
        ],
        working_directory: Some(data.clone()),
        restart: Restart::OnFailure,
        restart_sec: 10,
        limit_nofile: Some(65536),
        read_write_paths: vec![data.clone()],
    })
}

/// Builds the Ignite workload.
pub(crate) fn build(
    template: &AppTemplateSpec,
    values: &Values,
    ctx: &RenderContext,
) -> Result<Workload, Error> {
    let cfg = config(values, ctx)?;
    let heap_mib = bounded(values, "heapMiB", 128, 1 << 20)?;

    let spec = template
        .workload
        .artifacts
        .iter()
        .find(|a| a.name == DISTRIBUTION)
        .ok_or_else(|| Error::Template(format!("no artifact named {DISTRIBUTION}")))?;
    let url = HttpsUrl::new(&spec.url)?;
    let version = distribution_version(&url)?;
    let opt = SafePath::new("/opt/ignite")?;
    let home = opt.join(&format!("apache-ignite-{version}-bin"))?;
    let artifact = Artifact {
        dest: opt.join(url.file_name())?,
        sha512: Sha512::new(&spec.sha512)?,
        unpack: Some(Unpack::Zip { into: opt.clone() }),
        url,
    };
    let java = java_artifact(template, &opt)?;
    let java_home = SafePath::new(JAVA_HOME)?;
    let packages = template
        .workload
        .packages
        .iter()
        .map(|p| Package::new(p))
        .collect::<Result<Vec<_>, _>>()?;

    let ignite = AccountName::new("ignite")?;
    let root = AccountName::root();
    let data = SafePath::new("/var/lib/ignite")?;
    let tls = SafePath::new(TLS_DIRECTORY)?;
    let config_path = SafePath::new(CONFIG_PATH)?;
    let dir = |path: &SafePath, owner: &AccountName, group: &AccountName, mode| {
        Ok::<_, Error>(Directory {
            path: path.clone(),
            owner: owner.clone(),
            group: group.clone(),
            mode: Mode::new(mode)?,
        })
    };

    let tls_unit = tls_unit(&ignite, &data)?;
    let node = node_unit(
        &ignite,
        &home,
        &data,
        &config_path,
        heap_mib,
        &tls_unit.name,
    )?;
    let activate = if cfg.persistence {
        Some(activate_unit(&node, &home, cfg.thin_client_port)?)
    } else {
        None
    };
    let units: Vec<Unit> = [Some(tls_unit), Some(node), activate]
        .into_iter()
        .flatten()
        .collect();

    Ok(Workload {
        app: AppName::new("ignite")?,
        users: vec![User {
            name: ignite.clone(),
            home: data.clone(),
        }],
        directories: vec![
            dir(&SafePath::new("/etc/ignite")?, &root, &ignite, 0o750)?,
            dir(&opt, &root, &root, 0o755)?,
            dir(&java_home, &root, &root, 0o755)?,
            dir(&data, &ignite, &ignite, 0o750)?,
            dir(&SafePath::new(WORK_DIRECTORY)?, &ignite, &ignite, 0o750)?,
            dir(&tls, &ignite, &ignite, 0o700)?,
        ],
        files: vec![File {
            path: config_path,
            owner: root,
            group: ignite,
            mode: Mode::new(0o640)?,
            content: xml(&cfg)?.into_bytes(),
        }],
        artifacts: vec![artifact, java],
        packages,
        units,
        tcp_ports: vec![cfg.thin_client_port, DISCOVERY_PORT, COMMUNICATION_PORT],
        service_ports: vec![ServicePort {
            name: "thin-client".to_owned(),
            port: cfg.thin_client_port,
            probe: Probe::IgniteThinClient,
        }],
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use quick_xml::Reader;
    use quick_xml::events::attributes::AttrError;
    use quick_xml::name::QName;

    use super::*;
    use crate::tests::{context, default_values, template};

    /// One parsed XML element: name, attributes (decoded), children, text (decoded).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct Node {
        pub name: String,
        pub attrs: Vec<(String, String)>,
        pub children: Vec<Node>,
        pub text: String,
    }

    fn qname(q: QName<'_>) -> String {
        q.0.to_owned()
    }

    fn open(e: &quick_xml::events::BytesStart<'_>) -> Node {
        let attrs = e
            .attributes()
            .map(|a| {
                let a = a.map_err(|e: AttrError| e.to_string()).unwrap();
                (
                    qname(a.key),
                    a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .unwrap()
                        .into_owned(),
                )
            })
            .collect();
        Node {
            name: qname(e.name()),
            attrs,
            children: Vec::new(),
            text: String::new(),
        }
    }

    /// Parses `text` into its root element, refusing doctypes, entities other than the
    /// predefined five, CDATA, comments and processing instructions. Whitespace-only
    /// text (indentation) is dropped.
    pub(crate) fn parse(text: &str) -> Node {
        let mut reader = Reader::from_str(text);
        let mut stack: Vec<Node> = vec![Node {
            name: String::new(),
            attrs: vec![],
            children: vec![],
            text: String::new(),
        }];
        loop {
            match reader.read_event().unwrap() {
                Event::Decl(_) => {}
                Event::Start(e) => stack.push(open(&e)),
                Event::Empty(e) => stack.last_mut().unwrap().children.push(open(&e)),
                Event::End(_) => {
                    let mut node = stack.pop().unwrap();
                    if node.text.trim().is_empty() {
                        node.text.clear();
                    }
                    stack.last_mut().unwrap().children.push(node);
                }
                Event::Text(t) => stack.last_mut().unwrap().text.push_str(&t.xml10_content()),
                Event::GeneralRef(r) => {
                    let name = AsRef::<str>::as_ref(&r).to_owned();
                    let c = match name.as_str() {
                        "lt" => "<",
                        "gt" => ">",
                        "amp" => "&",
                        "apos" => "'",
                        "quot" => "\"",
                        other => panic!("unexpected entity reference {other}"),
                    };
                    stack.last_mut().unwrap().text.push_str(c);
                }
                Event::Eof => break,
                other => panic!("unexpected XML event {other:?}"),
            }
        }
        let mut top = stack.pop().unwrap();
        assert!(stack.is_empty(), "unbalanced XML");
        assert_eq!(top.children.len(), 1, "one root element");
        top.children.pop().unwrap()
    }

    fn cfg() -> IgniteConfig {
        config(&default_values(), &context()).unwrap()
    }

    #[test]
    fn the_xml_matches_its_golden_snapshot() {
        insta::assert_snapshot!("ignite_xml", xml(&cfg()).unwrap());
    }

    #[test]
    fn the_xml_carries_the_typed_settings() {
        let root = parse(&xml(&cfg()).unwrap());
        assert_eq!(root.name, "beans");
        let bean = &root.children[0];
        let props: Vec<(&str, &str)> = bean
            .children
            .iter()
            .filter_map(|p| match p.attrs.as_slice() {
                [(n, name), (v, value)] if n == "name" && v == "value" => {
                    Some((name.as_str(), value.as_str()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            props,
            [
                ("igniteInstanceName", "ignite-0"),
                ("consistentId", "ignite-0"),
                ("workDirectory", WORK_DIRECTORY),
                ("clusterStateOnStart", "ACTIVE"),
            ]
        );
    }

    #[test]
    fn a_spring_expression_or_control_character_is_refused() {
        for bad in [
            "#{T(java.lang.Runtime)}",
            "${user.home}",
            "a\nb",
            "a\0b",
            "\u{ffff}",
        ] {
            let mut values = default_values();
            values.insert(
                "clusterName".to_owned(),
                quartier_schema::Value::String(bad.to_owned()),
            );
            assert!(
                matches!(
                    config(&values, &context()),
                    Err(Error::Value { ref name, .. }) if name == "clusterName"
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn wal_mode_outside_the_enum_is_refused() {
        let mut values = default_values();
        values.insert(
            "walMode".to_owned(),
            quartier_schema::Value::String("NONE".to_owned()),
        );
        assert!(matches!(
            config(&values, &context()),
            Err(Error::Value { ref name, .. }) if name == "walMode"
        ));
    }

    #[test]
    fn ints_outside_the_renderers_bounds_are_refused() {
        for (name, v) in [
            ("heapMiB", 0),
            ("heapMiB", i64::MAX),
            ("dataRegionMiB", -1),
            ("dataRegionMiB", i64::MAX),
            ("thinClientPort", 80),
            ("thinClientPort", 70000),
        ] {
            let mut values = default_values();
            values.insert(name.to_owned(), quartier_schema::Value::Int(v));
            assert!(
                matches!(
                    build(&template(), &values, &context()),
                    Err(Error::Value { name: ref n, .. }) if n == name
                ),
                "{name}={v}"
            );
        }
    }

    #[test]
    fn the_workload_has_its_ports_and_unit() {
        let w = build(&template(), &default_values(), &context()).unwrap();
        w.check().unwrap();
        assert_eq!(w.tcp_ports, [10800, 47500, 47100]);
        assert_eq!(
            w.service_ports,
            [ServicePort {
                name: "thin-client".to_owned(),
                port: 10800,
                probe: Probe::IgniteThinClient,
            }]
        );
        insta::assert_snapshot!("ignite_unit", unit(&w, "ignite").to_unit_file().unwrap());
    }

    /// The workload's unit named `name`.
    fn unit<'w>(w: &'w Workload, name: &str) -> &'w Unit {
        w.units
            .iter()
            .find(|u| u.name.as_str() == name)
            .unwrap_or_else(|| panic!("no unit {name}"))
    }

    #[test]
    fn a_persistent_node_gets_the_activation_oneshot() {
        let w = build(&template(), &default_values(), &context()).unwrap();
        w.check().unwrap();
        let names: Vec<&str> = w.units.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["ignite-tls", "ignite", "ignite-activate"]);
        insta::assert_snapshot!(
            "ignite_activate_unit",
            unit(&w, "ignite-activate").to_unit_file().unwrap()
        );
    }

    #[test]
    fn a_node_without_persistence_has_no_activation_oneshot() {
        let mut values = default_values();
        values.insert(
            "persistence".to_owned(),
            quartier_schema::Value::Bool(false),
        );
        let w = build(&template(), &values, &context()).unwrap();
        let names: Vec<&str> = w.units.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["ignite-tls", "ignite"]);
    }

    /// The template's artifact named `name`, for mutation.
    fn artifact<'t>(t: &'t mut AppTemplateSpec, name: &str) -> &'t mut quartier_api::ArtifactSpec {
        t.workload
            .artifacts
            .iter_mut()
            .find(|a| a.name == name)
            .unwrap_or_else(|| panic!("no artifact {name}"))
    }

    #[test]
    fn the_java_artifact_is_required() {
        let mut t = template();
        t.workload.artifacts.retain(|a| a.name != JAVA);
        let err = build(&t, &default_values(), &context()).unwrap_err();
        assert!(matches!(err, Error::Template(_)), "{err}");
        assert!(err.to_string().contains("X25519MLKEM768"), "{err}");
    }

    #[test]
    fn a_java_older_than_27_is_refused() {
        for old in [
            "OpenJDK21U-jre_x64_linux_hotspot_21.0.5_11.tar.gz",
            "OpenJDK25U-jre_x64_linux_hotspot_25.0.1_8.tar.gz",
            "OpenJDK8U-jre_x64_linux_hotspot_8u432b06.tar.gz",
        ] {
            let mut t = template();
            artifact(&mut t, JAVA).url = format!("https://example.com/jdk/{old}");
            let err = build(&t, &default_values(), &context()).unwrap_err();
            assert!(matches!(err, Error::Template(_)), "{old}: {err}");
            if !old.contains("8u") {
                let message = err.to_string();
                assert!(
                    message.contains("X25519MLKEM768 needs JDK 27 or later (ADR-0016)"),
                    "{message}"
                );
            }
        }
    }

    #[test]
    fn a_java_artifact_of_another_shape_is_refused() {
        for bad in [
            "jre.tar.gz",
            "OpenJDK27U-jdk_x64_linux_hotspot_27.0.1.1_4.tar.gz",
            "OpenJDK27U-jre_aarch64_linux_hotspot_27.0.1.1_4.tar.gz",
            "OpenJDK27U-jre_x64_linux_hotspot_27.0.1.1_4.zip",
            "OpenJDK27U-jre_x64_linux_hotspot_28.0.1_4.tar.gz",
            "OpenJDK27U-jre_x64_linux_hotspot_27..1_4.tar.gz",
            "OpenJDK27U-jre_x64_linux_hotspot_.tar.gz",
            "OpenJDKU-jre_x64_linux_hotspot_27.tar.gz",
            "OpenJDK99999U-jre_x64_linux_hotspot_99999.tar.gz",
        ] {
            let mut t = template();
            artifact(&mut t, JAVA).url = format!("https://example.com/jdk/{bad}");
            assert!(
                matches!(
                    build(&t, &default_values(), &context()),
                    Err(Error::Template(_))
                ),
                "{bad}"
            );
        }
        let mut t = template();
        artifact(&mut t, JAVA).url =
            "https://example.com/jdk/OpenJDK28U-jre_x64_linux_hotspot_28.0.1_4.tar.gz".to_owned();
        build(&t, &default_values(), &context()).expect("a later release is accepted");
        let mut t = template();
        artifact(&mut t, JAVA).sha512 = "00".to_owned();
        assert!(matches!(
            build(&t, &default_values(), &context()),
            Err(Error::Primitive { .. })
        ));
    }

    #[test]
    fn the_jre_is_pinned_and_unpacked_into_java_home() {
        let w = build(&template(), &default_values(), &context()).unwrap();
        let java = w
            .artifacts
            .iter()
            .find(|a| a.url.file_name().starts_with("OpenJDK"))
            .expect("the java artifact");
        assert_eq!(
            java.dest.as_str(),
            "/opt/ignite/OpenJDK27U-jre_x64_linux_hotspot_27.0.1.1_4.tar.gz"
        );
        assert_eq!(
            java.unpack,
            Some(Unpack::TarGz {
                into: SafePath::new(JAVA_HOME).unwrap(),
                strip_components: StripComponents::new(1).unwrap(),
            })
        );
        let jre = w
            .directories
            .iter()
            .find(|d| d.path.as_str() == JAVA_HOME)
            .expect("JAVA_HOME is declared");
        assert_eq!(
            (jre.owner.as_str(), jre.group.as_str(), jre.mode.octal()),
            ("root", "root", "0755".to_owned())
        );
    }

    #[test]
    fn the_node_runs_on_the_jre_and_offers_ml_kem_first() {
        let w = build(&template(), &default_values(), &context()).unwrap();
        for name in ["ignite", "ignite-activate"] {
            let u = unit(&w, name);
            assert!(
                u.environment
                    .contains(&("JAVA_HOME".to_owned(), JAVA_HOME.to_owned())),
                "{name}"
            );
            let opts = &u
                .environment
                .iter()
                .find(|(k, _)| k.ends_with("JVM_OPTS"))
                .unwrap_or_else(|| panic!("{name} has JVM options"))
                .1;
            let groups = opts
                .split(' ')
                .find_map(|o| o.strip_prefix("-Djdk.tls.namedGroups="))
                .unwrap_or_else(|| panic!("{name} names its groups"));
            assert_eq!(groups.split(',').next(), Some("X25519MLKEM768"), "{name}");
        }
        assert_eq!(
            unit(&w, "ignite").requires,
            [UnitName::new("ignite-tls").unwrap()]
        );
    }

    #[test]
    fn the_tls_oneshot_makes_the_key_once_as_ignite() {
        let w = build(&template(), &default_values(), &context()).unwrap();
        let u = unit(&w, "ignite-tls");
        assert_eq!(u.service_type, ServiceType::Oneshot);
        assert_eq!(u.user.as_str(), "ignite");
        assert_eq!(u.skip_if_exists.as_ref().unwrap().as_str(), KEYSTORE_PATH);
        assert_eq!(u.exec_start[0], "/opt/ignite/jre/bin/keytool");
        let argv = u.exec_start.join(" ");
        for want in [
            "-genkeypair -alias node -keyalg EC -groupname secp256r1",
            "-sigalg SHA256withECDSA -dname CN=quartier-ignite -validity 90",
            "-keystore /var/lib/ignite/tls/node.p12 -storetype PKCS12",
        ] {
            assert!(argv.contains(want), "{argv}");
        }
        let tls = w
            .directories
            .iter()
            .find(|d| d.path.as_str() == TLS_DIRECTORY)
            .expect("the TLS directory is declared");
        assert_eq!(
            (tls.owner.as_str(), tls.group.as_str(), tls.mode.octal()),
            ("ignite", "ignite", "0700".to_owned())
        );
        insta::assert_snapshot!("ignite_tls_unit", u.to_unit_file().unwrap());
    }

    #[test]
    fn the_activation_oneshot_connects_over_tls_1_3() {
        let w = build(&template(), &default_values(), &context()).unwrap();
        let argv = unit(&w, "ignite-activate").exec_start.join(" ");
        for want in [
            "--keystore-type PKCS12 --keystore /var/lib/ignite/tls/node.p12",
            "--truststore-type PKCS12 --truststore /var/lib/ignite/tls/node.p12",
            "--ssl-protocol TLSv1.3 --set-state ACTIVE --yes",
        ] {
            assert!(argv.contains(want), "{argv}");
        }
    }

    #[test]
    fn the_thin_client_serves_tls_1_3_from_the_keystore() {
        let root = parse(&xml(&cfg()).unwrap());
        let connector = &root.children[0]
            .children
            .iter()
            .find(|p| p.attrs == [("name".to_owned(), "clientConnectorConfiguration".to_owned())])
            .expect("the client connector")
            .children[0];
        let bean = &root.children[0];
        assert_eq!(
            prop(bean, &["clientConnectorConfiguration", "sslEnabled"]),
            "true"
        );
        assert_eq!(
            prop(
                bean,
                &["clientConnectorConfiguration", "useIgniteSslContextFactory"]
            ),
            "false"
        );
        for (name, want) in [
            ("keyStoreFilePath", KEYSTORE_PATH),
            ("keyStorePassword", KEYSTORE_PASSWORD_NOT_A_SECRET),
            ("keyStoreType", "PKCS12"),
            ("trustStoreFilePath", KEYSTORE_PATH),
            ("trustStorePassword", KEYSTORE_PASSWORD_NOT_A_SECRET),
            ("trustStoreType", "PKCS12"),
        ] {
            assert_eq!(
                prop(
                    bean,
                    &["clientConnectorConfiguration", "sslContextFactory", name]
                ),
                want,
                "{name}"
            );
        }
        let factory = &connector
            .children
            .iter()
            .find(|p| p.attrs == [("name".to_owned(), "sslContextFactory".to_owned())])
            .expect("the SSL context factory")
            .children[0];
        assert_eq!(
            factory.attrs,
            [(
                "class".to_owned(),
                "org.apache.ignite.ssl.SslContextFactory".to_owned()
            )]
        );
        let protocols = factory
            .children
            .iter()
            .find(|p| p.attrs == [("name".to_owned(), "protocols".to_owned())])
            .expect("protocols");
        let [list] = protocols.children.as_slice() else {
            panic!("one list");
        };
        let values: Vec<&str> = list.children.iter().map(|v| v.text.as_str()).collect();
        assert_eq!(values, ["TLSv1.3"]);
    }

    #[test]
    fn the_distribution_artifact_is_required_and_https() {
        let mut t = template();
        t.workload.artifacts.clear();
        assert!(matches!(
            build(&t, &default_values(), &context()),
            Err(Error::Template(_))
        ));
        for name in [DISTRIBUTION, JAVA] {
            let mut t = template();
            let a = artifact(&mut t, name);
            a.url = a.url.replace("https:", "http:");
            assert!(
                matches!(
                    build(&t, &default_values(), &context()),
                    Err(Error::Primitive { .. })
                ),
                "{name}"
            );
        }
        let mut t = template();
        artifact(&mut t, DISTRIBUTION).url = "https://example.com/ignite.zip".to_owned();
        assert!(matches!(
            build(&t, &default_values(), &context()),
            Err(Error::Template(_))
        ));
        let mut t = template();
        artifact(&mut t, DISTRIBUTION).sha512 = "00".to_owned();
        assert!(matches!(
            build(&t, &default_values(), &context()),
            Err(Error::Primitive { .. })
        ));
    }

    #[test]
    fn a_bad_package_name_is_refused() {
        let mut t = template();
        t.workload.packages.push("curl; id".to_owned());
        assert!(matches!(
            build(&t, &default_values(), &context()),
            Err(Error::Primitive { .. })
        ));
    }

    /// The `value` of the `<property name="...">` at `path` (names of nested
    /// properties, each holding one bean), from the configuration bean.
    fn prop<'n>(bean: &'n Node, path: &[&str]) -> &'n str {
        let (last, inner) = path.split_last().unwrap();
        let mut bean = bean;
        for name in inner {
            let p = bean
                .children
                .iter()
                .find(|p| {
                    p.attrs
                        .first()
                        .is_some_and(|(k, v)| k == "name" && v == name)
                })
                .unwrap_or_else(|| panic!("no property {name}"));
            assert_eq!(p.children.len(), 1, "{name} holds one bean");
            bean = &p.children[0];
        }
        let p = bean
            .children
            .iter()
            .find(|p| {
                p.attrs
                    .first()
                    .is_some_and(|(k, v)| k == "name" && v == last)
            })
            .unwrap_or_else(|| panic!("no property {last}"));
        match p.attrs.as_slice() {
            [_, (k, v)] if k == "value" => v,
            _ => panic!("{last} has no value"),
        }
    }

    /// Reads the typed settings back out of parsed Spring XML: the inverse of [`xml`].
    pub(crate) fn read_config(root: &Node) -> IgniteConfig {
        assert_eq!(root.name, "beans");
        assert_eq!(root.children.len(), 1, "one bean");
        let bean = &root.children[0];
        let instance_name = prop(bean, &["igniteInstanceName"]).to_owned();
        assert_eq!(prop(bean, &["consistentId"]), instance_name);
        let attributes = bean
            .children
            .iter()
            .find(|p| p.attrs == [("name".to_owned(), "userAttributes".to_owned())])
            .expect("userAttributes");
        let [map] = attributes.children.as_slice() else {
            panic!("one map");
        };
        let [entry] = map.children.as_slice() else {
            panic!("one entry");
        };
        let [(k, key), (v, cluster_name)] = entry.attrs.as_slice() else {
            panic!("an entry is a key and a value");
        };
        assert_eq!(
            (k.as_str(), key.as_str(), v.as_str()),
            ("key", CLUSTER_NAME_ATTRIBUTE, "value")
        );
        let storage = "dataStorageConfiguration";
        let region = "defaultDataRegionConfiguration";
        IgniteConfig {
            instance_name,
            cluster_name: cluster_name.clone(),
            persistence: match prop(bean, &[storage, region, "persistenceEnabled"]) {
                "true" => true,
                "false" => false,
                other => panic!("persistenceEnabled {other}"),
            },
            data_region_bytes: prop(bean, &[storage, region, "maxSize"]).parse().unwrap(),
            wal_mode: WalMode::parse(prop(bean, &[storage, "walMode"])).unwrap(),
            thin_client_port: prop(bean, &["clientConnectorConfiguration", "port"])
                .parse()
                .unwrap(),
        }
    }

    fn any_wal_mode() -> impl proptest::strategy::Strategy<Value = WalMode> {
        proptest::prop_oneof![
            proptest::strategy::Just(WalMode::LogOnly),
            proptest::strategy::Just(WalMode::Fsync),
            proptest::strategy::Just(WalMode::Background),
        ]
    }

    proptest::proptest! {
        /// parse(xml(c)) recovers c, for any cluster name the renderer accepts: XML's
        /// specials, quotes, whitespace runs and any non-control character come back
        /// exactly, through attribute normalization.
        #[test]
        fn the_xml_round_trips(
            cluster_name in "[^\\p{Cc}]{0,64}",
            instance_name in "[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?",
            persistence in proptest::prelude::any::<bool>(),
            region_mib in 16_i64..=(1 << 22),
            wal_mode in any_wal_mode(),
            thin_client_port in 1024_u16..,
        ) {
            proptest::prop_assume!(spring_value("clusterName", &cluster_name).is_ok());
            let c = IgniteConfig {
                instance_name,
                cluster_name,
                persistence,
                data_region_bytes: region_mib << 20,
                wal_mode,
                thin_client_port,
            };
            proptest::prop_assert_eq!(read_config(&parse(&xml(&c).unwrap())), c);
        }
    }
}
