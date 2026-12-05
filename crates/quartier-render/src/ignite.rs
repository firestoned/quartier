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
//! `apache-ignite-<version>-bin.zip`.

use std::io;

use quartier_api::AppTemplateSpec;
use quick_xml::Writer;
use quick_xml::events::{BytesDecl, BytesText, Event};

use crate::claims::Workload;
use crate::primitives::{
    AccountName, AppName, Artifact, Directory, File, HttpsUrl, Mode, Package, SafePath, Sha512,
    UnitName, User,
};
use crate::unit::{Restart, ServiceType, Unit};
use crate::values::{self, Values};
use crate::{Error, RenderContext, ServicePort};

/// The template artifact the builder installs.
pub const DISTRIBUTION: &str = "distribution";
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
        |w| property(w, "port", &c.thin_client_port.to_string()),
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

/// The oneshot that activates a persistent node once it answers.
///
/// With native persistence, a node's first start ignores `clusterStateOnStart` and stays
/// inactive until something activates it (later starts restore the stored state). This
/// unit runs `control.sh --set-state ACTIVE --yes` against the node's own thin-client
/// port on loopback, retrying every 10 seconds until the node answers; on later boots it
/// is a harmless no-op. 2.17's control utility speaks the thin-client protocol, so the
/// deprecated REST/GridClient connector (11211) is not needed. Neither `ignite.sh` nor the
/// node writes under `/opt` once `workDirectory` is set; `control.sh` would (its log goes
/// to `IGNITE_HOME/work`), so it gets `IGNITE_WORK_DIR`.
fn activate_unit(node: &Unit, home: &SafePath, thin_client_port: u16) -> Result<Unit, Error> {
    Ok(Unit {
        name: UnitName::new("ignite-activate")?,
        description: "Activate the Apache Ignite node once it answers (quartier)".to_owned(),
        service_type: ServiceType::Oneshot,
        requires: vec![node.name.clone()],
        start_limit_interval_sec: Some(0),
        user: node.user.clone(),
        group: node.group.clone(),
        exec_start: vec![
            home.join("bin")?.join("control.sh")?.to_string(),
            "--host".to_owned(),
            "127.0.0.1".to_owned(),
            "--port".to_owned(),
            thin_client_port.to_string(),
            "--set-state".to_owned(),
            "ACTIVE".to_owned(),
            "--yes".to_owned(),
        ],
        environment: vec![
            ("IGNITE_HOME".to_owned(), home.to_string()),
            // control.sh logs under its work directory, IGNITE_HOME/work by default,
            // which ProtectSystem=strict keeps read-only: point it at the node's.
            ("IGNITE_WORK_DIR".to_owned(), WORK_DIRECTORY.to_owned()),
            (
                "CONTROL_JVM_OPTS".to_owned(),
                "-Xms64m -Xmx256m -Djava.net.preferIPv4Stack=true".to_owned(),
            ),
        ],
        working_directory: node.working_directory.clone(),
        restart: Restart::OnFailure,
        restart_sec: 10,
        limit_nofile: None,
        read_write_paths: node.read_write_paths.clone(),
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
        unzip_into: Some(opt.clone()),
        url,
    };
    let packages = template
        .workload
        .packages
        .iter()
        .map(|p| Package::new(p))
        .collect::<Result<Vec<_>, _>>()?;

    let ignite = AccountName::new("ignite")?;
    let root = AccountName::root();
    let data = SafePath::new("/var/lib/ignite")?;
    let config_path = SafePath::new(CONFIG_PATH)?;
    let dir = |path: &SafePath, owner: &AccountName, group: &AccountName, mode| {
        Ok::<_, Error>(Directory {
            path: path.clone(),
            owner: owner.clone(),
            group: group.clone(),
            mode: Mode::new(mode)?,
        })
    };

    let unit = Unit {
        name: UnitName::new("ignite")?,
        description: "Apache Ignite server node (quartier)".to_owned(),
        service_type: ServiceType::Simple,
        requires: vec![],
        start_limit_interval_sec: None,
        user: ignite.clone(),
        group: ignite.clone(),
        exec_start: vec![
            home.join("bin")?.join("ignite.sh")?.to_string(),
            config_path.to_string(),
        ],
        environment: vec![
            ("IGNITE_HOME".to_owned(), home.to_string()),
            (
                "JVM_OPTS".to_owned(),
                format!("-Xms{heap_mib}m -Xmx{heap_mib}m -Djava.net.preferIPv4Stack=true"),
            ),
        ],
        working_directory: Some(data.clone()),
        restart: Restart::OnFailure,
        restart_sec: 10,
        limit_nofile: Some(65536),
        read_write_paths: vec![data.clone()],
    };
    let mut units = vec![unit];
    if cfg.persistence {
        units.push(activate_unit(&units[0], &home, cfg.thin_client_port)?);
    }

    Ok(Workload {
        app: AppName::new("ignite")?,
        users: vec![User {
            name: ignite.clone(),
            home: data.clone(),
        }],
        directories: vec![
            dir(&SafePath::new("/etc/ignite")?, &root, &ignite, 0o750)?,
            dir(&opt, &root, &root, 0o755)?,
            dir(&data, &ignite, &ignite, 0o750)?,
            dir(&SafePath::new(WORK_DIRECTORY)?, &ignite, &ignite, 0o750)?,
        ],
        files: vec![File {
            path: config_path,
            owner: root,
            group: ignite,
            mode: Mode::new(0o640)?,
            content: xml(&cfg)?.into_bytes(),
        }],
        artifacts: vec![artifact],
        packages,
        units,
        tcp_ports: vec![cfg.thin_client_port, DISCOVERY_PORT, COMMUNICATION_PORT],
        service_ports: vec![ServicePort {
            name: "thin-client".to_owned(),
            port: cfg.thin_client_port,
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
                port: 10800
            }]
        );
        insta::assert_snapshot!("ignite_unit", w.units[0].to_unit_file().unwrap());
    }

    #[test]
    fn a_persistent_node_gets_the_activation_oneshot() {
        let w = build(&template(), &default_values(), &context()).unwrap();
        w.check().unwrap();
        let names: Vec<&str> = w.units.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["ignite", "ignite-activate"]);
        insta::assert_snapshot!("ignite_activate_unit", w.units[1].to_unit_file().unwrap());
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
        assert_eq!(names, ["ignite"]);
    }

    #[test]
    fn the_distribution_artifact_is_required_and_https() {
        let mut t = template();
        t.workload.artifacts.clear();
        assert!(matches!(
            build(&t, &default_values(), &context()),
            Err(Error::Template(_))
        ));
        let mut t = template();
        t.workload.artifacts[0].url = t.workload.artifacts[0].url.replace("https:", "http:");
        assert!(matches!(
            build(&t, &default_values(), &context()),
            Err(Error::Primitive { .. })
        ));
        let mut t = template();
        t.workload.artifacts[0].url = "https://example.com/ignite.zip".to_owned();
        assert!(matches!(
            build(&t, &default_values(), &context()),
            Err(Error::Template(_))
        ));
        let mut t = template();
        t.workload.artifacts[0].sha512 = "00".to_owned();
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
