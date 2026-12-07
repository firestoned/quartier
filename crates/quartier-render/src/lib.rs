// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! The renderer: the other half of quartier's security core.
//!
//! A template is a set of closed primitives (file, directory, unit, user, artifact) and an
//! instance's validated values fill typed slots in them. Every output format (cloud-config
//! YAML, Ignite XML, collector YAML) is built as typed data and serialized, never assembled
//! from strings, so escaping is the serializer's job (ADR-0004). Claims (ports, paths,
//! users, units) are collected per workload and checked for conflicts before anything is
//! emitted.
//!
//! A customer value reaches the user-data only inside a base64-encoded file, where the
//! workload builder placed it as a typed value of that file's own format. `runcmd` and
//! every unit's `ExecStart` are fixed by the builder.
//!
//! Pure: no I/O, no async, no unsafe.

#![forbid(unsafe_code)]

pub mod claims;
mod cloud_config;
mod ignite;
pub mod ingest;
pub mod primitives;
pub mod unit;
mod values;

use quartier_api::{AppTemplateSpec, WorkloadKind};
use quartier_schema::Validated;
use sha2::{Digest, Sha256};

pub use claims::{Claim, Workload};

/// Who the render is for: names the controller owns, never customer values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderContext {
    /// The `AppInstance`'s namespace.
    pub namespace: String,
    /// The `AppInstance`'s name.
    pub name: String,
    /// The VM's hostname, chosen by the controller.
    pub hostname: String,
}

/// A port the workload serves on, for the connection Secret and the readiness probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePort {
    /// A short name, for example `thin-client`.
    pub name: String,
    /// The TCP port.
    pub port: u16,
    /// How the controller decides that the port serves. The workload's builder chooses it;
    /// neither a template author nor a customer can.
    pub probe: Probe,
}

/// How the controller's readiness probe decides that a [`ServicePort`] serves
/// ([ADR-0017](../../../docs/adr/0017-a-readiness-probe-that-speaks-the-workloads-protocol.md)).
/// A closed set: each is code in the controller, and a builder only names one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// A TCP connection opens.
    Tcp,
    /// Apache Ignite's thin client: a TLS 1.3 handshake that offers only `X25519MLKEM768`,
    /// a thin-client handshake the node accepts, and a request that only an active cluster
    /// answers.
    IgniteThinClient,
}

/// The output of a render.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    /// The complete user-data, beginning `#cloud-config\n`.
    pub user_data: String,
    /// The ports clients use; the first is the readiness probe's.
    pub ports: Vec<ServicePort>,
    /// The SHA-256 of `user_data`, lowercase hex (for `status.renderedDigest`).
    pub digest: String,
    /// Every claim the VM's workloads hold, primary first.
    pub claims: Vec<Claim>,
}

/// Why a render was refused. Messages name the parameter, field or rule, and never echo
/// a customer value.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The capability is not built yet. Fail closed: nothing renders by default.
    #[error("rendering is not implemented yet (roadmap 02)")]
    NotImplemented,
    /// A refusal from the validator, carried through.
    #[error(transparent)]
    Schema(#[from] quartier_schema::Error),
    /// A validated value the renderer still cannot place safely.
    #[error("parameter {name}: {reason}")]
    Value {
        /// The parameter.
        name: String,
        /// The rule it broke.
        reason: &'static str,
    },
    /// A render context field that is not a Kubernetes-shaped name.
    #[error("render context {field}: {reason}")]
    Context {
        /// The field.
        field: &'static str,
        /// The rule it broke.
        reason: &'static str,
    },
    /// The template does not fit its workload kind (a missing artifact or parameter).
    #[error("template: {0}")]
    Template(String),
    /// A path that is not normalized or not allowed.
    #[error("path {path:?}: {reason}")]
    Path {
        /// The path, escaped by `Debug` formatting.
        path: String,
        /// The rule it broke.
        reason: &'static str,
    },
    /// A primitive's field outside its vocabulary.
    #[error("{kind}: {reason}")]
    Primitive {
        /// What was being built.
        kind: &'static str,
        /// The rule it broke.
        reason: &'static str,
    },
    /// A unit field that cannot be written safely.
    #[error("unit {unit}, {field}: {reason}")]
    Unit {
        /// The unit.
        unit: String,
        /// The directive.
        field: &'static str,
        /// The rule it broke.
        reason: &'static str,
    },
    /// A workload that is not self-consistent.
    #[error("workload {app}: {reason}")]
    Workload {
        /// The workload's application name.
        app: String,
        /// What is wrong.
        reason: String,
    },
    /// Two claims of the same port, path, user or unit.
    #[error("claim conflict: {claim} is claimed by {first} and by {second}")]
    Conflict {
        /// The claim.
        claim: String,
        /// The workload that claimed it first.
        first: String,
        /// The workload that claimed it again.
        second: String,
    },
    /// A serializer failed.
    #[error("serializing {format}: {message}")]
    Serialize {
        /// The output format.
        format: &'static str,
        /// The serializer's message.
        message: String,
    },
}

/// Renders one instance of a template from its validated values.
pub fn render(
    template: &AppTemplateSpec,
    values: &Validated,
    ctx: &RenderContext,
) -> Result<Rendered, Error> {
    render_values(template, &values::from_validated(values), ctx)
}

/// The render itself, over the renderer's own input shape.
fn render_values(
    template: &AppTemplateSpec,
    values: &values::Values,
    ctx: &RenderContext,
) -> Result<Rendered, Error> {
    check_context(ctx)?;
    let primary = match template.workload.kind {
        WorkloadKind::Ignite => ignite::build(template, values, ctx)?,
    };
    let workloads = [primary];
    for w in &workloads {
        w.check()?;
    }
    let claims = claims::check_claims(&workloads)?;
    let user_data = cloud_config::render(&ctx.hostname, &workloads)?;
    let digest = hex::encode(Sha256::digest(user_data.as_bytes()));
    Ok(Rendered {
        user_data,
        ports: workloads[0].service_ports.clone(),
        digest,
        claims,
    })
}

/// `[a-z0-9]([a-z0-9-]*[a-z0-9])?`, or with `.` too when `dots`, at most `max` bytes.
fn dns_name(name: &str, max: usize, dots: bool) -> bool {
    let bytes = name.as_bytes();
    let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    !bytes.is_empty()
        && bytes.len() <= max
        && bytes.first().is_some_and(edge)
        && bytes.last().is_some_and(edge)
        && bytes
            .iter()
            .all(|b| edge(b) || *b == b'-' || (dots && *b == b'.'))
}

/// The context comes from the controller, but it is checked like everything else.
fn check_context(ctx: &RenderContext) -> Result<(), Error> {
    if !dns_name(&ctx.namespace, 63, false) {
        return Err(Error::Context {
            field: "namespace",
            reason: "not a DNS-1123 label",
        });
    }
    if !dns_name(&ctx.name, 253, true) {
        return Err(Error::Context {
            field: "name",
            reason: "not a DNS-1123 subdomain",
        });
    }
    if !dns_name(&ctx.hostname, 63, false) {
        return Err(Error::Context {
            field: "hostname",
            reason: "not a DNS-1123 label",
        });
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;
    use quartier_api::{AppTemplate, ParameterType};
    use quartier_schema::Value;
    use quartier_testkit::injection::CORPUS;

    use super::*;
    use crate::cloud_config::tests::decode_base64;
    use crate::ignite::tests::{Node, parse};

    const TEMPLATE: &str = include_str!("../../../examples/apache-ignite/apptemplate.yaml");

    /// The example template, parsed as the API server would hold it.
    pub(crate) fn template() -> AppTemplateSpec {
        serde_saphyr::from_str::<AppTemplate>(TEMPLATE)
            .expect("the example template parses")
            .spec
    }

    /// Every parameter at its default, as the validator will produce for an empty
    /// instance.
    pub(crate) fn default_values() -> values::Values {
        template()
            .parameters
            .iter()
            .map(|p| {
                let d = p
                    .default
                    .as_ref()
                    .expect("every example parameter has a default");
                let v = match p.type_ {
                    ParameterType::Bool => Value::Bool(d.as_bool().unwrap()),
                    ParameterType::Int => Value::Int(d.as_i64().unwrap()),
                    ParameterType::String | ParameterType::Enum => {
                        Value::String(d.as_str().unwrap().to_owned())
                    }
                    ParameterType::List => unreachable!("no list parameters"),
                };
                (p.name.clone(), v)
            })
            .collect()
    }

    pub(crate) fn context() -> RenderContext {
        RenderContext {
            namespace: "default".to_owned(),
            name: "ignite-0".to_owned(),
            hostname: "ignite-0".to_owned(),
        }
    }

    fn baseline() -> Rendered {
        render_values(&template(), &default_values(), &context()).unwrap()
    }

    fn yaml(user_data: &str) -> serde_json::Value {
        assert!(user_data.starts_with("#cloud-config\n"));
        serde_saphyr::from_str(user_data).expect("user-data parses as YAML")
    }

    fn files(doc: &serde_json::Value) -> &Vec<serde_json::Value> {
        doc["write_files"].as_array().unwrap()
    }

    fn file_content(doc: &serde_json::Value, path: &str) -> String {
        let f = files(doc)
            .iter()
            .find(|f| f["path"] == path)
            .unwrap_or_else(|| panic!("no file {path}"));
        assert_eq!(f["encoding"], "b64");
        String::from_utf8(decode_base64(f["content"].as_str().unwrap())).unwrap()
    }

    fn set_attr(node: &mut Node, element: &str, key: (&str, &str), attr: &str, value: &str) {
        if node.name == element && node.attrs.iter().any(|(k, v)| k == key.0 && v == key.1) {
            for (k, v) in &mut node.attrs {
                if k == attr {
                    value.clone_into(v);
                }
            }
        }
        for child in &mut node.children {
            set_attr(child, element, key, attr, value);
        }
    }

    /// The XML a render with `clusterName = value` must produce: the baseline tree, that
    /// one attribute changed.
    fn expected_xml(value: &str) -> Node {
        let mut tree = parse(&file_content(
            &yaml(&baseline().user_data),
            ignite::CONFIG_PATH,
        ));
        set_attr(
            &mut tree,
            "entry",
            ("key", ignite::CLUSTER_NAME_ATTRIBUTE),
            "value",
            value,
        );
        tree
    }

    /// Asserts a render with `clusterName = value` changed nothing but that attribute.
    fn assert_only_cluster_name_changed(rendered: &Rendered, value: &str) {
        let base = yaml(&baseline().user_data);
        let doc = yaml(&rendered.user_data);
        let keys = |d: &serde_json::Value| -> Vec<String> {
            d.as_object().unwrap().keys().cloned().collect()
        };
        assert_eq!(keys(&doc), keys(&base), "top-level keys changed");
        assert_eq!(doc["runcmd"], base["runcmd"], "runcmd changed");
        assert_eq!(files(&doc).len(), files(&base).len(), "write_files changed");
        for (f, b) in files(&doc).iter().zip(files(&base)) {
            if f["path"] == ignite::CONFIG_PATH {
                let mut f = f.clone();
                f["content"] = b["content"].clone();
                assert_eq!(&f, b, "the settings file's metadata changed");
            } else {
                assert_eq!(f, b, "a file other than the settings file changed");
            }
        }
        let mut doc_rest = doc.clone();
        let mut base_rest = base.clone();
        doc_rest.as_object_mut().unwrap().remove("write_files");
        base_rest.as_object_mut().unwrap().remove("write_files");
        assert_eq!(doc_rest, base_rest);
        assert_eq!(
            parse(&file_content(&doc, ignite::CONFIG_PATH)),
            expected_xml(value),
            "the XML tree changed beyond the one attribute"
        );
    }

    fn with_param(name: &str, value: &str) -> values::Values {
        let mut values = default_values();
        values.insert(name.to_owned(), Value::String(value.to_owned()));
        values
    }

    #[test]
    fn the_ignite_user_data_matches_its_golden_snapshot() {
        insta::assert_snapshot!("ignite_user_data", baseline().user_data);
    }

    #[test]
    fn a_render_reports_ports_digest_and_claims() {
        let r = baseline();
        assert_eq!(
            r.ports,
            [ServicePort {
                name: "thin-client".to_owned(),
                port: 10800,
                probe: Probe::IgniteThinClient,
            }]
        );
        assert_eq!(
            r.digest,
            hex::encode(Sha256::digest(r.user_data.as_bytes()))
        );
        assert_eq!(
            r.claims[..3],
            [
                Claim::TcpPort(10800),
                Claim::TcpPort(47500),
                Claim::TcpPort(47100)
            ]
        );
    }

    #[test]
    fn rendering_is_deterministic() {
        assert_eq!(baseline(), baseline());
    }

    #[test]
    fn the_user_data_has_exactly_the_expected_shape() {
        let user_data = baseline().user_data;
        let doc = yaml(&user_data);
        // Top-level keys in document order, from the text (a parsed map may sort them).
        let keys: Vec<&str> = user_data
            .lines()
            .filter(|l| !l.starts_with([' ', '-', '#']))
            .map(|l| l.split(':').next().unwrap())
            .collect();
        assert_eq!(
            keys,
            [
                "hostname",
                "preserve_hostname",
                "disable_root",
                "ssh_pwauth",
                "groups",
                "users",
                "package_update",
                "packages",
                "write_files",
                "runcmd"
            ]
        );
        assert_eq!(doc["runcmd"][0], serde_json::json!(["set", "-e"]));
        let runcmd = doc["runcmd"].as_array().unwrap();
        assert_eq!(
            runcmd[runcmd.len() - 2..],
            [
                serde_json::json!(["systemctl", "enable", "--now", "ignite.service"]),
                serde_json::json!([
                    "systemctl",
                    "enable",
                    "--now",
                    "--no-block",
                    "ignite-activate.service"
                ]),
            ]
        );
        let paths: Vec<&str> = files(&doc)
            .iter()
            .map(|f| f["path"].as_str().unwrap())
            .collect();
        assert_eq!(
            paths,
            [
                "/etc/systemd/system/ignite-tls.service",
                "/etc/systemd/system/ignite.service",
                "/etc/systemd/system/ignite-activate.service",
                "/etc/ignite/ignite.xml",
                "/opt/ignite/apache-ignite-2.17.0-bin.zip.sha512",
                "/opt/ignite/OpenJDK27U-jre_x64_linux_hotspot_27.0.1.1_4.tar.gz.sha512",
            ]
        );
        assert!(files(&doc).iter().all(|f| f["defer"] == true));
        assert_eq!(
            file_content(&doc, "/opt/ignite/apache-ignite-2.17.0-bin.zip.sha512"),
            format!(
                "{}  /opt/ignite/apache-ignite-2.17.0-bin.zip\n",
                template().workload.artifacts[0].sha512
            )
        );
        assert_eq!(
            file_content(&doc, ignite::CONFIG_PATH),
            ignite::xml(&ignite::config(&default_values(), &context()).unwrap()).unwrap()
        );
    }

    #[test]
    fn the_jre_is_digest_checked_then_unpacked_and_no_java_package_remains() {
        let doc = yaml(&baseline().user_data);
        let runcmd = doc["runcmd"].as_array().unwrap();
        let java = "/opt/ignite/OpenJDK27U-jre_x64_linux_hotspot_27.0.1.1_4.tar.gz";
        assert_eq!(
            file_content(&doc, &format!("{java}.sha512")),
            format!("{}  {java}\n", template().workload.artifacts[1].sha512)
        );
        // The JRE is digest-checked, then unpacked into JAVA_HOME, before any unit starts.
        let check = runcmd
            .iter()
            .position(|c| {
                c == &serde_json::json!([
                    "sha512sum",
                    "--check",
                    "--strict",
                    "--quiet",
                    format!("{java}.sha512")
                ])
            })
            .expect("the JRE's digest is checked");
        assert_eq!(
            runcmd[check + 1],
            serde_json::json!([
                "tar",
                "--extract",
                "--gzip",
                "--no-same-owner",
                "--file",
                java,
                "--directory",
                ignite::JAVA_HOME,
                "--strip-components",
                "1"
            ])
        );
        let reload = runcmd
            .iter()
            .position(|c| c == &serde_json::json!(["systemctl", "daemon-reload"]))
            .expect("units are loaded");
        assert!(reload > check + 1, "the JRE is in place before any unit");
        assert!(
            !doc["packages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p.as_str().unwrap().contains("openjdk"))
        );
    }

    #[test]
    fn a_thin_client_port_on_discovery_is_a_conflict() {
        let mut values = default_values();
        values.insert("thinClientPort".to_owned(), Value::Int(47500));
        assert!(matches!(
            render_values(&template(), &values, &context()),
            Err(Error::Conflict { .. })
        ));
    }

    #[test]
    fn a_bad_context_is_refused() {
        for (field, bad) in [
            ("namespace", "Default"),
            ("namespace", "a.b"),
            ("name", "-x"),
            ("name", ""),
            ("hostname", "a.b"),
            ("hostname", "x-"),
        ] {
            let mut ctx = context();
            match field {
                "namespace" => bad.clone_into(&mut ctx.namespace),
                "name" => bad.clone_into(&mut ctx.name),
                _ => bad.clone_into(&mut ctx.hostname),
            }
            assert!(
                matches!(
                    render_values(&template(), &default_values(), &ctx),
                    Err(Error::Context { field: f, .. }) if f == field
                ),
                "{field}={bad:?}"
            );
        }
    }

    /// The template's string-typed parameters: every one is an injection slot.
    fn string_slots() -> Vec<String> {
        template()
            .parameters
            .iter()
            .filter(|p| matches!(p.type_, ParameterType::String | ParameterType::Enum))
            .map(|p| p.name.clone())
            .collect()
    }

    #[test]
    fn the_injection_corpus_is_refused_or_inert_in_every_string_slot() {
        let slots = string_slots();
        assert_eq!(slots, ["clusterName", "walMode"]);
        let base = baseline().user_data;
        for slot in &slots {
            for entry in CORPUS {
                let what = format!("{slot} <- {}", entry.class);
                match render_values(&template(), &with_param(slot, entry.value), &context()) {
                    Err(Error::Value { name, .. }) => assert_eq!(&name, slot, "{what}"),
                    Err(other) => panic!("{what}: unexpected refusal {other}"),
                    Ok(rendered) => {
                        // Only clusterName is free text; walMode is a closed enum.
                        assert_eq!(slot, "clusterName", "{what} rendered");
                        assert_only_cluster_name_changed(&rendered, entry.value);
                        if !base.contains(entry.value) {
                            assert!(
                                !rendered.user_data.contains(entry.value),
                                "{what}: the raw value reached the user-data"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_corpus_is_refused_for_xml_only_by_rule() {
        // The values clusterName refuses are exactly the over-long ones and those with a
        // control character, an XML noncharacter or a Spring opener; everything else
        // renders as inert data.
        for entry in CORPUS {
            let refused = render_values(
                &template(),
                &with_param("clusterName", entry.value),
                &context(),
            )
            .is_err();
            let rule = entry.value.len() > 255
                || entry
                    .value
                    .chars()
                    .any(|c| c.is_control() || c == '\u{fffe}' || c == '\u{ffff}')
                || entry.value.contains("${")
                || entry.value.contains("#{");
            assert_eq!(refused, rule, "{}", entry.class);
        }
    }

    #[test]
    fn the_injection_corpus_is_refused_or_typed_in_every_context_field() {
        let base = yaml(&baseline().user_data);
        for entry in CORPUS {
            for field in ["namespace", "name", "hostname"] {
                let mut ctx = context();
                match field {
                    "namespace" => entry.value.clone_into(&mut ctx.namespace),
                    "name" => entry.value.clone_into(&mut ctx.name),
                    _ => entry.value.clone_into(&mut ctx.hostname),
                }
                let what = format!("{field} <- {}", entry.class);
                match render_values(&template(), &default_values(), &ctx) {
                    Err(Error::Context { field: f, .. }) => assert_eq!(f, field, "{what}"),
                    Err(other) => panic!("{what}: unexpected refusal {other}"),
                    Ok(rendered) => {
                        // Only a DNS-shaped value passes (`yes`, a YAML 1.1 boolean
                        // word); it must come back as the same string, not a bool.
                        assert!(dns_name(entry.value, 253, true), "{what}");
                        let doc = yaml(&rendered.user_data);
                        assert_eq!(doc["runcmd"], base["runcmd"], "{what}");
                        if field == "hostname" {
                            assert_eq!(doc["hostname"], entry.value, "{what}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_refusal_never_echoes_the_value() {
        for entry in CORPUS {
            for slot in string_slots() {
                if let Err(e) =
                    render_values(&template(), &with_param(&slot, entry.value), &context())
                {
                    assert!(!e.to_string().contains(entry.value), "{}", entry.class);
                }
            }
        }
    }

    #[test]
    fn values_reach_their_typed_slots() {
        let mut values: BTreeMap<String, Value> = default_values();
        values.insert("heapMiB".to_owned(), Value::Int(2048));
        values.insert("dataRegionMiB".to_owned(), Value::Int(1024));
        values.insert("persistence".to_owned(), Value::Bool(false));
        values.insert("walMode".to_owned(), Value::String("FSYNC".to_owned()));
        let doc = yaml(
            &render_values(&template(), &values, &context())
                .unwrap()
                .user_data,
        );
        let unit = file_content(&doc, "/etc/systemd/system/ignite.service");
        assert!(unit.contains("\nEnvironment=\"JVM_OPTS=-Xms2048m -Xmx2048m "));
        let xml = file_content(&doc, ignite::CONFIG_PATH);
        assert!(xml.contains("<property name=\"maxSize\" value=\"1073741824\"/>"));
        assert!(xml.contains("<property name=\"persistenceEnabled\" value=\"false\"/>"));
        assert!(xml.contains("<property name=\"walMode\" value=\"FSYNC\"/>"));
    }

    proptest! {
        #[test]
        fn cluster_name_shaped_values_never_change_the_structure(
            name in "[a-z][a-z0-9-]{0,30}"
        ) {
            let rendered =
                render_values(&template(), &with_param("clusterName", &name), &context())
                    .unwrap();
            assert_only_cluster_name_changed(&rendered, &name);
        }

        /// Every instance the validator accepts renders, twice the same, and reading the
        /// user-data back (YAML, then the base64 files, then the Spring XML and the unit
        /// file) recovers every value: parse(render(x)) is x, end to end.
        #[test]
        fn every_valid_instance_renders_and_reads_back(
            heap in 512_i64..=16384,
            region in 256_i64..=65536,
            persistence in any::<bool>(),
            wal in prop_oneof![Just("LOG_ONLY"), Just("FSYNC"), Just("BACKGROUND")],
            cluster in "[a-z][a-z0-9-]{0,30}",
            set in any::<[bool; 5]>(),
        ) {
            let given = [
                ("heapMiB", serde_json::json!(heap)),
                ("dataRegionMiB", serde_json::json!(region)),
                ("persistence", serde_json::json!(persistence)),
                ("walMode", serde_json::json!(wal)),
                ("clusterName", serde_json::json!(cluster)),
            ];
            let values: BTreeMap<String, serde_json::Value> = given
                .iter()
                .zip(set)
                .filter(|(_, set)| *set)
                .map(|((k, v), _)| ((*k).to_owned(), v.clone()))
                .collect();
            let t = template();
            let validated = quartier_schema::validate(&t.parameters, &values).unwrap();
            let rendered = render(&t, &validated, &context()).unwrap();
            prop_assert_eq!(&rendered, &render(&t, &validated, &context()).unwrap());

            let doc = yaml(&rendered.user_data);
            let read = crate::ignite::tests::read_config(&parse(&file_content(
                &doc,
                ignite::CONFIG_PATH,
            )));
            let want = |name: &str| validated.get(name).unwrap().clone();
            prop_assert_eq!(Value::String(read.cluster_name), want("clusterName"));
            prop_assert_eq!(Value::Bool(read.persistence), want("persistence"));
            prop_assert_eq!(Value::String(read.wal_mode.as_str().to_owned()), want("walMode"));
            prop_assert_eq!(Value::Int(read.data_region_bytes >> 20), want("dataRegionMiB"));
            prop_assert_eq!(read.data_region_bytes & ((1 << 20) - 1), 0);
            prop_assert_eq!(Value::Int(i64::from(read.thin_client_port)), want("thinClientPort"));
            prop_assert_eq!(read.instance_name, context().name);

            let unit = file_content(&doc, "/etc/systemd/system/ignite.service");
            let heap = validated.get_int("heapMiB").unwrap();
            let jvm: Vec<String> = unit
                .lines()
                .filter_map(|l| l.strip_prefix("Environment="))
                .flat_map(|l| crate::unit::tests::systemd_words(l, false))
                .filter_map(|w| w.strip_prefix("JVM_OPTS=").map(str::to_owned))
                .collect();
            prop_assert_eq!(jvm.len(), 1);
            let jvm_words: Vec<&str> = jvm[0].split(' ').collect();
            let xms = format!("-Xms{heap}m");
            let xmx = format!("-Xmx{heap}m");
            prop_assert_eq!(&jvm_words[..2], &[xms.as_str(), xmx.as_str()][..]);
        }

        #[test]
        fn arbitrary_strings_are_refused_or_inert(name in "\\PC{0,64}|.{0,16}") {
            if let Ok(rendered) =
                render_values(&template(), &with_param("clusterName", &name), &context())
            {
                assert_only_cluster_name_changed(&rendered, &name);
            }
        }
    }
}
