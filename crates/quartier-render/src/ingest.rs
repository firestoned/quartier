// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! Settings-file ingest ([ADR-0015](../../../docs/adr/0015-settings-file-ingest.md)): an
//! uploaded settings file becomes values for the template's own parameters, and nothing
//! else.
//!
//! The parser is the inverse of the workload's builder (`ignite.rs` for Apache Ignite): it
//! accepts a closed grammar, the properties the builder renders from parameters, and maps
//! each one back through the builder's units. Everything else is refused, never dropped:
//! a property the builder sets itself, an unknown element, attribute, property or bean
//! class, a duplicate, a doctype (and every entity declaration with it), a processing
//! instruction, CDATA, text outside an element, an entity XML does not predefine, and a
//! Spring expression or placeholder opener anywhere. The values then go through the same
//! validation and the same builder as any other value, so the customer's bytes never
//! reach the VM.
//!
//! A refusal names the place (built from the grammar's own names, or an unknown name only
//! when it is a plain identifier) and the rule, never a value.

use std::collections::BTreeMap;

use quartier_api::WorkloadKind;

/// The largest settings file the ingest reads, in bytes.
pub const MAX_SETTINGS_BYTES: usize = 64 * 1024;
/// The deepest element nesting the ingest reads (the grammar needs seven).
pub const MAX_DEPTH: usize = 12;

/// Values for the template's parameters, by parameter name.
pub type SettingsValues = BTreeMap<String, serde_json::Value>;

/// Why a settings file was refused: where, and which rule. Never the value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("settings: {place}: {rule}")]
pub struct Refusal {
    /// The place in the file: a path of the grammar's names, or `(document)`.
    pub place: String,
    /// The rule it broke.
    pub rule: &'static str,
}

/// Parses `bytes`, a settings file for a workload of `kind`, into parameter values.
pub fn ingest(kind: WorkloadKind, bytes: &[u8]) -> Result<SettingsValues, Refusal> {
    if bytes.len() > MAX_SETTINGS_BYTES {
        return Err(refusal(DOCUMENT, "larger than 64 KiB"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| refusal(DOCUMENT, "not UTF-8"))?;
    match kind {
        WorkloadKind::Ignite => ignite(text),
    }
}

/// `values` and the `settings` ingested from a file, as one set. A parameter in both is
/// refused: neither source silently wins (ADR-0015).
pub fn merge(
    values: &BTreeMap<String, serde_json::Value>,
    settings: SettingsValues,
) -> Result<BTreeMap<String, serde_json::Value>, Refusal> {
    let mut out = values.clone();
    for (name, value) in settings {
        if out.contains_key(&name) {
            // The name is one of the ingest's own parameter names, never customer text.
            return Err(refusal(name, "set both in values and in the settings file"));
        }
        out.insert(name, value);
    }
    Ok(out)
}

const DOCUMENT: &str = "(document)";
const UNPRINTABLE: &str = "(unprintable name)";

const IGNITE_CONFIGURATION: &str = "org.apache.ignite.configuration.IgniteConfiguration";
const DATA_STORAGE: &str = "org.apache.ignite.configuration.DataStorageConfiguration";
const DATA_REGION: &str = "org.apache.ignite.configuration.DataRegionConfiguration";
const CLIENT_CONNECTOR: &str = "org.apache.ignite.configuration.ClientConnectorConfiguration";
const MIB: i64 = 1 << 20;

fn refusal(place: impl Into<String>, rule: &'static str) -> Refusal {
    Refusal {
        place: place.into(),
        rule,
    }
}

/// `name` when it is a plain identifier, otherwise a placeholder: an unknown name is
/// customer text.
fn shown(name: &str) -> &str {
    let mut chars = name.chars();
    let plain = name.len() <= 64
        && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if plain { name } else { UNPRINTABLE }
}

fn join(place: &str, name: &str) -> String {
    if place.is_empty() {
        name.to_owned()
    } else {
        format!("{place}/{name}")
    }
}

/// An element, its attributes (normalized, in document order) and its child elements.
/// Comments and whitespace are gone; anything else between elements was refused.
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
}

impl Node {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Refuses an attribute outside `allowed`, and any value Spring would interpret.
    fn only_attrs(&self, place: &str, allowed: &[&str]) -> Result<(), Refusal> {
        for (key, value) in &self.attrs {
            if !allowed.contains(&key.as_str()) {
                return Err(refusal(
                    join(place, shown(key)),
                    "an attribute quartier does not take",
                ));
            }
            inert(place, value)?;
        }
        Ok(())
    }
}

/// Refuses what Spring would evaluate and what XML cannot carry as data.
fn inert(place: &str, value: &str) -> Result<(), Refusal> {
    if value.contains("#{") || value.contains("${") {
        return Err(refusal(place, "a Spring expression or placeholder"));
    }
    if value
        .chars()
        .any(|c| c.is_control() || c == '\u{fffe}' || c == '\u{ffff}')
    {
        return Err(refusal(place, "a character XML cannot carry as data"));
    }
    Ok(())
}

/// Reads the document into a tree, refusing every construct the grammar has no use for.
fn parse(text: &str) -> Result<Node, Refusal> {
    use quick_xml::Reader;
    use quick_xml::events::{BytesStart, Event};

    fn open(e: &BytesStart<'_>) -> Result<Node, Refusal> {
        let mut attrs = Vec::new();
        for a in e.attributes() {
            let a = a.map_err(|_| refusal(DOCUMENT, "not well-formed XML"))?;
            let value = a
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|_| refusal(DOCUMENT, "an entity XML does not predefine"))?;
            attrs.push((a.key.0.to_owned(), value.into_owned()));
        }
        Ok(Node {
            name: e.name().0.to_owned(),
            attrs,
            children: Vec::new(),
        })
    }

    let mut reader = Reader::from_str(text);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut first = true;
    loop {
        let event = reader
            .read_event()
            .map_err(|_| refusal(DOCUMENT, "not well-formed XML"))?;
        let was_first = std::mem::replace(&mut first, false);
        match event {
            Event::Decl(_) if was_first => {}
            Event::Decl(_) | Event::PI(_) => {
                return Err(refusal(DOCUMENT, "a processing instruction"));
            }
            Event::DocType(_) => return Err(refusal(DOCUMENT, "a doctype")),
            Event::CData(_) => return Err(refusal(DOCUMENT, "CDATA")),
            Event::GeneralRef(_) => return Err(refusal(DOCUMENT, "text outside a value")),
            Event::Text(t) => {
                if !t.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r')) {
                    return Err(refusal(DOCUMENT, "text outside a value"));
                }
            }
            Event::Comment(_) => {}
            Event::Start(e) | Event::Empty(e) if stack.len() + 1 > MAX_DEPTH => {
                let _ = e;
                return Err(refusal(DOCUMENT, "nested too deeply"));
            }
            Event::Start(e) => {
                if root.is_some() {
                    return Err(refusal(DOCUMENT, "more than one root element"));
                }
                stack.push(open(&e)?);
            }
            Event::Empty(e) => {
                let node = open(&e)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None if root.is_none() => root = Some(node),
                    None => return Err(refusal(DOCUMENT, "more than one root element")),
                }
            }
            Event::End(_) => {
                let node = stack
                    .pop()
                    .ok_or_else(|| refusal(DOCUMENT, "not well-formed XML"))?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => root = Some(node),
                }
            }
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(refusal(DOCUMENT, "not well-formed XML"));
    }
    root.ok_or_else(|| refusal(DOCUMENT, "no root element"))
}

/// Walks the `<property>` children of `bean`, refusing anything else and any name given
/// twice, and hands each one to `each` with its place.
fn properties(
    bean: &Node,
    place: &str,
    mut each: impl FnMut(&str, &Node, String) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let mut seen = std::collections::BTreeSet::new();
    for child in &bean.children {
        if child.name != "property" {
            return Err(refusal(
                join(place, shown(&child.name)),
                "an element quartier does not take",
            ));
        }
        let name = child
            .attr("name")
            .ok_or_else(|| refusal(place, "a property without a name"))?;
        let here = join(place, shown(name));
        child.only_attrs(&here, &["name", "value"])?;
        if !seen.insert(name) {
            return Err(refusal(here, "set twice"));
        }
        each(name, child, here)?;
    }
    Ok(())
}

/// A `<property name=… value=…/>`: its value.
fn leaf<'n>(prop: &'n Node, place: &str) -> Result<&'n str, Refusal> {
    match prop.attr("value") {
        Some(v) if prop.children.is_empty() => Ok(v),
        _ => Err(refusal(place, "not a property with a value")),
    }
}

/// A `<property name=…><bean class=…>…</bean></property>` of `class`: the bean.
fn bean<'n>(prop: &'n Node, place: &str, class: &str) -> Result<&'n Node, Refusal> {
    let [inner] = prop.children.as_slice() else {
        return Err(refusal(place, "not a property holding one bean"));
    };
    if prop.attr("value").is_some() || inner.name != "bean" {
        return Err(refusal(place, "not a property holding one bean"));
    }
    inner.only_attrs(place, &["class"])?;
    if inner.attr("class") != Some(class) {
        return Err(refusal(place, "a bean class quartier does not take"));
    }
    Ok(inner)
}

fn decimal(place: &str, value: &str) -> Result<i64, Refusal> {
    if value.is_empty() || value.len() > 18 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(refusal(place, "not a decimal integer"));
    }
    value
        .parse()
        .map_err(|_| refusal(place, "not a decimal integer"))
}

fn boolean(place: &str, value: &str) -> Result<bool, Refusal> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(refusal(place, "not true or false")),
    }
}

/// Apache Ignite's Spring XML, the inverse of `ignite::xml`.
fn ignite(text: &str) -> Result<SettingsValues, Refusal> {
    use serde_json::json;

    let root = parse(text)?;
    if root.name != "beans" {
        return Err(refusal(DOCUMENT, "not a Spring <beans> document"));
    }
    root.only_attrs("beans", &["xmlns", "xmlns:xsi", "xsi:schemaLocation"])?;
    let [config] = root.children.as_slice() else {
        return Err(refusal("beans", "not exactly one IgniteConfiguration bean"));
    };
    if config.name != "bean" {
        return Err(refusal(
            join("beans", shown(&config.name)),
            "an element quartier does not take",
        ));
    }
    config.only_attrs("beans/bean", &["id", "class"])?;
    if config.attr("class") != Some(IGNITE_CONFIGURATION) {
        return Err(refusal("beans/bean", "a bean class quartier does not take"));
    }

    let mut out = SettingsValues::new();
    properties(config, "", |name, prop, here| match name {
        "userAttributes" => user_attributes(prop, &here, &mut out),
        "dataStorageConfiguration" => data_storage(prop, &here, &mut out),
        "clientConnectorConfiguration" => {
            let connector = bean(prop, &here, CLIENT_CONNECTOR)?;
            properties(connector, &here, |name, prop, here| match name {
                "port" => {
                    let port = decimal(&here, leaf(prop, &here)?)?;
                    out.insert("thinClientPort".to_owned(), json!(port));
                    Ok(())
                }
                // The port's TLS (ADR-0016) is the builder's: the keystore, the protocol
                // and whether TLS is on at all are never a customer's to set.
                "sslEnabled"
                | "useIgniteSslContextFactory"
                | "sslContextFactory"
                | "sslClientAuth" => Err(refusal(here, "set by the template")),
                _ => Err(refusal(here, "a property quartier does not take")),
            })
        }
        "igniteInstanceName"
        | "consistentId"
        | "workDirectory"
        | "clusterStateOnStart"
        | "communicationSpi"
        | "discoverySpi" => Err(refusal(here, "set by the template")),
        _ => Err(refusal(here, "a property quartier does not take")),
    })?;
    Ok(out)
}

/// `userAttributes`: a map whose one allowed entry carries `clusterName`.
fn user_attributes(prop: &Node, here: &str, out: &mut SettingsValues) -> Result<(), Refusal> {
    let [map] = prop.children.as_slice() else {
        return Err(refusal(here, "not a property holding one map"));
    };
    if prop.attr("value").is_some() || map.name != "map" {
        return Err(refusal(here, "not a property holding one map"));
    }
    map.only_attrs(here, &[])?;
    for entry in &map.children {
        if entry.name != "entry" {
            return Err(refusal(
                join(here, shown(&entry.name)),
                "an element quartier does not take",
            ));
        }
        entry.only_attrs(here, &["key", "value"])?;
        let key = entry.attr("key").unwrap_or_default();
        if key != crate::ignite::CLUSTER_NAME_ATTRIBUTE {
            return Err(refusal(
                join(here, shown(key)),
                "a user attribute quartier does not take",
            ));
        }
        let value = entry
            .attr("value")
            .ok_or_else(|| refusal(here, "an entry without a value"))?;
        if out
            .insert("clusterName".to_owned(), serde_json::json!(value))
            .is_some()
        {
            return Err(refusal(here, "set twice"));
        }
    }
    Ok(())
}

/// `dataStorageConfiguration`: `walMode`, and the default data region's persistence and
/// size.
fn data_storage(prop: &Node, here: &str, out: &mut SettingsValues) -> Result<(), Refusal> {
    use serde_json::json;

    let storage = bean(prop, here, DATA_STORAGE)?;
    properties(storage, here, |name, prop, here| match name {
        "walMode" => {
            out.insert("walMode".to_owned(), json!(leaf(prop, &here)?));
            Ok(())
        }
        "defaultDataRegionConfiguration" => {
            let region = bean(prop, &here, DATA_REGION)?;
            properties(region, &here, |name, prop, here| match name {
                "persistenceEnabled" => {
                    let v = boolean(&here, leaf(prop, &here)?)?;
                    out.insert("persistence".to_owned(), json!(v));
                    Ok(())
                }
                "maxSize" => {
                    let bytes = decimal(&here, leaf(prop, &here)?)?;
                    if bytes % MIB != 0 {
                        return Err(refusal(here, "not a whole number of MiB"));
                    }
                    out.insert("dataRegionMiB".to_owned(), json!(bytes / MIB));
                    Ok(())
                }
                "name" => Err(refusal(here, "set by the template")),
                _ => Err(refusal(here, "a property quartier does not take")),
            })
        }
        _ => Err(refusal(here, "a property quartier does not take")),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    const BEANS_OPEN: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans"
       xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
       xsi:schemaLocation="http://www.springframework.org/schema/beans http://www.springframework.org/schema/beans/spring-beans.xsd">
    <bean id="ignite.cfg" class="org.apache.ignite.configuration.IgniteConfiguration">
"#;
    const BEANS_CLOSE: &str = "    </bean>\n</beans>\n";

    /// A settings file whose `IgniteConfiguration` bean holds `body`.
    fn doc(body: &str) -> String {
        format!("{BEANS_OPEN}{body}{BEANS_CLOSE}")
    }

    fn storage(inner: &str) -> String {
        format!(
            r#"<property name="dataStorageConfiguration">
    <bean class="org.apache.ignite.configuration.DataStorageConfiguration">{inner}</bean>
</property>"#
        )
    }

    fn region(inner: &str) -> String {
        storage(&format!(
            r#"<property name="defaultDataRegionConfiguration">
    <bean class="org.apache.ignite.configuration.DataRegionConfiguration">{inner}</bean>
</property>"#
        ))
    }

    fn cluster(attr_value: &str) -> String {
        format!(
            r#"<property name="userAttributes"><map>
    <entry key="quartier.io/cluster-name" value="{attr_value}"/>
</map></property>"#
        )
    }

    fn ok(text: &str) -> SettingsValues {
        ingest(WorkloadKind::Ignite, text.as_bytes()).expect("accepted")
    }

    fn refused(text: &str) -> Refusal {
        ingest(WorkloadKind::Ignite, text.as_bytes()).expect_err("refused")
    }

    fn values(v: serde_json::Value) -> SettingsValues {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn every_setting_the_builder_renders_comes_back_as_its_parameter() {
        let text = doc(&format!(
            r#"{}
<!-- a comment is ignored -->
{}
<property name="clientConnectorConfiguration">
    <bean class="org.apache.ignite.configuration.ClientConnectorConfiguration">
        <property name="port" value="10800"/>
    </bean>
</property>"#,
            cluster("orders"),
            storage(
                r#"<property name="walMode" value="FSYNC"/>
<property name="defaultDataRegionConfiguration">
    <bean class="org.apache.ignite.configuration.DataRegionConfiguration">
        <property name="persistenceEnabled" value="true"/>
        <property name="maxSize" value="2147483648"/>
    </bean>
</property>"#
            )
        ));
        assert_eq!(
            ok(&text),
            values(json!({
                "clusterName": "orders",
                "walMode": "FSYNC",
                "persistence": true,
                "dataRegionMiB": 2048,
                "thinClientPort": 10800,
            }))
        );
    }

    #[test]
    fn a_file_sets_only_what_it_holds() {
        assert_eq!(ok(&doc("")), SettingsValues::new());
        assert_eq!(
            ok(&doc(&storage(
                r#"<property name="walMode" value="BACKGROUND"/>"#
            ))),
            values(json!({"walMode": "BACKGROUND"}))
        );
        assert_eq!(
            ok(&doc(&region(
                r#"<property name="persistenceEnabled" value="false"/>"#
            ))),
            values(json!({"persistence": false}))
        );
    }

    #[test]
    fn the_declaration_and_bean_id_are_optional() {
        let text = r#"<beans><bean class="org.apache.ignite.configuration.IgniteConfiguration"><property name="userAttributes"><map><entry key="quartier.io/cluster-name" value="a"/></map></property></bean></beans>"#;
        assert_eq!(ok(text), values(json!({"clusterName": "a"})));
    }

    #[test]
    fn predefined_entities_and_character_references_decode() {
        assert_eq!(
            ok(&doc(&cluster("a&amp;b&#x41;&lt;"))),
            values(json!({"clusterName": "a&bA<"}))
        );
    }

    #[test]
    fn max_size_must_be_a_whole_number_of_mib() {
        let r = refused(&doc(&region(
            r#"<property name="maxSize" value="1048577"/>"#,
        )));
        assert_eq!(
            r.place,
            "dataStorageConfiguration/defaultDataRegionConfiguration/maxSize"
        );
        assert_eq!(r.rule, "not a whole number of MiB");
        for bad in [
            "-1048576", "1e9", "0x100000", "1048576L", "", " 1048576", "#{1}",
        ] {
            let text = doc(&region(&format!(
                r#"<property name="maxSize" value="{bad}"/>"#
            )));
            assert!(
                ingest(WorkloadKind::Ignite, text.as_bytes()).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_boolean_is_true_or_false_only() {
        for bad in ["yes", "TRUE", "1", "on", ""] {
            let r = refused(&doc(&region(&format!(
                r#"<property name="persistenceEnabled" value="{bad}"/>"#
            ))));
            assert_eq!(r.rule, "not true or false", "{bad:?}");
        }
    }

    #[test]
    fn the_port_is_a_decimal_integer() {
        let text = |v: &str| {
            doc(&format!(
                r#"<property name="clientConnectorConfiguration"><bean class="org.apache.ignite.configuration.ClientConnectorConfiguration"><property name="port" value="{v}"/></bean></property>"#
            ))
        };
        assert_eq!(ok(&text("70000")), values(json!({"thinClientPort": 70000})));
        assert_eq!(refused(&text("10800x")).rule, "not a decimal integer");
    }

    #[test]
    fn what_the_builder_sets_itself_is_refused_by_name() {
        for name in [
            "igniteInstanceName",
            "consistentId",
            "workDirectory",
            "clusterStateOnStart",
            "communicationSpi",
            "discoverySpi",
        ] {
            let r = refused(&doc(&format!(r#"<property name="{name}" value="x"/>"#)));
            assert_eq!(r.place, name);
            assert_eq!(r.rule, "set by the template");
        }
        let r = refused(&doc(&region(r#"<property name="name" value="other"/>"#)));
        assert_eq!(
            r.place,
            "dataStorageConfiguration/defaultDataRegionConfiguration/name"
        );
        assert_eq!(r.rule, "set by the template");
    }

    #[test]
    fn the_thin_client_tls_settings_are_the_templates() {
        let connector = |inner: &str| {
            doc(&format!(
                r#"<property name="clientConnectorConfiguration"><bean class="org.apache.ignite.configuration.ClientConnectorConfiguration"><property name="port" value="10800"/>{inner}</bean></property>"#
            ))
        };
        for (name, body) in [
            (
                "sslEnabled",
                r#"<property name="sslEnabled" value="false"/>"#,
            ),
            (
                "useIgniteSslContextFactory",
                r#"<property name="useIgniteSslContextFactory" value="true"/>"#,
            ),
            (
                "sslClientAuth",
                r#"<property name="sslClientAuth" value="true"/>"#,
            ),
            (
                "sslContextFactory",
                r#"<property name="sslContextFactory"><bean class="org.apache.ignite.ssl.SslContextFactory"><property name="keyStoreFilePath" value="/tmp/k.p12"/></bean></property>"#,
            ),
        ] {
            let r = refused(&connector(body));
            assert_eq!(r.place, format!("clientConnectorConfiguration/{name}"));
            assert_eq!(r.rule, "set by the template", "{name}");
        }
    }

    #[test]
    fn an_unknown_property_is_refused_and_named_only_when_printable() {
        let r = refused(&doc(
            r#"<property name="peerClassLoadingEnabled" value="true"/>"#,
        ));
        assert_eq!(r.place, "peerClassLoadingEnabled");
        assert_eq!(r.rule, "a property quartier does not take");
        let r = refused(&doc(r#"<property name="a b&lt;" value="true"/>"#));
        assert_eq!(r.place, "(unprintable name)");
        let r = refused(&doc(&storage(
            r#"<property name="walSegmentSize" value="1"/>"#,
        )));
        assert_eq!(r.place, "dataStorageConfiguration/walSegmentSize");
    }

    #[test]
    fn a_user_attribute_other_than_the_cluster_name_is_refused() {
        let r = refused(&doc(
            r#"<property name="userAttributes"><map><entry key="team" value="x"/></map></property>"#,
        ));
        assert_eq!(r.place, "userAttributes/team");
        assert_eq!(r.rule, "a user attribute quartier does not take");
    }

    #[test]
    fn a_setting_given_twice_is_refused() {
        let twice = format!("{}{}", cluster("a"), cluster("b"));
        assert_eq!(refused(&doc(&twice)).rule, "set twice");
        let r = refused(&doc(&storage(
            r#"<property name="walMode" value="FSYNC"/><property name="walMode" value="FSYNC"/>"#,
        )));
        assert_eq!(r.place, "dataStorageConfiguration/walMode");
        assert_eq!(r.rule, "set twice");
    }

    #[test]
    fn a_bean_of_another_class_is_refused() {
        let r = refused(&doc(
            r#"<property name="dataStorageConfiguration"><bean class="java.lang.ProcessBuilder"/></property>"#,
        ));
        assert_eq!(r.place, "dataStorageConfiguration");
        assert_eq!(r.rule, "a bean class quartier does not take");
        let r = refused(
            r#"<beans><bean class="org.springframework.beans.factory.config.MethodInvokingFactoryBean"/></beans>"#,
        );
        assert_eq!(r.place, "beans/bean");
    }

    #[test]
    fn the_document_holds_one_ignite_configuration() {
        for text in [
            "<beans/>",
            "<beans></beans>",
            &format!("{BEANS_OPEN}{BEANS_CLOSE}<beans/>"),
            &format!(
                "{BEANS_OPEN}</bean><bean class=\"org.apache.ignite.configuration.IgniteConfiguration\">{BEANS_CLOSE}"
            ),
            r#"<bean class="org.apache.ignite.configuration.IgniteConfiguration"/>"#,
            "",
        ] {
            assert!(
                ingest(WorkloadKind::Ignite, text.as_bytes()).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn spring_and_xml_machinery_is_refused() {
        let cases: [(&str, String); 9] = [
            (
                "a doctype",
                format!("<!DOCTYPE beans [<!ENTITY x \"y\">]>{}", doc("")),
            ),
            ("an entity XML does not predefine", doc(&cluster("&x;"))),
            (
                "a processing instruction",
                doc("<?xml-stylesheet href=\"x\"?>"),
            ),
            ("CDATA", doc("<![CDATA[x]]>")),
            ("text outside a value", doc("hello")),
            (
                "an element quartier does not take",
                doc(r#"<import resource="other.xml"/>"#),
            ),
            (
                "a Spring expression or placeholder",
                doc(&cluster("#{T(java.lang.Runtime)}")),
            ),
            (
                "a Spring expression or placeholder",
                doc(&cluster("${user.home}")),
            ),
            (
                "an attribute quartier does not take",
                doc(r#"<property name="userAttributes" ref="other"/>"#),
            ),
        ];
        for (rule, text) in cases {
            let r = refused(&text);
            assert_eq!(r.rule, rule, "{r}");
            assert!(!r.to_string().contains("Runtime"), "{r}");
            assert!(!r.to_string().contains("user.home"), "{r}");
        }
    }

    #[test]
    fn a_spring_opener_is_refused_wherever_it_sits() {
        let r = refused(&doc(&storage(
            r#"<property name="walMode" value="${wal}"/>"#,
        )));
        assert_eq!(r.place, "dataStorageConfiguration/walMode");
        assert_eq!(r.rule, "a Spring expression or placeholder");
        let r = refused(
            r##"<beans><bean id="#{x}" class="org.apache.ignite.configuration.IgniteConfiguration"/></beans>"##,
        );
        assert_eq!(r.rule, "a Spring expression or placeholder");
    }

    #[test]
    fn size_depth_and_encoding_are_bounded() {
        let big = doc(&format!("<!--{}-->", "x".repeat(MAX_SETTINGS_BYTES)));
        assert_eq!(refused(&big).rule, "larger than 64 KiB");
        let deep = format!(
            "<beans>{}{}</beans>",
            "<map>".repeat(MAX_DEPTH + 1),
            "</map>".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(refused(&deep).rule, "nested too deeply");
        let r = ingest(WorkloadKind::Ignite, b"<beans>\xff</beans>").unwrap_err();
        assert_eq!(r.rule, "not UTF-8");
    }

    /// Every hostile value of the corpus, in every string slot of the file, is refused or
    /// comes back exactly as the one value of its parameter: it never becomes structure.
    #[test]
    fn the_injection_corpus_is_refused_or_inert() {
        for entry in quartier_testkit::injection::CORPUS {
            let escaped = quick_xml::escape::escape(entry.value);
            for (param, text) in [
                ("clusterName", doc(&cluster(&escaped))),
                (
                    "walMode",
                    doc(&storage(&format!(
                        r#"<property name="walMode" value="{escaped}"/>"#
                    ))),
                ),
            ] {
                match ingest(WorkloadKind::Ignite, text.as_bytes()) {
                    Err(r) => assert!(
                        entry.value.len() < 4 || !r.to_string().contains(entry.value),
                        "{}: the refusal echoes the value",
                        entry.class
                    ),
                    Ok(v) => {
                        assert_eq!(v.len(), 1, "{}", entry.class);
                        // Attribute normalization turns whitespace controls into spaces;
                        // anything else comes back byte for byte.
                        let normalized: String = entry
                            .value
                            .chars()
                            .map(|c| {
                                if matches!(c, '\t' | '\n' | '\r') {
                                    ' '
                                } else {
                                    c
                                }
                            })
                            .collect();
                        assert_eq!(v[param], json!(normalized), "{}", entry.class);
                    }
                }
            }
        }
    }

    #[test]
    fn merging_refuses_a_parameter_set_twice() {
        let given = values(json!({"heapMiB": 1024, "walMode": "FSYNC"}));
        let merged = merge(&given, values(json!({"persistence": true}))).unwrap();
        assert_eq!(
            merged,
            values(json!({"heapMiB": 1024, "walMode": "FSYNC", "persistence": true}))
        );
        let r = merge(&given, values(json!({"walMode": "FSYNC"}))).unwrap_err();
        assert_eq!(r.place, "walMode");
        assert_eq!(r.rule, "set both in values and in the settings file");
    }

    /// The file's values go through the same validation and builder as any value: a
    /// setting the template locks is refused there, and the rendered XML is the builder's.
    #[test]
    fn ingested_values_validate_and_render_like_any_other() {
        let template = crate::tests::template();
        let schema = quartier_schema::Schema::new(&template.parameters).unwrap();
        let settings = ok(&doc(&region(
            r#"<property name="persistenceEnabled" value="true"/><property name="maxSize" value="1073741824"/>"#,
        )));
        let merged = merge(&BTreeMap::new(), settings).unwrap();
        let validated = schema.validate(&merged).expect("valid");
        let rendered =
            crate::render(&template, &validated, &crate::tests::context()).expect("renders");
        assert!(rendered.user_data.starts_with("#cloud-config"));
        let locked = ok(&doc(
            r#"<property name="clientConnectorConfiguration"><bean class="org.apache.ignite.configuration.ClientConnectorConfiguration"><property name="port" value="10900"/></bean></property>"#,
        ));
        assert!(
            schema.validate(&locked).is_err(),
            "thinClientPort is locked"
        );
    }

    /// A value as a customer would write it, escaped by an XML writer.
    fn write_settings(v: &SettingsValues) -> String {
        use std::fmt::Write as _;
        let esc =
            |s: &serde_json::Value| quick_xml::escape::escape(s.as_str().unwrap()).into_owned();
        let mut body = String::new();
        if let Some(c) = v.get("clusterName") {
            body.push_str(&cluster(&esc(c)));
        }
        let mut region_body = String::new();
        if let Some(p) = v.get("persistence") {
            write!(
                region_body,
                r#"<property name="persistenceEnabled" value="{p}"/>"#
            )
            .unwrap();
        }
        if let Some(m) = v.get("dataRegionMiB") {
            let bytes = m.as_i64().unwrap() << 20;
            write!(region_body, r#"<property name="maxSize" value="{bytes}"/>"#).unwrap();
        }
        let mut storage_body = String::new();
        if let Some(w) = v.get("walMode") {
            write!(
                storage_body,
                r#"<property name="walMode" value="{}"/>"#,
                esc(w)
            )
            .unwrap();
        }
        if !region_body.is_empty() {
            write!(
                storage_body,
                r#"<property name="defaultDataRegionConfiguration"><bean class="org.apache.ignite.configuration.DataRegionConfiguration">{region_body}</bean></property>"#
            )
            .unwrap();
        }
        if !storage_body.is_empty() {
            body.push_str(&storage(&storage_body));
        }
        if let Some(p) = v.get("thinClientPort") {
            write!(
                body,
                r#"<property name="clientConnectorConfiguration"><bean class="org.apache.ignite.configuration.ClientConnectorConfiguration"><property name="port" value="{p}"/></bean></property>"#
            )
            .unwrap();
        }
        doc(&body)
    }

    fn any_settings() -> impl Strategy<Value = SettingsValues> {
        // No control characters or noncharacters (refused), no Spring openers.
        let text = "[^\\p{Cc}$#\u{fffe}\u{ffff}]{0,40}";
        (
            proptest::option::of(text),
            proptest::option::of(text),
            proptest::option::of(any::<bool>()),
            proptest::option::of(0i64..(1 << 30)),
            proptest::option::of(0i64..1_000_000),
        )
            .prop_map(|(cluster, wal, persistence, mib, port)| {
                let mut v = SettingsValues::new();
                if let Some(c) = cluster {
                    v.insert("clusterName".into(), json!(c));
                }
                if let Some(w) = wal {
                    v.insert("walMode".into(), json!(w));
                }
                if let Some(p) = persistence {
                    v.insert("persistence".into(), json!(p));
                }
                if let Some(m) = mib {
                    v.insert("dataRegionMiB".into(), json!(m));
                }
                if let Some(p) = port {
                    v.insert("thinClientPort".into(), json!(p));
                }
                v
            })
    }

    proptest! {
        /// ingest(write(v)) == v for every set of the values a file can carry.
        #[test]
        fn what_a_customer_writes_comes_back(v in any_settings()) {
            let text = write_settings(&v);
            prop_assert_eq!(ingest(WorkloadKind::Ignite, text.as_bytes()), Ok(v));
        }

        /// Arbitrary bytes never panic the ingest.
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = ingest(WorkloadKind::Ignite, &bytes);
        }
    }
}
