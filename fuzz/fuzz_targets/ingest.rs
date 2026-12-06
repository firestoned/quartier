// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary bytes through the settings-file ingest (ADR-0015), then the validator and the
//! renderer of the Apache Ignite example template.
//!
//! The first byte chooses where the rest goes: the whole file, or the body of one of the
//! grammar's beans (`IgniteConfiguration`, its data storage, its default data region, its
//! client connector) or of the user-attribute map, inside a valid envelope. So the fuzzer
//! spends its time on every leaf of the grammar rather than rediscovering the envelope.
//! `fuzz/ingest.dict` gives libFuzzer the grammar's names.
//!
//! Never panics. Anything the ingest accepts is values for the five parameters a file may
//! set, each of its parameter's JSON type; those values either fail validation or render
//! (the renderer refuses only `clusterName`, by its own rule).

#![no_main]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use quartier_api::{AppTemplate, AppTemplateSpec, WorkloadKind};
use quartier_render::{Error, RenderContext, ingest, render};
use quartier_schema::Schema;

const TEMPLATE: &str = include_str!("../../examples/apache-ignite/apptemplate.yaml");
const CONFIG: &str = r#"<beans><bean class="org.apache.ignite.configuration.IgniteConfiguration">"#;
const STORAGE: &str = r#"<property name="dataStorageConfiguration"><bean class="org.apache.ignite.configuration.DataStorageConfiguration">"#;
const REGION: &str = r#"<property name="defaultDataRegionConfiguration"><bean class="org.apache.ignite.configuration.DataRegionConfiguration">"#;
const CONNECTOR: &str = r#"<property name="clientConnectorConfiguration"><bean class="org.apache.ignite.configuration.ClientConnectorConfiguration">"#;
const MAP: &str = r#"<property name="userAttributes"><map>"#;
const BEAN_END: &str = "</bean></property>";

/// The envelopes: what goes before and after the fuzzer's bytes.
fn envelope(shape: u8) -> (String, String) {
    let config_end = "</bean></beans>";
    match shape % 6 {
        0 => (String::new(), String::new()),
        1 => (CONFIG.to_owned(), config_end.to_owned()),
        2 => (
            format!("{CONFIG}{STORAGE}"),
            format!("{BEAN_END}{config_end}"),
        ),
        3 => (
            format!("{CONFIG}{STORAGE}{REGION}"),
            format!("{BEAN_END}{BEAN_END}{config_end}"),
        ),
        4 => (
            format!("{CONFIG}{CONNECTOR}"),
            format!("{BEAN_END}{config_end}"),
        ),
        _ => (
            format!("{CONFIG}{MAP}"),
            format!("</map></property>{config_end}"),
        ),
    }
}

struct Fixture {
    template: AppTemplateSpec,
    schema: Schema,
    ctx: RenderContext,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let template = serde_saphyr::from_str::<AppTemplate>(TEMPLATE)
            .expect("the example template parses")
            .spec;
        let schema = Schema::new(&template.parameters).expect("the template is valid");
        Fixture {
            template,
            schema,
            ctx: RenderContext {
                namespace: "default".to_owned(),
                name: "ignite-0".to_owned(),
                hostname: "ignite-0".to_owned(),
            },
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&shape, rest)) = data.split_first() else {
        return;
    };
    let (open, close) = envelope(shape);
    let file = [open.as_bytes(), rest, close.as_bytes()].concat();
    let Ok(settings) = ingest::ingest(WorkloadKind::Ignite, &file) else {
        return;
    };
    for (name, value) in &settings {
        let typed = match name.as_str() {
            "clusterName" | "walMode" => value.is_string(),
            "persistence" => value.is_boolean(),
            "dataRegionMiB" | "thinClientPort" => value.as_i64().is_some_and(|v| v >= 0),
            _ => panic!("the ingest produced a parameter no file may set"),
        };
        assert!(typed, "{name} has the wrong type");
    }
    let merged = ingest::merge(&BTreeMap::new(), settings).expect("nothing to conflict with");
    let f = fixture();
    let Ok(validated) = f.schema.validate(&merged) else {
        return;
    };
    match render(&f.template, &validated, &f.ctx) {
        Ok(_) => {}
        Err(Error::Value { name, .. }) => assert_eq!(name, "clusterName"),
        Err(other) => panic!("validated settings were refused: {other}"),
    }
});
