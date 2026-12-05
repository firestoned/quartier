// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary bytes, as an instance of the Apache Ignite example template, through the
//! validator and the renderer. The template's `clusterName` is widened to any string the
//! renderer's XML accepts (no pattern, 255 bytes) so hostile text reaches the serializers.
//! The input is structured rather than JSON, so every input reaches the renderer: the
//! first six bytes choose `heapMiB`, `dataRegionMiB`, `persistence`, `walMode` and which
//! keys are set (the rest take their defaults), and the remainder, as UTF-8, is
//! `clusterName` (the JSON path is the `validate` target's).
//!
//! Never panics. The only refusal is the renderer's own for `clusterName` (a Spring opener
//! or a character XML cannot carry). Anything rendered keeps the baseline's cloud-config
//! shape for its `persistence` (keys, `runcmd`, file paths; determinism is the property
//! tests' job), and its Spring XML parses
//! with no doctype, comment, CDATA or processing instruction and carries `clusterName`
//! back exactly.

#![no_main]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use quartier_api::{AppTemplate, AppTemplateSpec};
use quartier_render::{Error, RenderContext, render};
use quartier_schema::Schema;
use quick_xml::Reader;
use quick_xml::events::Event;

const TEMPLATE: &str = include_str!("../../examples/apache-ignite/apptemplate.yaml");
const CONFIG_PATH: &str = "/etc/ignite/ignite.xml";
const CLUSTER_NAME_ATTRIBUTE: &str = "quartier.io/cluster-name";

/// The cloud-config shape every render with the same `persistence` shares (persistence
/// adds the activation unit and its command).
struct Shape {
    keys: Vec<String>,
    runcmd: serde_json::Value,
    paths: Vec<serde_json::Value>,
}

struct Fixture {
    template: AppTemplateSpec,
    schema: Schema,
    ctx: RenderContext,
    /// Indexed by `persistence`.
    shapes: [Shape; 2],
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut template = serde_saphyr::from_str::<AppTemplate>(TEMPLATE)
            .expect("the example template parses")
            .spec;
        let cluster = template
            .parameters
            .iter_mut()
            .find(|p| p.name == "clusterName")
            .expect("clusterName");
        cluster.pattern = None;
        cluster.max_length = Some(255);
        let schema = Schema::new(&template.parameters).expect("the widened template is valid");
        let ctx = RenderContext {
            namespace: "default".to_owned(),
            name: "ignite-0".to_owned(),
            hostname: "ignite-0".to_owned(),
        };
        let shape = |persistence: bool| {
            let values =
                BTreeMap::from([("persistence".to_owned(), serde_json::json!(persistence))]);
            let validated = schema.validate(&values).expect("the baseline validates");
            let base = render(&template, &validated, &ctx).expect("the baseline renders");
            let doc = yaml(&base.user_data);
            Shape {
                keys: doc.as_object().unwrap().keys().cloned().collect(),
                runcmd: doc["runcmd"].clone(),
                paths: paths(&doc),
            }
        };
        let shapes = [shape(false), shape(true)];
        Fixture {
            template,
            schema,
            ctx,
            shapes,
        }
    })
}

fn yaml(user_data: &str) -> serde_json::Value {
    assert!(user_data.starts_with("#cloud-config\n"));
    serde_saphyr::from_str(user_data).expect("the user-data parses as YAML")
}

fn paths(doc: &serde_json::Value) -> Vec<serde_json::Value> {
    doc["write_files"]
        .as_array()
        .expect("write_files")
        .iter()
        .map(|f| f["path"].clone())
        .collect()
}

fn decode_base64(text: &str) -> Vec<u8> {
    let value = |c: u8| -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64"),
        }
    };
    let mut out = Vec::new();
    for chunk in text.as_bytes().chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let mut n = 0u32;
        for &c in chunk {
            n = (n << 6) | if c == b'=' { 0 } else { value(c) };
        }
        out.extend_from_slice(&n.to_be_bytes()[1..4 - pad]);
    }
    out
}

/// The `value` of the one `<entry key="quartier.io/cluster-name">`, refusing any markup
/// the builder never writes.
fn cluster_name_in(xml: &str) -> String {
    let mut reader = Reader::from_str(xml);
    let mut found = Vec::new();
    loop {
        match reader.read_event().expect("the XML parses") {
            Event::Eof => break,
            Event::Empty(e) if e.name().0 == "entry" => {
                let mut key = None;
                let mut value = None;
                for a in e.attributes() {
                    let a = a.expect("an attribute parses");
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .expect("an attribute decodes")
                        .into_owned();
                    match a.key.0 {
                        "key" => key = Some(v),
                        "value" => value = Some(v),
                        other => panic!("entry attribute {other:?}"),
                    }
                }
                assert_eq!(key.as_deref(), Some(CLUSTER_NAME_ATTRIBUTE));
                found.push(value.expect("the entry has a value"));
            }
            Event::DocType(_) | Event::Comment(_) | Event::CData(_) | Event::PI(_) => {
                panic!("markup the builder never writes")
            }
            _ => {}
        }
    }
    assert_eq!(found.len(), 1, "one cluster-name entry");
    found.pop().unwrap()
}

/// The instance `data` describes; `None` when it is too short or not UTF-8.
fn values(data: &[u8]) -> Option<BTreeMap<String, serde_json::Value>> {
    let (head, rest) = data.split_first_chunk::<6>()?;
    let cluster = std::str::from_utf8(rest).ok()?;
    let heap = 512 + i64::from(u16::from_le_bytes([head[0], head[1]])) % (16384 - 512 + 1);
    let region = 256 + i64::from(u16::from_le_bytes([head[2], head[3]])) % (65536 - 256 + 1);
    let set = head[5];
    let wal = ["LOG_ONLY", "FSYNC", "BACKGROUND"][usize::from(head[4] % 3)];
    let all = [
        ("heapMiB", serde_json::json!(heap)),
        ("dataRegionMiB", serde_json::json!(region)),
        ("persistence", serde_json::json!(head[4] & 0x80 != 0)),
        ("walMode", serde_json::json!(wal)),
        ("clusterName", serde_json::json!(cluster)),
    ];
    Some(
        all.into_iter()
            .enumerate()
            .filter(|(i, _)| set & (1 << i) != 0 || *i == 4)
            .map(|(_, (k, v))| (k.to_owned(), v))
            .collect(),
    )
}

fuzz_target!(|data: &[u8]| {
    let Some(values) = values(data) else {
        return;
    };
    let f = fixture();
    let Ok(validated) = f.schema.validate(&values) else {
        return;
    };
    let rendered = match render(&f.template, &validated, &f.ctx) {
        Ok(r) => r,
        Err(Error::Value { name, .. }) => {
            assert_eq!(
                name, "clusterName",
                "only clusterName is refused by the renderer"
            );
            return;
        }
        Err(other) => panic!("a validated instance was refused: {other}"),
    };
    let shape = &f.shapes[usize::from(validated.get_bool("persistence").expect("persistence"))];
    let doc = yaml(&rendered.user_data);
    let keys: Vec<String> = doc.as_object().unwrap().keys().cloned().collect();
    assert_eq!(keys, shape.keys, "top-level keys changed");
    assert_eq!(doc["runcmd"], shape.runcmd, "runcmd changed");
    assert_eq!(paths(&doc), shape.paths, "write_files changed");
    let config = doc["write_files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|file| file["path"] == CONFIG_PATH)
        .expect("the settings file");
    assert_eq!(config["encoding"], "b64");
    let xml = String::from_utf8(decode_base64(config["content"].as_str().unwrap()))
        .expect("the settings file is UTF-8");
    assert_eq!(
        cluster_name_in(&xml),
        validated.get_str("clusterName").expect("clusterName"),
        "clusterName did not come back exactly"
    );
});
