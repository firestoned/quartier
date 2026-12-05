// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary bytes, as JSON values, through `quartier_schema::validate` against a fixed
//! parameter set. Never panics; anything accepted keeps every string rule.

#![no_main]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use quartier_api::{ParameterSpec, ParameterType};
use quartier_schema::{Schema, Value};
use serde_json::json;

fn params() -> Vec<ParameterSpec> {
    vec![
        ParameterSpec {
            name: "enabled".into(),
            type_: ParameterType::Bool,
            default: Some(json!(false)),
            ..ParameterSpec::default()
        },
        ParameterSpec {
            name: "heapMb".into(),
            type_: ParameterType::Int,
            minimum: Some(256),
            maximum: Some(8192),
            required: true,
            ..ParameterSpec::default()
        },
        ParameterSpec {
            name: "mode".into(),
            type_: ParameterType::Enum,
            values: vec!["fast".into(), "safe".into()],
            default: Some(json!("safe")),
            ..ParameterSpec::default()
        },
        ParameterSpec {
            name: "cluster".into(),
            type_: ParameterType::String,
            max_length: Some(16),
            pattern: Some("[a-z][a-z0-9-]*".into()),
            default: Some(json!("main")),
            ..ParameterSpec::default()
        },
        ParameterSpec {
            name: "port".into(),
            type_: ParameterType::Int,
            default: Some(json!(10800)),
            locked: true,
            ..ParameterSpec::default()
        },
        ParameterSpec {
            name: "tags".into(),
            type_: ParameterType::List,
            items: Some(ParameterType::String),
            max_items: Some(3),
            max_length: Some(8),
            pattern: Some("[a-z]+".into()),
            default: Some(json!([])),
            ..ParameterSpec::default()
        },
        ParameterSpec {
            name: "note".into(),
            type_: ParameterType::String,
            max_length: Some(256),
            pattern: Some("(?s).*".into()),
            default: Some(json!("")),
            ..ParameterSpec::default()
        },
    ]
}

fn forbidden(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// The parameter set, checked and compiled once (`validate` would recompile the patterns
/// on every input).
fn schema() -> &'static Schema {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    SCHEMA.get_or_init(|| Schema::new(&params()).expect("the fixed parameter set is valid"))
}

fn check(params: &[ParameterSpec], values: &BTreeMap<String, serde_json::Value>) {
    let Ok(validated) = schema().validate(values) else {
        return;
    };
    for key in values.keys() {
        assert!(
            params.iter().any(|p| &p.name == key),
            "unknown key accepted"
        );
    }
    let heap = validated.get_int("heapMb").expect("heapMb");
    assert!((256..=8192).contains(&heap));
    assert_eq!(validated.get_int("port"), Some(10800));
    let mut strings: Vec<&str> = vec![
        validated.get_str("cluster").expect("cluster"),
        validated.get_str("note").expect("note"),
    ];
    let tags = validated.get_list("tags").expect("tags");
    assert!(tags.len() <= 3);
    strings.extend(tags.iter().map(|t| t.as_str().expect("tag")));
    for s in strings {
        assert!(!s.chars().any(forbidden), "control character accepted");
        assert!(s.len() <= 256);
    }
    assert!(matches!(validated.get("enabled"), Some(Value::Bool(_))));
}

fuzz_target!(|data: &[u8]| {
    let params = params();
    // The whole input as an instance's `values` map.
    if let Ok(values) = serde_json::from_slice::<BTreeMap<String, serde_json::Value>>(data) {
        check(&params, &values);
    }
    // The whole input as one JSON value, in every parameter's slot.
    let value = serde_json::from_slice::<serde_json::Value>(data)
        .unwrap_or_else(|_| json!(String::from_utf8_lossy(data)));
    for p in &params {
        let mut values = BTreeMap::new();
        values.insert("heapMb".to_owned(), json!(512));
        values.insert(p.name.clone(), value.clone());
        check(&params, &values);
    }
});
