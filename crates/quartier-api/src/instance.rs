// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! `AppInstance`: a customer's request for one running application.
//!
//! An instance is untrusted customer data (ADR-0003): it names a template and sets values
//! for that template's parameters, checked against them and nothing else. It never
//! carries cloud-config, scripts or raw files. It may name a `ConfigMap` holding a settings
//! file in the workload's own format, which the controller parses into more values for
//! the same parameters (ADR-0015); the file never reaches the VM.

use std::collections::BTreeMap;

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::any_object;

/// A request for one application built from one template version.
#[derive(CustomResource, Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "quartier.io",
    version = "v1alpha1",
    kind = "AppInstance",
    plural = "appinstances",
    shortname = "app",
    namespaced,
    status = "AppInstanceStatus",
    derive = "PartialEq",
    printcolumn = r#"{"name":"Template","type":"string","jsonPath":".spec.templateRef.name"}"#,
    printcolumn = r#"{"name":"Version","type":"string","jsonPath":".spec.templateRef.version"}"#,
    printcolumn = r#"{"name":"Address","type":"string","jsonPath":".status.address"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type==\"Ready\")].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type==\"Ready\")].reason"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct AppInstanceSpec {
    /// The template, and the exact version of it, this instance is built from.
    pub template_ref: TemplateRef,
    /// Values for the template's parameters, by parameter name. Validated by the
    /// controller (and, from roadmap 01's admission policy on, by the API server).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schemars(schema_with = "any_object")]
    pub values: BTreeMap<String, serde_json::Value>,
    /// A settings file to read more values from (ADR-0015): Ignite's Spring XML for an
    /// Ignite template. The controller parses it into values for the template's
    /// parameters, refusing anything it cannot map, and a parameter set both here and in
    /// `values`. Admission does not see inside it; the controller checks every value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_from: Option<SettingsSource>,
}

/// Where a settings file comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SettingsSource {
    /// A key of a `ConfigMap` in the instance's namespace. The `ConfigMap` must carry the
    /// label `quartier.io/settings: "true"`, which is what the controller watches.
    pub config_map_key_ref: ConfigMapKeyRef,
}

/// One key of a `ConfigMap` in the instance's namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConfigMapKeyRef {
    /// The `ConfigMap`'s name: a DNS subdomain, as every object name is.
    #[schemars(
        length(min = 1, max = 253),
        regex(pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
    )]
    pub name: String,
    /// The key holding the file, as `ConfigMap` keys are spelled.
    #[schemars(length(min = 1, max = 253), regex(pattern = r"^[-._a-zA-Z0-9]+$"))]
    pub key: String,
}

/// A reference to one version of an [`AppTemplate`](crate::AppTemplate).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TemplateRef {
    /// The `AppTemplate`'s name: a DNS subdomain, as every object name is. The controller
    /// builds request paths and the admission policy's name from it (ADR-0012).
    #[schemars(
        length(min = 1, max = 253),
        regex(pattern = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
    )]
    pub name: String,
    /// The template version, exactly as the template's `spec.version` states it.
    pub version: String,
}

/// What the controller last observed and decided for an instance.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AppInstanceStatus {
    /// The `metadata.generation` this status was computed from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// The name of the banlieue `VirtualMachine` serving this instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_machine: Option<String>,
    /// The address clients connect to, once the VM reports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The Secret holding connection details, in the instance's namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_secret: Option<String>,
    /// The SHA-256 of the rendered user-data the current VM was built from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_digest: Option<String>,
    /// Standard Kubernetes conditions; `Ready` is the one every consumer reads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
}

/// A status condition, in the shape of `metav1.Condition`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    /// The condition's type, for example `Ready`.
    #[serde(rename = "type")]
    pub type_: String,
    /// `True`, `False` or `Unknown`.
    pub status: String,
    /// A CamelCase reason a machine can match on.
    pub reason: String,
    /// A human-readable explanation. Never carries a customer value verbatim.
    pub message: String,
    /// The generation the condition was set for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// When the status last changed, RFC 3339.
    pub last_transition_time: String,
}
