// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! The `quartier.io` API: [`AppTemplate`] (platform-authored, trusted, cluster-scoped) and
//! [`AppInstance`] (customer data, namespaced, validated against its template and nothing
//! else). Types only: no validation, no rendering, no I/O. The CRD YAML under
//! `deploy/base/crds/` is generated from these types by `make crds`, and a unit test fails
//! when the committed files are stale.

pub mod crd;
pub mod instance;
pub mod template;

pub use instance::{
    AppInstance, AppInstanceSpec, AppInstanceStatus, Condition, ConfigMapKeyRef, SettingsSource,
    TemplateRef,
};
pub use template::{
    AppTemplate, AppTemplateSpec, ArtifactSpec, MachineSpec, ParameterSpec, ParameterType,
    StateClass, WorkloadKind, WorkloadSpec,
};

/// The API group every quartier resource is served under.
pub const GROUP: &str = "quartier.io";

/// Schema for a field that holds any JSON value: the API server keeps it as sent and the
/// controller validates it (a structural schema cannot say "one of the parameter types").
fn any_value(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "x-kubernetes-preserve-unknown-fields": true })
}

/// Schema for a map of any JSON values.
fn any_object(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "type": "object", "x-kubernetes-preserve-unknown-fields": true })
}
