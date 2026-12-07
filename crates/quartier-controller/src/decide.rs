// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! The controller's decisions, as pure functions of what it read: which template result
//! an instance gets ([`prepare`]), what to do with an existing VM ([`vm_plan`]), what to
//! do with a VM banlieue reports on ([`next_step`]), and the status that follows
//! ([`desired_status`]). No I/O here, so every branch is unit-tested.

use std::collections::BTreeMap;
use std::time::Duration;

use kube::ResourceExt;
use kube::runtime::reflector::ObjectRef;
use quartier_api::{AppInstance, AppInstanceStatus, AppTemplate, Condition, MachineSpec};
use quartier_banlieue::{Vm, VmRequest, VmState};
use quartier_render::{Probe, RenderContext, Rendered, ServicePort};
use sha2::{Digest as _, Sha256};

/// The condition every consumer reads.
pub const READY: &str = "Ready";

/// `Ready=False`: no `AppTemplate` has the name the instance references.
pub const REASON_TEMPLATE_NOT_FOUND: &str = "TemplateNotFound";
/// `Ready=False`: the template's `spec.version` is not the one the instance pins.
pub const REASON_TEMPLATE_VERSION_MISMATCH: &str = "TemplateVersionMismatch";
/// `Ready=False`: the template's parameter list fails its own checks.
pub const REASON_TEMPLATE_INVALID: &str = "TemplateInvalid";
/// `Ready=False`: the template's admission policy or its binding is not installed
/// (ADR-0012).
pub const REASON_ADMISSION_POLICY_MISSING: &str = "AdmissionPolicyMissing";
/// `Ready=False`: the installed admission policy or binding was not generated from this
/// template as it is now (its `quartier.io/policy-digest` differs, ADR-0012).
pub const REASON_ADMISSION_POLICY_STALE: &str = "AdmissionPolicyStale";
/// `Ready=False`: the settings file the instance names cannot be read: no `ConfigMap`, no
/// such key, or the `ConfigMap` lacks [`SETTINGS_LABEL`] (ADR-0015).
pub const REASON_SETTINGS_NOT_FOUND: &str = "SettingsNotFound";
/// `Ready=False`: the settings ingest refused the file, or a parameter is set both in it
/// and in `spec.values` (ADR-0015).
pub const REASON_SETTINGS_INVALID: &str = "SettingsInvalid";
/// `Ready=False`: the instance's values fail the template's parameters.
pub const REASON_VALUES_INVALID: &str = "ValuesInvalid";
/// `Ready=False`: the renderer refused the validated values.
pub const REASON_RENDER_FAILED: &str = "RenderFailed";
/// `Ready=False`: the VM is being created, replaced or booted.
pub const REASON_PROVISIONING: &str = "Provisioning";
/// `Ready=False`: the VM is ready but reports no usable address.
pub const REASON_WAITING_FOR_ADDRESS: &str = "WaitingForAddress";
/// `Ready=False`: the VM has an address, and the workload's first port does not pass its
/// probe ([`ProbeFailure`] says how far it got).
pub const REASON_PROBE_FAILING: &str = "ProbeFailing";
/// `Ready=True`: the workload accepts connections.
pub const REASON_SERVING: &str = "Serving";

/// The label a settings `ConfigMap` must carry, set to `"true"`: the controller watches only
/// `ConfigMaps` that have it, so an edit to one re-renders its instances (ADR-0015).
pub const SETTINGS_LABEL: &str = "quartier.io/settings";

/// The key in the user-data Secret.
pub const USER_DATA_KEY: &str = "userdata";

/// How often a settled instance is looked at again without an event.
pub const RESYNC: Duration = Duration::from_secs(300);
/// How soon an instance on its way to `Serving` is looked at again.
pub const PROGRESS: Duration = Duration::from_secs(15);

/// The name of an instance's user-data Secret.
pub fn user_data_secret_name(instance: &str) -> String {
    format!("{instance}-userdata")
}

/// The name of an instance's connection Secret.
pub fn connection_secret_name(instance: &str) -> String {
    format!("{instance}-connection")
}

/// The name of the Role and `RoleBinding` that let banlieue's controller read an instance's
/// user-data Secret.
pub fn user_data_reader_name(instance: &str) -> String {
    format!("{instance}-userdata-reader")
}

/// The SHA-256 of rendered user-data, lowercase hex: the VM's
/// `quartier.io/rendered-digest` annotation and the instance's `status.renderedDigest`.
pub fn digest(user_data: &str) -> String {
    hex::encode(Sha256::digest(user_data.as_bytes()))
}

/// A template that passed every check, and what it rendered for one instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    /// The banlieue names the template chose.
    pub machine: MachineSpec,
    /// The rendered user-data and ports.
    pub rendered: Rendered,
    /// [`digest`] of `rendered.user_data`.
    pub digest: String,
}

/// What the cluster holds of a template's admission policy (ADR-0012): for the policy and
/// for its binding, `None` when the object is absent, else its `quartier.io/policy-digest`
/// annotation (empty when it has none).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstalledPolicy {
    /// The `ValidatingAdmissionPolicy`.
    pub policy: Option<String>,
    /// The `ValidatingAdmissionPolicyBinding`.
    pub binding: Option<String>,
}

/// The template a generated admission policy or binding belongs to, from its name: what
/// a change to one requeues.
pub fn template_of_policy(name: &str) -> Option<&str> {
    name.strip_prefix(&quartier_schema::policy_name(""))
}

/// What the cluster holds of the settings file an instance names in
/// `spec.settingsFrom` (ADR-0015), as the controller fetched it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsFile {
    /// Nothing was fetched: the instance names no settings file.
    NotNamed,
    /// No `ConfigMap` of that name in the instance's namespace.
    NoConfigMap,
    /// The `ConfigMap` lacks [`SETTINGS_LABEL`]`: "true"`.
    Unlabelled,
    /// The `ConfigMap` has no such key.
    NoKey,
    /// The file's bytes.
    Found(Vec<u8>),
}

/// Checks an instance against its template (already fetched: `None` when there is none)
/// and the template's installed admission policy, reads its settings file into values,
/// and renders it. The `Err` is the refusal the instance's status reports.
///
/// The admission policy is checked before the values: an instance is never built while
/// the API server would have admitted it unchecked (ADR-0012). A settings file is read
/// next; its values join `spec.values`, and the whole set is validated once.
///
/// Every refusal message names the rule and, for values, the parameter; none carries a
/// value from the instance. The validator's and renderer's own messages are built to the
/// same rule (`quartier-schema`'s error contract), so they are passed through.
pub fn prepare(
    obj: &AppInstance,
    template: Option<&AppTemplate>,
    installed: &InstalledPolicy,
    settings: &SettingsFile,
) -> Result<Prepared, Outcome> {
    // No template can carry a name that is not one (the CRD refuses it too).
    if !quartier_schema::template_name_ok(&obj.spec.template_ref.name) {
        return Err(Outcome::TemplateNotFound);
    }
    let Some(template) = template else {
        return Err(Outcome::TemplateNotFound);
    };
    let spec = &template.spec;
    if spec.version != obj.spec.template_ref.version {
        return Err(Outcome::TemplateVersionMismatch {
            template_version: spec.version.clone(),
        });
    }
    quartier_schema::check_template(&spec.parameters).map_err(|e| Outcome::TemplateInvalid {
        detail: e.to_string(),
    })?;
    let expected = quartier_schema::admission_policy(&template.name_any(), spec).map_err(|e| {
        Outcome::TemplateInvalid {
            detail: e.to_string(),
        }
    })?;
    match (&installed.policy, &installed.binding) {
        (Some(p), Some(b)) if *p == expected.digest && *b == expected.digest => {}
        (Some(_), Some(_)) => {
            return Err(Outcome::AdmissionPolicyStale {
                policy: expected.name,
            });
        }
        _ => {
            return Err(Outcome::AdmissionPolicyMissing {
                policy: expected.name,
            });
        }
    }
    let given = match (&obj.spec.settings_from, settings) {
        (None, _) => obj.spec.values.clone(),
        (Some(_), SettingsFile::Found(bytes)) => {
            let invalid = |e: quartier_render::ingest::Refusal| Outcome::SettingsInvalid {
                detail: e.to_string(),
            };
            let from_file =
                quartier_render::ingest::ingest(spec.workload.kind, bytes).map_err(invalid)?;
            quartier_render::ingest::merge(&obj.spec.values, from_file).map_err(invalid)?
        }
        (Some(_), SettingsFile::NotNamed | SettingsFile::NoConfigMap) => {
            return Err(Outcome::SettingsNotFound {
                why: "there is no ConfigMap of that name in the instance's namespace",
            });
        }
        (Some(_), SettingsFile::Unlabelled) => {
            return Err(Outcome::SettingsNotFound {
                why: "the ConfigMap does not carry the label quartier.io/settings: \"true\"",
            });
        }
        (Some(_), SettingsFile::NoKey) => {
            return Err(Outcome::SettingsNotFound {
                why: "the ConfigMap has no such key",
            });
        }
    };
    let values = quartier_schema::validate(&spec.parameters, &given).map_err(|e| {
        Outcome::ValuesInvalid {
            detail: e.to_string(),
        }
    })?;
    let name = obj.name_any();
    let ctx = RenderContext {
        namespace: obj.namespace().unwrap_or_default(),
        hostname: name.clone(),
        name,
    };
    let rendered =
        quartier_render::render(spec, &values, &ctx).map_err(|e| Outcome::RenderFailed {
            detail: e.to_string(),
        })?;
    Ok(Prepared {
        machine: spec.machine.clone(),
        digest: digest(&rendered.user_data),
        rendered,
    })
}

/// The `VmRequest` for an instance that prepared cleanly. The VM has the instance's name.
pub fn vm_request(
    namespace: &str,
    instance: &str,
    prepared: &Prepared,
    owner: k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference,
) -> VmRequest {
    VmRequest {
        namespace: namespace.to_owned(),
        name: instance.to_owned(),
        instance: instance.to_owned(),
        class_name: prepared.machine.class_name.clone(),
        image_name: prepared.machine.image_name.clone(),
        user_data_secret: user_data_secret_name(instance),
        user_data_key: USER_DATA_KEY.to_owned(),
        rendered_digest: prepared.digest.clone(),
        owner,
    }
}

/// What to do about the VM that exists (or does not) for an instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmPlan {
    /// None exists, or the one that exists is current: write the user-data Secret and
    /// apply the VM.
    Apply,
    /// The VM was built from other user-data, class or image: delete it. A new one is
    /// created once it is gone.
    Replace,
    /// The VM is being deleted (a replacement under way): wait for it to go.
    WaitForDeletion,
}

/// Decides [`VmPlan`] from the existing VM.
///
/// The replacement is a plain delete-then-create: the old VM stops serving before the new
/// one boots. Rolling and surge replacement, which keep the old VM serving until the new
/// one is ready, are roadmap 04 (A4).
pub fn vm_plan(existing: Option<&Vm>, request: &VmRequest) -> VmPlan {
    match existing {
        None => VmPlan::Apply,
        Some(vm) if vm.metadata.deletion_timestamp.is_some() => VmPlan::WaitForDeletion,
        Some(vm) if quartier_banlieue::is_current(vm, request) => VmPlan::Apply,
        Some(_) => VmPlan::Replace,
    }
}

/// What to do with a VM banlieue reports on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Not ready yet.
    Provisioning,
    /// Ready, with no usable address.
    WaitingForAddress,
    /// Ready, with an address: probe `port` there (the workload's first port).
    Probe {
        /// The VM's address.
        address: String,
        /// The port to connect to.
        port: u16,
        /// How.
        probe: Probe,
    },
    /// Ready, with an address, and the workload declares no port to probe: serving.
    Serve {
        /// The VM's address.
        address: String,
    },
}

/// Decides [`Step`] from the VM's state and the rendered ports.
pub fn next_step(state: &VmState, ports: &[ServicePort]) -> Step {
    if !state.ready {
        return Step::Provisioning;
    }
    let Some(address) = state.address.clone() else {
        return Step::WaitingForAddress;
    };
    match ports.first() {
        Some(p) => Step::Probe {
            address,
            port: p.port,
            probe: p.probe,
        },
        None => Step::Serve { address },
    }
}

/// The connection Secret's data: `host`, `port` (the first port, when there is one) and
/// one key per named port. A port named `host` or `port` does not shadow those keys.
pub fn connection_data(address: &str, ports: &[ServicePort]) -> BTreeMap<String, String> {
    let mut data = BTreeMap::new();
    for p in ports {
        if p.name != "host" && p.name != "port" && !p.name.is_empty() {
            data.insert(p.name.clone(), p.port.to_string());
        }
    }
    data.insert("host".to_owned(), address.to_owned());
    if let Some(p) = ports.first() {
        data.insert("port".to_owned(), p.port.to_string());
    }
    data
}

/// Where an instance stands after a reconcile: the input to its status, its requeue and
/// its Event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// See [`REASON_TEMPLATE_NOT_FOUND`].
    TemplateNotFound,
    /// See [`REASON_TEMPLATE_VERSION_MISMATCH`].
    TemplateVersionMismatch {
        /// The template's own version (platform data, safe to show).
        template_version: String,
    },
    /// See [`REASON_TEMPLATE_INVALID`].
    TemplateInvalid {
        /// The schema check's message.
        detail: String,
    },
    /// See [`REASON_ADMISSION_POLICY_MISSING`].
    AdmissionPolicyMissing {
        /// The policy's and binding's name (platform data, from the template's name).
        policy: String,
    },
    /// See [`REASON_ADMISSION_POLICY_STALE`].
    AdmissionPolicyStale {
        /// The policy's and binding's name.
        policy: String,
    },
    /// See [`REASON_SETTINGS_NOT_FOUND`].
    SettingsNotFound {
        /// Which part is missing (fixed text; the `ConfigMap` is referred to by field).
        why: &'static str,
    },
    /// See [`REASON_SETTINGS_INVALID`].
    SettingsInvalid {
        /// The ingest's message: a place and a rule, never a value.
        detail: String,
    },
    /// See [`REASON_VALUES_INVALID`].
    ValuesInvalid {
        /// The validator's message: parameter names and rules, never values.
        detail: String,
    },
    /// See [`REASON_RENDER_FAILED`].
    RenderFailed {
        /// The renderer's message.
        detail: String,
    },
    /// The old VM is being deleted for a replacement.
    Replacing {
        /// The VM's name.
        vm: String,
        /// The digest the replacement will carry.
        digest: String,
    },
    /// See [`REASON_PROVISIONING`].
    Provisioning {
        /// The VM's name.
        vm: String,
        /// Its rendered digest.
        digest: String,
        /// The VM's own `Ready` reason, when it gives one.
        vm_reason: Option<String>,
    },
    /// See [`REASON_WAITING_FOR_ADDRESS`].
    WaitingForAddress {
        /// The VM's name.
        vm: String,
        /// Its rendered digest.
        digest: String,
    },
    /// See [`REASON_PROBE_FAILING`].
    ProbeFailing {
        /// The VM's name.
        vm: String,
        /// Its rendered digest.
        digest: String,
        /// The VM's address.
        address: String,
        /// The probed port.
        port: u16,
        /// How far the probe got.
        failure: ProbeFailure,
    },
    /// See [`REASON_SERVING`].
    Serving {
        /// The VM's name.
        vm: String,
        /// Its rendered digest.
        digest: String,
        /// The VM's address.
        address: String,
        /// The connection Secret's name.
        connection_secret: String,
    },
}

impl Outcome {
    /// The `Ready` condition's reason.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::TemplateNotFound => REASON_TEMPLATE_NOT_FOUND,
            Self::TemplateVersionMismatch { .. } => REASON_TEMPLATE_VERSION_MISMATCH,
            Self::TemplateInvalid { .. } => REASON_TEMPLATE_INVALID,
            Self::AdmissionPolicyMissing { .. } => REASON_ADMISSION_POLICY_MISSING,
            Self::AdmissionPolicyStale { .. } => REASON_ADMISSION_POLICY_STALE,
            Self::SettingsNotFound { .. } => REASON_SETTINGS_NOT_FOUND,
            Self::SettingsInvalid { .. } => REASON_SETTINGS_INVALID,
            Self::ValuesInvalid { .. } => REASON_VALUES_INVALID,
            Self::RenderFailed { .. } => REASON_RENDER_FAILED,
            Self::Replacing { .. } | Self::Provisioning { .. } => REASON_PROVISIONING,
            Self::WaitingForAddress { .. } => REASON_WAITING_FOR_ADDRESS,
            Self::ProbeFailing { .. } => REASON_PROBE_FAILING,
            Self::Serving { .. } => REASON_SERVING,
        }
    }

    /// Whether `Ready` is `True`.
    pub fn ready(&self) -> bool {
        matches!(self, Self::Serving { .. })
    }

    /// A refusal: the instance or its template is wrong, and nothing was built.
    pub fn refused(&self) -> bool {
        matches!(
            self,
            Self::TemplateNotFound
                | Self::TemplateVersionMismatch { .. }
                | Self::TemplateInvalid { .. }
                | Self::AdmissionPolicyMissing { .. }
                | Self::AdmissionPolicyStale { .. }
                | Self::SettingsNotFound { .. }
                | Self::SettingsInvalid { .. }
                | Self::ValuesInvalid { .. }
                | Self::RenderFailed { .. }
        )
    }

    /// The `Ready` condition's message. Never a customer value: the instance's template
    /// name and version are referred to by field, not echoed.
    pub fn message(&self) -> String {
        match self {
            Self::TemplateNotFound => {
                "no AppTemplate has the name in spec.templateRef.name".to_owned()
            }
            Self::TemplateVersionMismatch { template_version } => format!(
                "the AppTemplate is at version {template_version}, not the spec.templateRef.version this instance pins"
            ),
            // The validator's messages say what was refused ("values refused: ...").
            Self::TemplateInvalid { detail } | Self::ValuesInvalid { detail } => detail.clone(),
            Self::AdmissionPolicyMissing { policy } => format!(
                "the ValidatingAdmissionPolicy or ValidatingAdmissionPolicyBinding {policy} is not installed: apply the output of `quartier template policy` for this template"
            ),
            Self::AdmissionPolicyStale { policy } => format!(
                "the ValidatingAdmissionPolicy or ValidatingAdmissionPolicyBinding {policy} was not generated from this template version: regenerate it with `quartier template policy` and apply it"
            ),
            Self::SettingsNotFound { why } => {
                format!("the settings file in spec.settingsFrom cannot be read: {why}")
            }
            Self::SettingsInvalid { detail } => format!("the settings file is refused: {detail}"),
            Self::RenderFailed { detail } => format!("rendering refused: {detail}"),
            Self::Replacing { vm, .. } => format!(
                "replacing VirtualMachine {vm}: the rendered user-data, class or image changed"
            ),
            Self::Provisioning { vm, vm_reason, .. } => match vm_reason {
                Some(r) => format!("VirtualMachine {vm} is not ready ({r})"),
                None => format!("VirtualMachine {vm} is not ready"),
            },
            Self::WaitingForAddress { vm, .. } => {
                format!("VirtualMachine {vm} is ready and reports no usable address")
            }
            Self::ProbeFailing {
                address,
                port,
                failure,
                ..
            } => format!("{address} port {port}: {failure}"),
            Self::Serving { address, .. } => format!("accepting connections at {address}"),
        }
    }

    /// When to look at the instance again. A refusal waits for a change (the instance and
    /// its template are both watched); progress is polled, because banlieue's status and
    /// the guest's port do not always arrive as events.
    pub fn requeue(&self) -> Duration {
        match self {
            Self::Replacing { .. }
            | Self::Provisioning { .. }
            | Self::WaitingForAddress { .. }
            | Self::ProbeFailing { .. } => PROGRESS,
            _ => RESYNC,
        }
    }
}

/// Why a readiness probe failed, as far as it got. Never carries anything the guest sent:
/// the guest is not trusted to write into the instance's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProbeFailure {
    /// No TCP connection opened.
    #[error("no TCP connection yet")]
    Connect,
    /// No TLS 1.3 handshake with `X25519MLKEM768` completed.
    #[error("no TLS 1.3 handshake with X25519MLKEM768")]
    Tls,
    /// The workload refused the protocol handshake.
    #[error("the protocol handshake was refused")]
    HandshakeRefused,
    /// The workload answered, but is not ready to serve (an Ignite cluster not active).
    #[error("the workload answers but is not serving yet")]
    NotServing,
    /// The answer was not the workload's protocol, or was larger than any it sends.
    #[error("an answer that is not the workload's protocol")]
    Protocol,
    /// Nothing answered within the probe's timeout.
    #[error("no answer in time")]
    Timeout,
}

/// The status an instance should carry for `outcome`.
///
/// `now` is the transition time for a `Ready` condition that changes; a condition that
/// keeps its status and reason keeps its old transition time, so a second pass over the
/// same observations is a no-op and the controller never patches in a loop. A refusal
/// leaves the VM fields as they were: nothing was built or removed. `address` is set only
/// while `Serving`.
pub fn desired_status(obj: &AppInstance, outcome: &Outcome, now: &str) -> AppInstanceStatus {
    let generation = obj.metadata.generation;
    let previous = obj.status.clone().unwrap_or_default();
    let status = if outcome.ready() { "True" } else { "False" };
    let reason = outcome.reason();
    let last_transition_time = match previous.conditions.iter().find(|c| c.type_ == READY) {
        Some(c) if c.status == status && c.reason == reason => c.last_transition_time.clone(),
        _ => now.to_owned(),
    };
    let ready = Condition {
        type_: READY.to_owned(),
        status: status.to_owned(),
        reason: reason.to_owned(),
        message: outcome.message(),
        observed_generation: generation,
        last_transition_time,
    };
    let mut next = AppInstanceStatus {
        observed_generation: generation,
        conditions: vec![ready],
        ..AppInstanceStatus::default()
    };
    match outcome {
        Outcome::Replacing { vm, .. }
        | Outcome::Provisioning { vm, .. }
        | Outcome::WaitingForAddress { vm, .. }
        | Outcome::ProbeFailing { vm, .. } => {
            next.virtual_machine = Some(vm.clone());
            next.connection_secret = previous.connection_secret;
            next.rendered_digest = match outcome {
                // The old VM still carries the old digest until it is gone.
                Outcome::Replacing { .. } => previous.rendered_digest,
                Outcome::Provisioning { digest, .. }
                | Outcome::WaitingForAddress { digest, .. }
                | Outcome::ProbeFailing { digest, .. } => Some(digest.clone()),
                _ => None,
            };
        }
        Outcome::Serving {
            vm,
            digest,
            address,
            connection_secret,
        } => {
            next.virtual_machine = Some(vm.clone());
            next.rendered_digest = Some(digest.clone());
            next.address = Some(address.clone());
            next.connection_secret = Some(connection_secret.clone());
        }
        _ => {
            next.virtual_machine = previous.virtual_machine;
            next.rendered_digest = previous.rendered_digest;
            next.connection_secret = previous.connection_secret;
        }
    }
    next
}

/// The `Ready` reason an instance's status reports now, to tell a transition.
pub fn current_reason(obj: &AppInstance) -> Option<&str> {
    obj.status
        .as_ref()?
        .conditions
        .iter()
        .find(|c| c.type_ == READY)
        .map(|c| c.reason.as_str())
}

/// The instances, among `instances`, that reference the template `template`: what a
/// change to that template requeues.
pub fn instances_using(
    instances: &[std::sync::Arc<AppInstance>],
    template: &str,
) -> Vec<ObjectRef<AppInstance>> {
    instances
        .iter()
        .filter(|i| i.spec.template_ref.name == template)
        .map(|i| ObjectRef::from_obj(i.as_ref()))
        .collect()
}

/// The instances, among `instances`, in `namespace` that name the `ConfigMap` `configmap`
/// as their settings file: what a change to that `ConfigMap` requeues.
pub fn instances_reading_settings(
    instances: &[std::sync::Arc<AppInstance>],
    namespace: &str,
    configmap: &str,
) -> Vec<ObjectRef<AppInstance>> {
    instances
        .iter()
        .filter(|i| i.namespace().as_deref() == Some(namespace))
        .filter(|i| {
            i.spec
                .settings_from
                .as_ref()
                .is_some_and(|s| s.config_map_key_ref.name == configmap)
        })
        .map(|i| ObjectRef::from_obj(i.as_ref()))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{OwnerReference, Time};
    use quartier_api::{
        AppInstanceSpec, AppTemplateSpec, ParameterSpec, ParameterType, StateClass, TemplateRef,
        WorkloadKind, WorkloadSpec,
    };

    use super::*;

    const T0: &str = "2026-11-30T00:00:00Z";
    const T1: &str = "2026-12-01T00:00:00Z";

    fn instance(values: serde_json::Value) -> AppInstance {
        let mut obj = AppInstance::new(
            "ignite",
            AppInstanceSpec {
                template_ref: TemplateRef {
                    name: "apache-ignite".into(),
                    version: "1.0.0".into(),
                },
                values: serde_json::from_value(values).unwrap(),
                settings_from: None,
            },
        );
        obj.metadata.namespace = Some("team-a".into());
        obj.metadata.generation = Some(1);
        obj.metadata.uid = Some("u-1".into());
        obj
    }

    fn template(parameters: Vec<ParameterSpec>) -> AppTemplate {
        AppTemplate::new(
            "apache-ignite",
            AppTemplateSpec {
                version: "1.0.0".into(),
                description: None,
                license: None,
                state_class: StateClass::Stateless,
                parameters,
                workload: WorkloadSpec {
                    kind: WorkloadKind::Ignite,
                    artifacts: Vec::new(),
                    packages: Vec::new(),
                },
                machine: MachineSpec {
                    class_name: "small".into(),
                    image_name: "debian-13".into(),
                },
            },
        )
    }

    fn heap() -> ParameterSpec {
        ParameterSpec {
            name: "heapMiB".into(),
            type_: ParameterType::Int,
            minimum: Some(256),
            maximum: Some(8192),
            default: Some(1024.into()),
            ..ParameterSpec::default()
        }
    }

    fn owner() -> OwnerReference {
        quartier_banlieue::controller_owner(&instance(serde_json::json!({}))).unwrap()
    }

    /// The admission policy of `t` as the controller would generate it, installed.
    fn current(t: &AppTemplate) -> InstalledPolicy {
        let digest = quartier_schema::admission_policy(&t.name_any(), &t.spec)
            .unwrap()
            .digest;
        InstalledPolicy {
            policy: Some(digest.clone()),
            binding: Some(digest),
        }
    }

    fn request(digest: &str) -> VmRequest {
        VmRequest {
            namespace: "team-a".into(),
            name: "ignite".into(),
            instance: "ignite".into(),
            class_name: "small".into(),
            image_name: "debian-13".into(),
            user_data_secret: user_data_secret_name("ignite"),
            user_data_key: USER_DATA_KEY.into(),
            rendered_digest: digest.into(),
            owner: owner(),
        }
    }

    fn port(name: &str, port: u16) -> ServicePort {
        ServicePort {
            name: name.into(),
            port,
            probe: quartier_render::Probe::Tcp,
        }
    }

    fn serving() -> Outcome {
        Outcome::Serving {
            vm: "ignite".into(),
            digest: "d1".into(),
            address: "192.0.2.7".into(),
            connection_secret: "ignite-connection".into(),
        }
    }

    #[test]
    fn the_digest_is_sha256_hex() {
        assert_eq!(
            digest(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn a_missing_template_is_refused() {
        let obj = instance(serde_json::json!({}));
        let out = prepare(
            &obj,
            None,
            &InstalledPolicy::default(),
            &SettingsFile::NotNamed,
        )
        .unwrap_err();
        assert_eq!(out, Outcome::TemplateNotFound);
        assert_eq!(out.reason(), "TemplateNotFound");
        assert!(
            !out.message().contains("apache-ignite"),
            "the instance's template name is customer data and is not echoed"
        );
    }

    #[test]
    fn another_version_is_refused_without_echoing_the_instance() {
        let mut obj = instance(serde_json::json!({}));
        obj.spec.template_ref.version = "9.9.9-hostile".into();
        let out = prepare(
            &obj,
            Some(&template(vec![heap()])),
            &InstalledPolicy::default(),
            &SettingsFile::NotNamed,
        )
        .unwrap_err();
        assert_eq!(out.reason(), "TemplateVersionMismatch");
        assert!(out.message().contains("1.0.0"), "{}", out.message());
        assert!(!out.message().contains("hostile"), "{}", out.message());
    }

    #[test]
    fn a_template_whose_parameters_fail_their_checks_is_refused() {
        // Neither a default nor required: refused by the template check (quartier-schema).
        let bad = ParameterSpec {
            default: None,
            required: false,
            ..heap()
        };
        let obj = instance(serde_json::json!({}));
        let out = prepare(
            &obj,
            Some(&template(vec![bad])),
            &InstalledPolicy::default(),
            &SettingsFile::NotNamed,
        )
        .unwrap_err();
        assert_eq!(out.reason(), "TemplateInvalid");
        assert!(out.refused());
    }

    #[test]
    fn values_out_of_bounds_are_refused_without_their_value() {
        let t = template(vec![heap()]);
        let obj = instance(serde_json::json!({ "heapMiB": 987_654_321 }));
        let out = prepare(&obj, Some(&t), &current(&t), &SettingsFile::NotNamed).unwrap_err();
        assert_eq!(out.reason(), "ValuesInvalid");
        assert!(out.message().contains("heapMiB"), "{}", out.message());
        assert!(!out.message().contains("987654321"), "{}", out.message());
    }

    #[test]
    fn a_template_name_that_is_no_object_name_is_never_looked_up() {
        for bad in ["../secrets/x", "a/b", "Apache", ""] {
            let mut obj = instance(serde_json::json!({}));
            obj.spec.template_ref.name = bad.into();
            let t = template(vec![heap()]);
            let out = prepare(&obj, Some(&t), &current(&t), &SettingsFile::NotNamed).unwrap_err();
            assert_eq!(out, Outcome::TemplateNotFound, "{bad}");
        }
    }

    #[test]
    fn an_instance_is_refused_until_its_admission_policy_is_installed() {
        let t = template(vec![heap()]);
        let good = current(&t).policy;
        let obj = instance(serde_json::json!({}));
        for installed in [
            InstalledPolicy::default(),
            InstalledPolicy {
                policy: good.clone(),
                binding: None,
            },
            InstalledPolicy {
                policy: None,
                binding: good.clone(),
            },
        ] {
            let out = prepare(&obj, Some(&t), &installed, &SettingsFile::NotNamed).unwrap_err();
            assert_eq!(out.reason(), "AdmissionPolicyMissing", "{installed:?}");
            assert!(out.refused());
            assert!(
                out.message().contains("quartier-template-apache-ignite"),
                "{}",
                out.message()
            );
        }
    }

    #[test]
    fn an_instance_is_refused_while_its_admission_policy_is_stale() {
        let t = template(vec![heap()]);
        let good = current(&t).policy;
        let obj = instance(serde_json::json!({}));
        for installed in [
            InstalledPolicy {
                policy: Some("0".repeat(64)),
                binding: good.clone(),
            },
            InstalledPolicy {
                policy: good.clone(),
                binding: Some(String::new()),
            },
        ] {
            let out = prepare(&obj, Some(&t), &installed, &SettingsFile::NotNamed).unwrap_err();
            assert_eq!(out.reason(), "AdmissionPolicyStale", "{installed:?}");
            assert!(out.refused());
        }
        // A new template version makes the installed policy stale.
        let mut upgraded = template(vec![heap()]);
        upgraded.spec.version = "1.0.1".into();
        let mut obj = instance(serde_json::json!({}));
        obj.spec.template_ref.version = "1.0.1".into();
        let out =
            prepare(&obj, Some(&upgraded), &current(&t), &SettingsFile::NotNamed).unwrap_err();
        assert_eq!(out.reason(), "AdmissionPolicyStale");
    }

    /// One of the shipped example's files (`examples/apache-ignite`).
    fn example<T: serde::de::DeserializeOwned>(file: &str) -> T {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/apache-ignite")
            .join(file);
        serde_saphyr::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn with_its_policy_current_the_example_renders() {
        let t: AppTemplate = example("apptemplate.yaml");
        let obj: AppInstance = example("appinstance.yaml");
        let prepared = prepare(&obj, Some(&t), &current(&t), &SettingsFile::NotNamed).unwrap();
        assert_eq!(prepared.digest, digest(&prepared.rendered.user_data));
        assert_eq!(prepared.machine, t.spec.machine);
        // The same instance, the same template, no policy: refused, nothing rendered.
        let out = prepare(
            &obj,
            Some(&t),
            &InstalledPolicy::default(),
            &SettingsFile::NotNamed,
        )
        .unwrap_err();
        assert_eq!(out.reason(), "AdmissionPolicyMissing");
    }

    /// The example instance, its values moved into the example settings file but for
    /// `heapMiB`, which the file cannot carry, as a `ConfigMap` reference.
    fn settings_instance() -> AppInstance {
        let mut obj: AppInstance = example("appinstance.yaml");
        obj.spec.values = serde_json::from_value(serde_json::json!({"heapMiB": 2048})).unwrap();
        obj.spec.settings_from = Some(quartier_api::SettingsSource {
            config_map_key_ref: quartier_api::ConfigMapKeyRef {
                name: "orders-settings".into(),
                key: "ignite.xml".into(),
            },
        });
        obj
    }

    fn example_settings() -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples/apache-ignite/settings.xml"),
        )
        .unwrap()
    }

    /// The same values from a settings file render exactly what they render from `values`.
    #[test]
    fn values_from_a_settings_file_render_as_values_do() {
        let t: AppTemplate = example("apptemplate.yaml");
        let plain: AppInstance = example("appinstance.yaml");
        let from_values = prepare(&plain, Some(&t), &current(&t), &SettingsFile::NotNamed).unwrap();
        let from_file = prepare(
            &settings_instance(),
            Some(&t),
            &current(&t),
            &SettingsFile::Found(example_settings()),
        )
        .unwrap();
        assert_eq!(from_file.digest, from_values.digest);
    }

    #[test]
    fn a_settings_file_that_cannot_be_read_is_not_found() {
        let t: AppTemplate = example("apptemplate.yaml");
        for (file, words) in [
            (SettingsFile::NoConfigMap, "no ConfigMap"),
            (SettingsFile::Unlabelled, "quartier.io/settings"),
            (SettingsFile::NoKey, "no such key"),
            // Named in the spec but not fetched: never treated as "no file".
            (SettingsFile::NotNamed, "no ConfigMap"),
        ] {
            let out = prepare(&settings_instance(), Some(&t), &current(&t), &file).unwrap_err();
            assert_eq!(out.reason(), "SettingsNotFound", "{file:?}");
            assert!(out.refused());
            assert!(out.message().contains(words), "{}", out.message());
            assert!(
                !out.message().contains("orders-settings"),
                "{}",
                out.message()
            );
        }
    }

    #[test]
    fn a_refused_settings_file_is_invalid_and_never_echoed() {
        let t: AppTemplate = example("apptemplate.yaml");
        let hostile = br##"<beans><bean class="org.apache.ignite.configuration.IgniteConfiguration"><property name="userAttributes"><map><entry key="quartier.io/cluster-name" value="#{T(java.lang.Runtime).exec('id')}"/></map></property></bean></beans>"##;
        let out = prepare(
            &settings_instance(),
            Some(&t),
            &current(&t),
            &SettingsFile::Found(hostile.to_vec()),
        )
        .unwrap_err();
        assert_eq!(out.reason(), "SettingsInvalid");
        assert!(out.refused());
        assert!(
            out.message().contains("userAttributes"),
            "{}",
            out.message()
        );
        assert!(!out.message().contains("Runtime"), "{}", out.message());
    }

    #[test]
    fn a_parameter_in_both_the_file_and_values_is_invalid() {
        let t: AppTemplate = example("apptemplate.yaml");
        let mut obj = settings_instance();
        obj.spec.values.insert("walMode".into(), "FSYNC".into());
        let out = prepare(
            &obj,
            Some(&t),
            &current(&t),
            &SettingsFile::Found(example_settings()),
        )
        .unwrap_err();
        assert_eq!(out.reason(), "SettingsInvalid");
        assert!(out.message().contains("walMode"), "{}", out.message());
    }

    /// The file's values are validated like any value: the locked port is refused.
    #[test]
    fn values_from_a_settings_file_are_validated() {
        let t: AppTemplate = example("apptemplate.yaml");
        let locked = br#"<beans><bean class="org.apache.ignite.configuration.IgniteConfiguration"><property name="clientConnectorConfiguration"><bean class="org.apache.ignite.configuration.ClientConnectorConfiguration"><property name="port" value="10900"/></bean></property></bean></beans>"#;
        let out = prepare(
            &settings_instance(),
            Some(&t),
            &current(&t),
            &SettingsFile::Found(locked.to_vec()),
        )
        .unwrap_err();
        assert_eq!(out.reason(), "ValuesInvalid");
        assert!(
            out.message().contains("thinClientPort"),
            "{}",
            out.message()
        );
    }

    /// The admission policy is still checked first: no file is read for a template whose
    /// policy is missing.
    #[test]
    fn the_admission_policy_is_checked_before_the_settings_file() {
        let t: AppTemplate = example("apptemplate.yaml");
        let out = prepare(
            &settings_instance(),
            Some(&t),
            &InstalledPolicy::default(),
            &SettingsFile::NoConfigMap,
        )
        .unwrap_err();
        assert_eq!(out.reason(), "AdmissionPolicyMissing");
    }

    #[test]
    fn a_settings_configmap_requeues_the_instances_naming_it() {
        let named = Arc::new(settings_instance());
        let mut other_ns = settings_instance();
        other_ns.metadata.namespace = Some("elsewhere".into());
        let plain: Arc<AppInstance> = Arc::new(example("appinstance.yaml"));
        let all = [named.clone(), Arc::new(other_ns), plain];
        let ns = named.namespace().unwrap();
        assert_eq!(
            instances_reading_settings(&all, &ns, "orders-settings"),
            vec![ObjectRef::from_obj(named.as_ref())]
        );
        assert_eq!(instances_reading_settings(&all, &ns, "other"), vec![]);
    }

    #[test]
    fn a_policy_maps_back_to_its_template() {
        assert_eq!(
            template_of_policy("quartier-template-apache-ignite"),
            Some("apache-ignite")
        );
        assert_eq!(
            template_of_policy("banlieue-virtualmachine-userdata-authorization"),
            None
        );
    }

    #[test]
    fn the_vm_request_names_the_secret_and_carries_the_digest() {
        let r = request("d1");
        assert_eq!(r.user_data_secret, "ignite-userdata");
        assert_eq!(r.user_data_key, "userdata");
        assert_eq!(connection_secret_name("ignite"), "ignite-connection");
    }

    #[test]
    fn vm_plan_applies_keeps_replaces_and_waits() {
        let req = request("d1");
        assert_eq!(vm_plan(None, &req), VmPlan::Apply);

        let current = quartier_banlieue::build_vm(&req);
        assert_eq!(vm_plan(Some(&current), &req), VmPlan::Apply);

        let stale = quartier_banlieue::build_vm(&request("d0"));
        assert_eq!(vm_plan(Some(&stale), &req), VmPlan::Replace);

        let mut deleting = stale;
        deleting.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH));
        assert_eq!(vm_plan(Some(&deleting), &req), VmPlan::WaitForDeletion);
    }

    #[test]
    fn next_step_waits_for_ready_then_an_address_then_probes_the_first_port() {
        let ports = [port("thin-client", 10800), port("rest", 8080)];
        let mut state = VmState::default();
        assert_eq!(next_step(&state, &ports), Step::Provisioning);

        state.ready = true;
        assert_eq!(next_step(&state, &ports), Step::WaitingForAddress);

        state.address = Some("192.0.2.7".into());
        assert_eq!(
            next_step(&state, &ports),
            Step::Probe {
                address: "192.0.2.7".into(),
                port: 10800,
                probe: Probe::Tcp,
            }
        );
        assert_eq!(
            next_step(&state, &[]),
            Step::Serve {
                address: "192.0.2.7".into()
            }
        );
    }

    #[test]
    fn connection_data_has_host_port_and_each_named_port() {
        let data = connection_data(
            "192.0.2.7",
            &[
                port("thin-client", 10800),
                port("rest", 8080),
                port("host", 1),
            ],
        );
        assert_eq!(data["host"], "192.0.2.7");
        assert_eq!(data["port"], "10800");
        assert_eq!(data["thin-client"], "10800");
        assert_eq!(data["rest"], "8080");
        assert_eq!(data.len(), 4, "a port named host does not shadow host");
    }

    #[test]
    fn serving_is_ready_and_sets_every_field() {
        let obj = instance(serde_json::json!({}));
        let s = desired_status(&obj, &serving(), T0);
        assert_eq!(s.observed_generation, Some(1));
        assert_eq!(s.virtual_machine.as_deref(), Some("ignite"));
        assert_eq!(s.address.as_deref(), Some("192.0.2.7"));
        assert_eq!(s.connection_secret.as_deref(), Some("ignite-connection"));
        assert_eq!(s.rendered_digest.as_deref(), Some("d1"));
        let ready = &s.conditions[0];
        assert_eq!(
            (ready.status.as_str(), ready.reason.as_str()),
            ("True", "Serving")
        );
        assert_eq!(ready.last_transition_time, T0);
    }

    #[test]
    fn a_second_pass_changes_nothing() {
        for outcome in [
            Outcome::TemplateNotFound,
            Outcome::ValuesInvalid {
                detail: "heapMiB: above maximum".into(),
            },
            Outcome::Provisioning {
                vm: "ignite".into(),
                digest: "d1".into(),
                vm_reason: None,
            },
            serving(),
        ] {
            let mut obj = instance(serde_json::json!({}));
            obj.status = Some(desired_status(&obj, &outcome, T0));
            let again = desired_status(&obj, &outcome, T1);
            assert_eq!(
                obj.status.as_ref(),
                Some(&again),
                "{outcome:?}: no patch loop"
            );
        }
    }

    #[test]
    fn a_transition_stamps_now_and_a_new_generation_does_not() {
        let mut obj = instance(serde_json::json!({}));
        obj.status = Some(desired_status(
            &obj,
            &Outcome::WaitingForAddress {
                vm: "ignite".into(),
                digest: "d1".into(),
            },
            T0,
        ));
        obj.metadata.generation = Some(2);
        let same = desired_status(
            &obj,
            &Outcome::WaitingForAddress {
                vm: "ignite".into(),
                digest: "d1".into(),
            },
            T1,
        );
        assert_eq!(same.observed_generation, Some(2));
        assert_eq!(same.conditions[0].last_transition_time, T0);

        let moved = desired_status(&obj, &serving(), T1);
        assert_eq!(moved.conditions[0].last_transition_time, T1);
    }

    #[test]
    fn a_refusal_keeps_the_vm_fields_and_drops_the_address() {
        let mut obj = instance(serde_json::json!({}));
        obj.status = Some(desired_status(&obj, &serving(), T0));
        let s = desired_status(&obj, &Outcome::TemplateNotFound, T1);
        assert_eq!(s.virtual_machine.as_deref(), Some("ignite"));
        assert_eq!(s.rendered_digest.as_deref(), Some("d1"));
        assert_eq!(s.connection_secret.as_deref(), Some("ignite-connection"));
        assert_eq!(s.address, None);
        assert_eq!(s.conditions[0].status, "False");
        assert_eq!(s.conditions[0].last_transition_time, T1);
    }

    #[test]
    fn a_replacement_reports_provisioning_with_the_old_digest() {
        let mut obj = instance(serde_json::json!({}));
        obj.status = Some(desired_status(&obj, &serving(), T0));
        let out = Outcome::Replacing {
            vm: "ignite".into(),
            digest: "d2".into(),
        };
        let s = desired_status(&obj, &out, T1);
        assert_eq!(s.conditions[0].reason, "Provisioning");
        assert_eq!(s.rendered_digest.as_deref(), Some("d1"));
        assert_eq!(s.address, None);
        assert_eq!(out.requeue(), PROGRESS);
    }

    #[test]
    fn progress_is_polled_and_settled_states_resync() {
        assert_eq!(serving().requeue(), RESYNC);
        assert_eq!(Outcome::TemplateNotFound.requeue(), RESYNC);
        let probing = Outcome::ProbeFailing {
            vm: "ignite".into(),
            digest: "d1".into(),
            address: "192.0.2.7".into(),
            port: 10800,
            failure: ProbeFailure::NotServing,
        };
        assert_eq!(probing.requeue(), PROGRESS);
        assert_eq!(probing.reason(), "ProbeFailing");
        assert_eq!(
            probing.message(),
            "192.0.2.7 port 10800: the workload answers but is not serving yet"
        );
        assert!(!probing.ready());
        assert!(!probing.refused());
    }

    #[test]
    fn current_reason_reads_ready() {
        let mut obj = instance(serde_json::json!({}));
        assert_eq!(current_reason(&obj), None);
        obj.status = Some(desired_status(&obj, &serving(), T0));
        assert_eq!(current_reason(&obj), Some("Serving"));
    }

    #[test]
    fn a_template_change_requeues_only_its_instances() {
        let a = instance(serde_json::json!({}));
        let mut b = instance(serde_json::json!({}));
        b.metadata.name = Some("other".into());
        b.spec.template_ref.name = "otel-agent".into();
        let all = vec![Arc::new(a), Arc::new(b)];
        let hit = instances_using(&all, "apache-ignite");
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].name, "ignite");
        assert_eq!(hit[0].namespace.as_deref(), Some("team-a"));
        assert_eq!(instances_using(&all, "nope").len(), 0);
    }
}
