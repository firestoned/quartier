// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! The controller: a thin shell around the pure crates.
//!
//! Roadmap 03 (A3) reconciles an `AppInstance` into one banlieue `VirtualMachine`:
//!
//! 1. get the `AppTemplate` named by `spec.templateRef.name` and its admission policy and
//!    binding; refuse when there is no template, when its version is not the pinned one,
//!    when its parameters fail their own checks, when its admission policy is missing or
//!    not the one generated from it (ADR-0012), when the settings file the instance names
//!    in a labelled `ConfigMap` cannot be read or is refused (ADR-0015), when the values
//!    (its own and the file's) fail the parameters, or when rendering fails
//!    ([`decide::prepare`]);
//! 2. if a VM exists that was built from other user-data (its `quartier.io/rendered-digest`
//!    annotation), class or image, delete it and wait until it is gone: a plain replace,
//!    rolling and surge replacement are roadmap 04 (A4) ([`decide::vm_plan`]);
//! 3. apply the Secret `<instance>-userdata`, the Role and `RoleBinding`
//!    `<instance>-userdata-reader` that let banlieue's controller `get` it (banlieue's
//!    admission policy refuses every VM write otherwise, see
//!    [`objects::user_data_reader_role`]), then the VM `<instance>` referencing it;
//! 4. once the VM is `Ready` with an address, TCP-probe the workload's first port from
//!    the controller; on success write the Secret `<instance>-connection` and report
//!    `Ready=True`, `Serving` ([`decide::next_step`]).
//!
//! Every decision is a pure function in [`decide`]; this module only reads, writes and
//! probes. Status is written by server-side apply on the status subresource, and only when
//! it differs from what the instance carries.
//!
//! No finalizer: every object the controller creates (the VM, both Secrets, the Role and
//! the `RoleBinding`) carries a
//! controller owner reference to the instance, so Kubernetes garbage collection deletes
//! them with it, and there is nothing outside the cluster to clean up.
//!
//! Neither user-data nor values are ever logged, put in an Event, or written to status.

pub mod decide;
pub mod objects;
pub mod tls;

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use k8s_openapi::api::admissionregistration::v1::{
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
};
use k8s_openapi::api::core::v1::{ConfigMap, Secret};
use k8s_openapi::api::rbac::v1::{Role, RoleBinding};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::events::{Event, EventType, Recorder, Reporter};
use kube::runtime::watcher;
use kube::{Client, Resource, ResourceExt};
use quartier_api::{AppInstance, AppTemplate};
use quartier_banlieue::{FIELD_MANAGER, MANAGED_SELECTOR, Vm, VmClient};
use tracing::{debug, info, warn};

use crate::decide::{InstalledPolicy, Outcome, SettingsFile, Step, VmPlan};

/// How long to wait after a failed reconcile.
const RETRY: Duration = Duration::from_secs(30);
/// How long the readiness probe waits for a TCP connection.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// The controller's name, as its Events report it.
pub const CONTROLLER_NAME: &str = "quartier-controller";

/// Why a reconcile failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The Kubernetes API refused or failed a call.
    #[error("kubernetes: {0}")]
    Kube(#[from] kube::Error),
    /// banlieue's API refused or failed a call.
    #[error("banlieue: {0}")]
    Banlieue(#[from] quartier_banlieue::Error),
    /// An `AppInstance` arrived without a namespace, which the API never sends.
    #[error("AppInstance {0} has no namespace")]
    NoNamespace(String),
    /// An `AppInstance` arrived without a uid, so nothing can be owned by it.
    #[error("AppInstance {0} has no uid")]
    NoUid(String),
    /// The status could not be serialized.
    #[error("status: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// How the controller is run.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    /// This pod's name, which Events carry as the reporting instance.
    pub pod_name: Option<String>,
    /// banlieue's controller, granted `get` on each instance's user-data Secret.
    pub banlieue_controller_sa: objects::ServiceAccountRef,
}

/// What the reconciler shares.
pub struct Context {
    client: Client,
    vms: VmClient,
    recorder: Recorder,
    banlieue_controller_sa: objects::ServiceAccountRef,
}

/// Runs the `AppInstance` controller until a shutdown signal.
///
/// Watches every `AppInstance`; the VMs and Secrets it owns (only those labelled
/// `app.kubernetes.io/managed-by=quartier`, so the controller never caches other Secrets);
/// every `AppTemplate`, and the admission policies and bindings labelled the same way, a
/// change to one requeueing the instances of its template.
pub async fn run(client: Client, settings: Settings) {
    let instances: Api<AppInstance> = Api::all(client.clone());
    let managed = || watcher::Config::default().labels(MANAGED_SELECTOR);
    let controller = Controller::new(instances, watcher::Config::default());
    let store = controller.store();
    let (policy_store, binding_store, settings_store) =
        (store.clone(), store.clone(), store.clone());
    let recorder = Recorder::new(
        client.clone(),
        Reporter {
            controller: CONTROLLER_NAME.to_owned(),
            instance: settings.pod_name,
        },
    );
    let ctx = Arc::new(Context {
        vms: VmClient::new(client.clone()),
        client: client.clone(),
        recorder,
        banlieue_controller_sa: settings.banlieue_controller_sa,
    });
    controller
        .owns(Api::<Vm>::all(client.clone()), managed())
        .owns(Api::<Secret>::all(client.clone()), managed())
        .watches(
            Api::<AppTemplate>::all(client.clone()),
            watcher::Config::default(),
            move |template| decide::instances_using(&store.state(), &template.name_any()),
        )
        .watches(
            Api::<ValidatingAdmissionPolicy>::all(client.clone()),
            managed(),
            move |policy| policy_instances(&policy_store.state(), &policy.name_any()),
        )
        .watches(
            Api::<ValidatingAdmissionPolicyBinding>::all(client.clone()),
            managed(),
            move |binding| policy_instances(&binding_store.state(), &binding.name_any()),
        )
        // Only labelled ConfigMaps are cached or watched (ADR-0015).
        .watches(
            Api::<ConfigMap>::all(client),
            watcher::Config::default().labels(&format!("{}=true", decide::SETTINGS_LABEL)),
            move |cm| {
                decide::instances_reading_settings(
                    &settings_store.state(),
                    &cm.namespace().unwrap_or_default(),
                    &cm.name_any(),
                )
            },
        )
        .shutdown_on_signal()
        .run(reconcile, error_policy, ctx)
        .for_each(|result| async move {
            match result {
                Ok((obj, _)) => debug!(namespace = ?obj.namespace, name = %obj.name, "reconciled"),
                // An owned VM or Secret garbage-collected after its instance: nothing to do.
                Err(e @ kube::runtime::controller::Error::ObjectNotFound(_)) => {
                    debug!(error = %e, "instance gone");
                }
                Err(e) => warn!(error = %e, "reconcile failed"),
            }
        })
        .await;
}

async fn reconcile(obj: Arc<AppInstance>, ctx: Arc<Context>) -> Result<Action, Error> {
    let name = obj.name_any();
    let namespace = obj
        .namespace()
        .ok_or_else(|| Error::NoNamespace(name.clone()))?;
    // The name goes into a request path only once it is known to be an object name.
    let template = if quartier_schema::template_name_ok(&obj.spec.template_ref.name) {
        Api::<AppTemplate>::all(ctx.client.clone())
            .get_opt(&obj.spec.template_ref.name)
            .await?
    } else {
        None
    };
    let installed = match &template {
        Some(t) => installed_policy(&ctx.client, &t.name_any()).await?,
        None => InstalledPolicy::default(),
    };
    let settings = settings_file(&ctx.client, &namespace, &obj).await?;
    let outcome = match decide::prepare(&obj, template.as_ref(), &installed, &settings) {
        Err(refusal) => refusal,
        Ok(prepared) => build(&obj, &namespace, &prepared, &ctx).await?,
    };
    publish(&obj, &namespace, &outcome, &ctx).await?;
    Ok(Action::requeue(outcome.requeue()))
}

/// The instances of the template an admission policy or binding named `name` belongs to.
fn policy_instances(
    instances: &[Arc<AppInstance>],
    name: &str,
) -> Vec<kube::runtime::reflector::ObjectRef<AppInstance>> {
    decide::template_of_policy(name)
        .map(|template| decide::instances_using(instances, template))
        .unwrap_or_default()
}

/// The settings file the instance names (ADR-0015), read from its `ConfigMap`. Never logged:
/// it is customer data.
async fn settings_file(
    client: &Client,
    namespace: &str,
    obj: &AppInstance,
) -> Result<SettingsFile, Error> {
    let Some(source) = &obj.spec.settings_from else {
        return Ok(SettingsFile::NotNamed);
    };
    let r = &source.config_map_key_ref;
    // The name goes into a request path only once it is known to be an object name.
    if !quartier_schema::template_name_ok(&r.name) {
        return Ok(SettingsFile::NoConfigMap);
    }
    let Some(cm) = Api::<ConfigMap>::namespaced(client.clone(), namespace)
        .get_opt(&r.name)
        .await?
    else {
        return Ok(SettingsFile::NoConfigMap);
    };
    if cm.labels().get(decide::SETTINGS_LABEL).map(String::as_str) != Some("true") {
        return Ok(SettingsFile::Unlabelled);
    }
    let text = cm.data.as_ref().and_then(|d| d.get(&r.key));
    let bytes = cm.binary_data.as_ref().and_then(|d| d.get(&r.key));
    Ok(match (text, bytes) {
        (Some(t), _) => SettingsFile::Found(t.clone().into_bytes()),
        (None, Some(b)) => SettingsFile::Found(b.0.clone()),
        (None, None) => SettingsFile::NoKey,
    })
}

/// The digest annotations of the template's installed admission policy and binding.
async fn installed_policy(client: &Client, template: &str) -> Result<InstalledPolicy, Error> {
    let name = quartier_schema::policy_name(template);
    let digest = |meta: &kube::api::ObjectMeta| {
        meta.annotations
            .as_ref()
            .and_then(|a| a.get(quartier_schema::POLICY_DIGEST_ANNOTATION))
            .cloned()
            .unwrap_or_default()
    };
    let policy = Api::<ValidatingAdmissionPolicy>::all(client.clone())
        .get_opt(&name)
        .await?;
    let binding = Api::<ValidatingAdmissionPolicyBinding>::all(client.clone())
        .get_opt(&name)
        .await?;
    Ok(InstalledPolicy {
        policy: policy.map(|p| digest(&p.metadata)),
        binding: binding.map(|b| digest(&b.metadata)),
    })
}

/// Steps 2 to 4 of the module doc for an instance that prepared cleanly.
async fn build(
    obj: &AppInstance,
    namespace: &str,
    prepared: &decide::Prepared,
    ctx: &Context,
) -> Result<Outcome, Error> {
    let name = obj.name_any();
    let owner =
        quartier_banlieue::controller_owner(obj).ok_or_else(|| Error::NoUid(name.clone()))?;
    let request = decide::vm_request(namespace, &name, prepared, owner.clone());
    let existing = ctx.vms.get(namespace, &name).await?;
    let digest = prepared.digest.clone();
    match decide::vm_plan(existing.as_ref(), &request) {
        VmPlan::WaitForDeletion => return Ok(Outcome::Replacing { vm: name, digest }),
        VmPlan::Replace => {
            info!(%namespace, instance = %name, "replacing the VirtualMachine: its rendered user-data, class or image changed");
            ctx.vms.delete(namespace, &name).await?;
            return Ok(Outcome::Replacing { vm: name, digest });
        }
        VmPlan::Apply => {}
    }

    let secrets: Api<Secret> = Api::namespaced(ctx.client.clone(), namespace);
    let apply = PatchParams::apply(FIELD_MANAGER).force();
    // The Secret, Role and RoleBinding go before the VM: banlieue's admission policy
    // refuses a VM whose writer (banlieue's controller included) cannot `get` the Secret
    // it references. They also carry a plain owner reference to the VM, so they outlive
    // it: banlieue's finalizer removal is a VM write that policy checks too. A current VM
    // already has its uid; a new one gets it from the apply below, and the three are
    // re-applied in this same pass, so they are never owned by the instance alone for
    // longer than one reconcile.
    let user_data = &prepared.rendered.user_data;
    let vm_ref = existing.as_ref().and_then(quartier_banlieue::vm_owner);
    write_user_data(ctx, namespace, &name, &owner, vm_ref.as_ref(), user_data).await?;
    let vm = ctx
        .vms
        .apply(&quartier_banlieue::build_vm(&request))
        .await?;
    let applied_ref = quartier_banlieue::vm_owner(&vm);
    if applied_ref != vm_ref {
        write_user_data(
            ctx,
            namespace,
            &name,
            &owner,
            applied_ref.as_ref(),
            user_data,
        )
        .await?;
    }
    let state = quartier_banlieue::observe(&vm);

    let address = match decide::next_step(&state, &prepared.rendered.ports) {
        Step::Provisioning => {
            return Ok(Outcome::Provisioning {
                vm: name,
                digest,
                vm_reason: state.reason,
            });
        }
        Step::WaitingForAddress => return Ok(Outcome::WaitingForAddress { vm: name, digest }),
        Step::Probe { address, port } => {
            if !probe(&address, port).await {
                return Ok(Outcome::ProbeFailing {
                    vm: name,
                    digest,
                    address,
                    port,
                });
            }
            address
        }
        Step::Serve { address } => address,
    };
    let data = decide::connection_data(&address, &prepared.rendered.ports);
    let connection = objects::connection_secret(namespace, &name, &owner, &data);
    let connection_name = decide::connection_secret_name(&name);
    secrets
        .patch(&connection_name, &apply, &Patch::Apply(&connection))
        .await?;
    Ok(Outcome::Serving {
        vm: name,
        digest,
        address,
        connection_secret: connection_name,
    })
}

/// Server-side applies the user-data Secret and its reader Role and `RoleBinding`, owned by
/// the instance and, when `vm` is given, by that VM too.
async fn write_user_data(
    ctx: &Context,
    namespace: &str,
    name: &str,
    owner: &OwnerReference,
    vm: Option<&OwnerReference>,
    user_data: &str,
) -> Result<(), Error> {
    let apply = PatchParams::apply(FIELD_MANAGER).force();
    let secret = objects::user_data_secret(namespace, name, owner, vm, user_data);
    Api::<Secret>::namespaced(ctx.client.clone(), namespace)
        .patch(
            &decide::user_data_secret_name(name),
            &apply,
            &Patch::Apply(&secret),
        )
        .await?;
    let reader = decide::user_data_reader_name(name);
    let role = objects::user_data_reader_role(namespace, name, owner, vm);
    Api::<Role>::namespaced(ctx.client.clone(), namespace)
        .patch(&reader, &apply, &Patch::Apply(&role))
        .await?;
    let binding =
        objects::user_data_reader_binding(namespace, name, owner, vm, &ctx.banlieue_controller_sa);
    Api::<RoleBinding>::namespaced(ctx.client.clone(), namespace)
        .patch(&reader, &apply, &Patch::Apply(&binding))
        .await?;
    Ok(())
}

/// Whether a TCP connection to `address:port` opens within [`PROBE_TIMEOUT`].
async fn probe(address: &str, port: u16) -> bool {
    matches!(
        tokio::time::timeout(
            PROBE_TIMEOUT,
            tokio::net::TcpStream::connect((address, port))
        )
        .await,
        Ok(Ok(_))
    )
}

/// Writes the status `outcome` implies, when it differs from the instance's, and emits
/// an Event when the `Ready` reason changes.
async fn publish(
    obj: &AppInstance,
    namespace: &str,
    outcome: &Outcome,
    ctx: &Context,
) -> Result<(), Error> {
    let now = jiff::Timestamp::now().to_string();
    let desired = decide::desired_status(obj, outcome, &now);
    if obj.status.as_ref() == Some(&desired) {
        return Ok(());
    }
    let name = obj.name_any();
    let api: Api<AppInstance> = Api::namespaced(ctx.client.clone(), namespace);
    let patch = serde_json::json!({
        "apiVersion": AppInstance::api_version(&()),
        "kind": AppInstance::kind(&()),
        "status": serde_json::to_value(&desired)?,
    });
    api.patch_status(
        &name,
        &PatchParams::apply(FIELD_MANAGER).force(),
        &Patch::Apply(&patch),
    )
    .await?;

    if decide::current_reason(obj) != Some(outcome.reason()) {
        info!(%namespace, instance = %name, reason = outcome.reason(), ready = outcome.ready(), "Ready changed");
        let event = Event {
            type_: if outcome.refused() || matches!(outcome, Outcome::ProbeFailing { .. }) {
                EventType::Warning
            } else {
                EventType::Normal
            },
            reason: outcome.reason().to_owned(),
            note: Some(truncate(&outcome.message(), 1000)),
            action: "Reconcile".to_owned(),
            secondary: None,
        };
        // An Event is a courtesy: a refused one never fails the reconcile.
        if let Err(e) = ctx.recorder.publish(&event, &obj.object_ref(&())).await {
            warn!(%namespace, instance = %name, error = %e, "event not recorded");
        }
    }
    Ok(())
}

/// `s` cut to at most `max` bytes, on a character boundary (an Event note is capped at 1 kB).
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[allow(clippy::needless_pass_by_value)] // the signature kube-runtime's Controller::run takes
fn error_policy(_obj: Arc<AppInstance>, _err: &Error, _ctx: Arc<Context>) -> Action {
    Action::requeue(RETRY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_keeps_character_boundaries() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("abcdef", 3), "abc");
        assert_eq!(truncate("aé", 2), "a", "never splits a character");
    }

    #[tokio::test]
    async fn the_probe_sees_an_open_port_and_a_closed_one() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(probe("127.0.0.1", port).await);
        drop(listener);
        assert!(!probe("127.0.0.1", port).await);
    }
}
