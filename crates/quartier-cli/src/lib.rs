// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! The `quartier` command line, for template authors (roadmap 13, C0) and for customers
//! turning a settings file into an instance (ADR-0015).
//!
//! `template lint` and `template render --dry-run` run the same checks the controller runs
//! (`quartier-schema`'s template check and validator, then `quartier-render`), against files, so
//! an author sees a refusal before a cluster does. `template policy` prints the admission
//! policy that is installed with the template (ADR-0012). `template publish` refuses with a
//! non-zero exit until it is built: a subcommand that printed nothing and exited zero would
//! read as "this template is fine". `instance from-settings` parses a settings file with the
//! same ingest the controller uses and prints an `AppInstance` whose plain `values` carry
//! what it sets, so both admission and the controller check every one of them.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use quartier_api::{AppInstance, AppTemplate};

/// The `quartier` command line.
#[derive(Parser, Debug)]
#[command(
    name = "quartier",
    version,
    about = "Author, check and publish quartier app templates"
)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Work with an app template.
    #[command(subcommand)]
    Template(TemplateCommand),
    /// Work with an app instance.
    #[command(subcommand)]
    Instance(InstanceCommand),
}

/// `quartier instance ...`
#[derive(Subcommand, Debug)]
pub enum InstanceCommand {
    /// Read a settings file in the template's own format (Ignite's Spring XML) and print an
    /// `AppInstance` whose `values` carry what it sets (ADR-0015). Anything the file sets
    /// that the template has no parameter for is refused, never dropped.
    FromSettings {
        /// The `AppTemplate` YAML file.
        template: PathBuf,
        /// The settings file.
        settings: PathBuf,
        /// The instance's name.
        #[arg(long)]
        name: String,
        /// The instance's namespace. Omitted: none is written, and `kubectl apply` uses
        /// the current one.
        #[arg(long)]
        namespace: Option<String>,
        /// An `AppInstance` YAML file whose `spec.values` to add. A parameter set both
        /// there and in the settings file is refused.
        #[arg(long)]
        values: Option<PathBuf>,
    },
}

/// `quartier template ...`
#[derive(Subcommand, Debug)]
pub enum TemplateCommand {
    /// Check an `AppTemplate` YAML file against the template spec.
    Lint {
        /// The `AppTemplate` YAML file.
        path: PathBuf,
    },
    /// Validate an `AppInstance`'s values against a template and print the user-data it
    /// renders, without creating anything.
    Render {
        /// The `AppTemplate` YAML file.
        path: PathBuf,
        /// An `AppInstance` YAML file whose `spec.values` to render with. Without one,
        /// every parameter takes its default.
        #[arg(long)]
        values: Option<PathBuf>,
        /// Required: rendering here never touches a cluster.
        #[arg(long, required = true)]
        dry_run: bool,
    },
    /// Print the template's `ValidatingAdmissionPolicy` and binding as YAML, to apply with
    /// the template: the controller refuses the template's instances until both are
    /// installed and current (ADR-0012).
    Policy {
        /// The `AppTemplate` YAML file.
        path: PathBuf,
    },
    /// Publish a template as a signed OCI artifact.
    Publish {
        /// The template directory.
        path: PathBuf,
        /// The OCI reference to publish to.
        #[arg(long)]
        to: String,
    },
}

/// Runs one parsed command, writing its output to stdout.
pub fn run(cli: &Cli) -> anyhow::Result<()> {
    run_to(cli, &mut std::io::stdout().lock())
}

/// Runs one parsed command, writing its output to `out`.
pub fn run_to(cli: &Cli, out: &mut impl Write) -> anyhow::Result<()> {
    match &cli.command {
        Command::Template(TemplateCommand::Lint { path }) => {
            let template = read_template(path)?;
            quartier_schema::check_template(&template.spec.parameters)
                .with_context(|| format!("{}: the template is invalid", path.display()))?;
            writeln!(
                out,
                "{}: {} {} ok",
                path.display(),
                template.metadata.name.as_deref().unwrap_or_default(),
                template.spec.version
            )?;
            Ok(())
        }
        Command::Template(TemplateCommand::Render { path, values, .. }) => {
            let template = read_template(path)?;
            quartier_schema::check_template(&template.spec.parameters)
                .with_context(|| format!("{}: the template is invalid", path.display()))?;
            let instance = values.as_deref().map(read_instance).transpose()?;
            let (namespace, name, given) = match &instance {
                Some(i) => {
                    if i.spec.template_ref.version != template.spec.version {
                        bail!(
                            "the AppInstance pins template version {}, the template is {}",
                            i.spec.template_ref.version,
                            template.spec.version
                        );
                    }
                    (
                        i.metadata
                            .namespace
                            .clone()
                            .unwrap_or_else(|| "default".into()),
                        i.metadata.name.clone().unwrap_or_else(|| "dry-run".into()),
                        i.spec.values.clone(),
                    )
                }
                None => ("default".into(), "dry-run".into(), BTreeMap::new()),
            };
            let validated = quartier_schema::validate(&template.spec.parameters, &given)
                .context("the values are invalid")?;
            let ctx = quartier_render::RenderContext {
                namespace,
                hostname: name.clone(),
                name,
            };
            let rendered = quartier_render::render(&template.spec, &validated, &ctx)
                .context("the template does not render")?;
            out.write_all(rendered.user_data.as_bytes())?;
            Ok(())
        }
        Command::Template(TemplateCommand::Policy { path }) => {
            let template = read_template(path)?;
            let name = template.metadata.name.as_deref().with_context(|| {
                format!("{}: the AppTemplate has no metadata.name", path.display())
            })?;
            out.write_all(policy_yaml(name, &template.spec)?.as_bytes())?;
            Ok(())
        }
        Command::Template(TemplateCommand::Publish { .. }) => {
            bail!("template publishing is not implemented yet (roadmap 13)")
        }
        Command::Instance(InstanceCommand::FromSettings {
            template,
            settings,
            name,
            namespace,
            values,
        }) => {
            let yaml = from_settings(
                template,
                settings,
                name,
                namespace.as_deref(),
                values.as_deref(),
            )?;
            out.write_all(yaml.as_bytes())?;
            Ok(())
        }
    }
}

/// The `AppInstance`, as YAML, that `instance from-settings` prints.
fn from_settings(
    template_path: &Path,
    settings_path: &Path,
    name: &str,
    namespace: Option<&str>,
    values_path: Option<&Path>,
) -> anyhow::Result<String> {
    let template = read_template(template_path)?;
    let template_name = template.metadata.name.as_deref().with_context(|| {
        format!(
            "{}: the AppTemplate has no metadata.name",
            template_path.display()
        )
    })?;
    quartier_schema::check_template(&template.spec.parameters)
        .with_context(|| format!("{}: the template is invalid", template_path.display()))?;
    let bytes = std::fs::read(settings_path)
        .with_context(|| format!("reading {}", settings_path.display()))?;
    let settings = quartier_render::ingest::ingest(template.spec.workload.kind, &bytes)
        .with_context(|| format!("{}: the settings file is refused", settings_path.display()))?;
    let given = match values_path {
        Some(p) => read_instance(p)?.spec.values,
        None => BTreeMap::new(),
    };
    let merged = quartier_render::ingest::merge(&given, settings)?;
    quartier_schema::validate(&template.spec.parameters, &merged)
        .context("the values are invalid")?;
    let mut metadata = serde_json::json!({ "name": name });
    if let Some(ns) = namespace {
        metadata["namespace"] = ns.into();
    }
    let instance = serde_json::json!({
        "apiVersion": "quartier.io/v1alpha1",
        "kind": "AppInstance",
        "metadata": metadata,
        "spec": {
            "templateRef": { "name": template_name, "version": template.spec.version },
            "values": merged,
        },
    });
    // The header is fixed text: a file name could carry a newline into the YAML.
    Ok(format!(
        "# Generated by `quartier instance from-settings` (ADR-0015).\n{}",
        serde_saphyr::to_string(&instance).context("serializing the AppInstance")?
    ))
}

/// The admission policy and binding for the template `name` as a two-document YAML
/// stream, with a header naming the template and version they were generated from.
pub fn policy_yaml(name: &str, spec: &quartier_api::AppTemplateSpec) -> anyhow::Result<String> {
    let policy = quartier_schema::admission_policy(name, spec)
        .with_context(|| format!("AppTemplate {name}: no admission policy can be generated"))?;
    let mut yaml = format!(
        "# Generated by `quartier template policy` from AppTemplate {name} version {}. Do not edit:\n\
         # the controller refuses the template's instances unless this is installed as generated\n\
         # (ADR-0012).\n",
        spec.version
    );
    for object in policy.objects.as_array().into_iter().flatten() {
        yaml.push_str("---\n");
        yaml.push_str(&serde_saphyr::to_string(object).context("serializing the policy")?);
    }
    Ok(yaml)
}

/// Reads an `AppTemplate` from a YAML file, refusing any other kind.
fn read_template(path: &Path) -> anyhow::Result<AppTemplate> {
    read_kind(path, "AppTemplate")
}

/// Reads an `AppInstance` from a YAML file, refusing any other kind.
fn read_instance(path: &Path) -> anyhow::Result<AppInstance> {
    read_kind(path, "AppInstance")
}

/// Reads one `quartier.io/v1alpha1` object of `kind` from a YAML file. The derived types do
/// not keep `apiVersion` and `kind`, so they are checked on the parsed document first.
fn read_kind<T: serde::de::DeserializeOwned>(path: &Path, kind: &str) -> anyhow::Result<T> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let doc: serde_json::Value =
        serde_saphyr::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    if doc["apiVersion"] != "quartier.io/v1alpha1" || doc["kind"] != kind {
        bail!("{}: not an quartier.io/v1alpha1 {kind}", path.display());
    }
    serde_json::from_value(doc).with_context(|| format!("parsing {} as an {kind}", path.display()))
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The example template (also what the kind tier applies).
    fn example() -> PathBuf {
        root().join("examples/apache-ignite/apptemplate.yaml")
    }

    /// Its example instance.
    fn example_values() -> PathBuf {
        root().join("examples/apache-ignite/appinstance.yaml")
    }

    /// An instance of the example template with a value out of bounds.
    fn invalid_values() -> PathBuf {
        root().join("dev/examples/appinstance-invalid-values.yaml")
    }

    fn file(text: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().expect("temp file");
        f.write_all(text.as_bytes()).expect("written");
        f
    }

    fn run_args(args: &[&str]) -> (anyhow::Result<()>, String) {
        let cli = Cli::try_parse_from(args).expect("parses");
        let mut out = Vec::new();
        let result = run_to(&cli, &mut out);
        (result, String::from_utf8(out).expect("utf-8"))
    }

    fn path_str(p: &Path) -> &str {
        p.to_str().expect("utf-8 path")
    }

    /// The license header `make policies` puts above the generated policy.
    const SPDX: &str =
        "# Copyright (c) 2026 Erick Bourgeois, quartier\n# SPDX-License-Identifier: Apache-2.0\n";

    #[test]
    fn the_committed_example_policy_is_the_generated_one() {
        let (result, out) = run_args(&["quartier", "template", "policy", path_str(&example())]);
        result.expect("the example has a policy");
        let committed =
            std::fs::read_to_string(root().join("examples/apache-ignite/admission-policy.yaml"))
                .expect("examples/apache-ignite/admission-policy.yaml exists");
        assert!(
            committed == format!("{SPDX}{out}"),
            "examples/apache-ignite/admission-policy.yaml is stale: run make policies"
        );
    }

    /// `dev/examples/cel-cost-bound.yaml`, whose largest instance the kind tier sends to a
    /// real API server, stays at the cost bound: a template the check accepts can cost no
    /// more than it, so the kind run proves the bound fits (ADR-0013).
    #[test]
    fn the_cost_bound_example_sits_at_the_bound() {
        let template = read_template(&root().join("dev/examples/cel-cost-bound.yaml"))
            .expect("the cost-bound example reads");
        let cost = quartier_schema::policy_cost(&template.spec.parameters)
            .expect("the cost-bound example is accepted");
        let near = |v: u64, max: u64| v <= max && v > max / 100 * 95;
        assert!(
            near(cost.max_expression, quartier_schema::MAX_EXPRESSION_COST),
            "{cost:?}"
        );
        assert!(
            near(cost.total, quartier_schema::MAX_POLICY_COST),
            "{cost:?}"
        );
        assert!(
            template
                .spec
                .parameters
                .iter()
                .all(|p| p.pattern.as_ref().is_some_and(|p| p.len() == 1024)),
            "every parameter carries the longest pattern"
        );
    }

    #[test]
    fn the_policy_parses_back_as_generated() {
        let (result, out) = run_args(&["quartier", "template", "policy", path_str(&example())]);
        result.expect("generates");
        let template = read_template(&example()).expect("reads");
        let expected =
            quartier_schema::admission_policy("apache-ignite", &template.spec).expect("generates");
        let docs: Vec<serde_json::Value> = out
            .split("---\n")
            .skip(1)
            .map(|d| serde_saphyr::from_str(d).expect("each document parses"))
            .collect();
        assert_eq!(docs.len(), 2);
        assert_eq!(serde_json::Value::Array(docs), expected.objects);
        assert!(
            out.contains("version 2.17.0-1"),
            "the header names the version"
        );
    }

    /// Every shared invalid case (`dev/examples/apache-ignite-invalid-values.json`, which
    /// the kind tier sends to the installed policy) is refused by the validator naming its
    /// parameter, and the denial the kind tier expects is one the policy can give.
    #[test]
    fn the_shared_invalid_values_are_refused_by_the_validator() {
        let text =
            std::fs::read_to_string(root().join("dev/examples/apache-ignite-invalid-values.json"))
                .expect("the shared cases exist");
        let cases: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        let template = read_template(&example()).expect("reads");
        assert_eq!(cases["template"], "apache-ignite");
        assert_eq!(cases["version"], template.spec.version.as_str());
        let policy =
            quartier_schema::admission_policy("apache-ignite", &template.spec).expect("generates");
        let messages: Vec<&str> = policy.objects[0]["spec"]["validations"]
            .as_array()
            .expect("validations")
            .iter()
            .map(|v| v["message"].as_str().expect("message"))
            .collect();
        let cases = cases["cases"].as_array().expect("cases");
        assert!(cases.len() >= 10);
        for case in cases {
            let name = case["name"].as_str().expect("name");
            let values: BTreeMap<String, serde_json::Value> =
                serde_json::from_value(case["values"].clone()).expect("values");
            let parameter = case["parameter"].as_str().expect("parameter");
            let err = quartier_schema::validate(&template.spec.parameters, &values)
                .expect_err(name)
                .to_string();
            assert!(
                err.contains(&format!("parameter {parameter}:")),
                "{name}: the validator does not name {parameter}"
            );
            let admission = case["admission"].as_str().expect("admission");
            assert!(
                messages.iter().any(|m| m.starts_with(admission)),
                "{name}: no policy message starts with the expected denial"
            );
        }
    }

    #[test]
    fn policy_refuses_a_template_without_a_name_or_another_kind() {
        let nameless = file(
            "apiVersion: quartier.io/v1alpha1\nkind: AppTemplate\nmetadata: {}\nspec:\n  version: '1'\n  stateClass: Stateless\n  workload: { kind: Ignite }\n  machine: { className: a, imageName: b }\n",
        );
        let (result, out) =
            run_args(&["quartier", "template", "policy", path_str(nameless.path())]);
        assert!(result.is_err());
        assert_eq!(out, "");
        let (result, _) = run_args(&[
            "quartier",
            "template",
            "policy",
            path_str(&example_values()),
        ]);
        assert!(result.is_err(), "an AppInstance is not a template");
    }

    /// The example settings file.
    fn example_settings() -> PathBuf {
        root().join("examples/apache-ignite/settings.xml")
    }

    fn from_settings(extra: &[&str]) -> (anyhow::Result<()>, String) {
        let template = example();
        let settings = example_settings();
        let mut args = vec![
            "quartier",
            "instance",
            "from-settings",
            path_str(&template),
            path_str(&settings),
        ];
        args.extend_from_slice(extra);
        run_args(&args)
    }

    /// The example settings file becomes an `AppInstance` of the example template whose
    /// values are what the file sets, and which the validator accepts.
    #[test]
    fn from_settings_prints_an_instance_with_the_files_values() {
        let (result, out) = from_settings(&["--name", "orders-cache", "--namespace", "tenant-a"]);
        result.expect("the example settings ingest");
        let f = file(&out);
        let instance = read_instance(f.path()).expect("the output is an AppInstance");
        assert_eq!(instance.metadata.name.as_deref(), Some("orders-cache"));
        assert_eq!(instance.metadata.namespace.as_deref(), Some("tenant-a"));
        assert_eq!(instance.spec.template_ref.name, "apache-ignite");
        assert_eq!(instance.spec.template_ref.version, "2.17.0-1");
        assert_eq!(
            serde_json::to_value(&instance.spec.values).unwrap(),
            serde_json::json!({
                "clusterName": "orders",
                "walMode": "LOG_ONLY",
                "persistence": true,
                "dataRegionMiB": 1024,
            })
        );
        assert!(instance.spec.settings_from.is_none());
        let template = read_template(&example()).unwrap();
        quartier_schema::validate(&template.spec.parameters, &instance.spec.values)
            .expect("the values validate");
    }

    /// `--values` adds the instance's own values; one set in both places is refused.
    #[test]
    fn from_settings_merges_values_and_refuses_a_conflict() {
        let extra = file(
            "apiVersion: quartier.io/v1alpha1\nkind: AppInstance\nmetadata:\n  name: x\nspec:\n  templateRef:\n    name: apache-ignite\n    version: 2.17.0-1\n  values:\n    heapMiB: 2048\n",
        );
        let (result, out) = from_settings(&["--name", "a", "--values", path_str(extra.path())]);
        result.expect("merges");
        assert!(out.contains("heapMiB: 2048"), "{out}");
        let clash = file(
            "apiVersion: quartier.io/v1alpha1\nkind: AppInstance\nmetadata:\n  name: x\nspec:\n  templateRef:\n    name: apache-ignite\n    version: 2.17.0-1\n  values:\n    walMode: FSYNC\n",
        );
        let (result, out) = from_settings(&["--name", "a", "--values", path_str(clash.path())]);
        let err = format!("{:#}", result.expect_err("a conflict"));
        assert!(err.contains("walMode"), "{err}");
        assert_eq!(out, "");
    }

    /// A refused file prints nothing and the error names the place and rule, never the value.
    #[test]
    fn from_settings_refuses_what_the_ingest_refuses() {
        let template = example();
        let bad = file(
            r#"<beans><bean class="org.apache.ignite.configuration.IgniteConfiguration"><property name="userAttributes"><map><entry key="quartier.io/cluster-name" value="${secret.value}"/></map></property></bean></beans>"#,
        );
        let (result, out) = run_args(&[
            "quartier",
            "instance",
            "from-settings",
            path_str(&template),
            path_str(bad.path()),
            "--name",
            "a",
        ]);
        let err = format!("{:#}", result.expect_err("refused"));
        assert!(err.contains("userAttributes"), "{err}");
        assert!(!err.contains("secret.value"), "{err}");
        assert_eq!(out, "");
    }

    /// Values the file sets that the template refuses (a locked port) fail here, before
    /// anything is applied.
    #[test]
    fn from_settings_validates_the_result() {
        let template = example();
        let locked = file(
            r#"<beans><bean class="org.apache.ignite.configuration.IgniteConfiguration"><property name="clientConnectorConfiguration"><bean class="org.apache.ignite.configuration.ClientConnectorConfiguration"><property name="port" value="10900"/></bean></property></bean></beans>"#,
        );
        let (result, out) = run_args(&[
            "quartier",
            "instance",
            "from-settings",
            path_str(&template),
            path_str(locked.path()),
            "--name",
            "a",
        ]);
        let err = format!("{:#}", result.expect_err("locked"));
        assert!(err.contains("thinClientPort"), "{err}");
        assert_eq!(out, "");
    }

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn render_without_dry_run_is_refused() {
        assert!(Cli::try_parse_from(["quartier", "template", "render", "t"]).is_err());
    }

    #[test]
    fn publish_is_not_built_and_fails() {
        let (result, _) = run_args(&[
            "quartier",
            "template",
            "publish",
            "t",
            "--to",
            "registry.internal:5000/t:1",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn lint_agrees_with_the_template_check() {
        let t: AppTemplate = read_template(&example()).expect("the example parses");
        let (result, out) = run_args(&["quartier", "template", "lint", path_str(&example())]);
        assert_eq!(
            result.is_ok(),
            quartier_schema::check_template(&t.spec.parameters).is_ok(),
            "{result:?}"
        );
        if result.is_ok() {
            assert!(out.contains("apache-ignite 2.17.0-1 ok"), "{out}");
        }
    }

    #[test]
    fn lint_refuses_a_missing_file_malformed_yaml_and_another_kind() {
        let (result, _) = run_args(&["quartier", "template", "lint", "/nonexistent/template.yaml"]);
        assert!(result.unwrap_err().to_string().contains("reading"));

        let bad = file("spec: [unclosed\n");
        let (result, _) = run_args(&["quartier", "template", "lint", path_str(bad.path())]);
        assert!(result.unwrap_err().to_string().contains("parsing"));

        let other = file("apiVersion: v1\nkind: ConfigMap\nmetadata: { name: x }\n");
        let (result, _) = run_args(&["quartier", "template", "lint", path_str(other.path())]);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not an quartier.io/v1alpha1 AppTemplate")
        );
    }

    #[test]
    fn lint_refuses_a_parameter_with_neither_default_nor_required() {
        let original = std::fs::read_to_string(example()).unwrap();
        // heapMiB's default, the parameter not being required.
        let text = original.replacen("      default: 1024\n", "", 1);
        assert_ne!(text, original, "the example still sets heapMiB's default");
        let t = file(&text);
        let (result, _) = run_args(&["quartier", "template", "lint", path_str(t.path())]);
        assert!(result.is_err());
    }

    #[test]
    fn render_refuses_an_instance_of_another_version() {
        let text = std::fs::read_to_string(example_values())
            .unwrap()
            .replace("version: 2.17.0-1", "version: 9.9.9");
        let i = file(&text);
        let (result, out) = run_args(&[
            "quartier",
            "template",
            "render",
            path_str(&example()),
            "--values",
            path_str(i.path()),
            "--dry-run",
        ]);
        assert!(result.is_err());
        assert_eq!(out, "", "nothing printed on a refusal");
    }

    #[test]
    fn render_refuses_values_out_of_bounds_and_prints_nothing() {
        let instance = invalid_values();
        let (result, out) = run_args(&[
            "quartier",
            "template",
            "render",
            path_str(&example()),
            "--values",
            path_str(&instance),
            "--dry-run",
        ]);
        assert!(result.is_err());
        assert_eq!(out, "");
    }

    #[test]
    fn render_prints_exactly_what_the_renderer_renders() {
        let instance_path = example_values();
        let (result, out) = run_args(&[
            "quartier",
            "template",
            "render",
            path_str(&example()),
            "--values",
            path_str(&instance_path),
            "--dry-run",
        ]);
        let t: AppTemplate = read_template(&example()).unwrap();
        let i: AppInstance = read_instance(&instance_path).unwrap();
        let expected = quartier_schema::check_template(&t.spec.parameters)
            .ok()
            .and_then(|()| quartier_schema::validate(&t.spec.parameters, &i.spec.values).ok())
            .and_then(|v| {
                quartier_render::render(
                    &t.spec,
                    &v,
                    &quartier_render::RenderContext {
                        namespace: "default".into(),
                        name: "orders-cache".into(),
                        hostname: "orders-cache".into(),
                    },
                )
                .ok()
            });
        if let Some(r) = expected {
            result.expect("renders");
            assert_eq!(out, r.user_data);
        } else {
            assert!(result.is_err(), "the CLI fails where the pure crates do");
            assert_eq!(out, "");
        }
    }
}
