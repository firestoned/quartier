// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! `quartier-controller`: reconciles `AppInstance`s in the cluster it runs in.

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "quartier-controller",
    version,
    about = "The quartier AppInstance controller"
)]
struct Cli {
    /// Log as JSON lines (the default in a cluster) or as human-readable text.
    #[arg(long, env = "QUARTIER_LOG_FORMAT", default_value = "json", value_parser = ["json", "text"])]
    log_format: String,
    /// This pod's name, which the controller's Events carry as the reporting instance
    /// (the Deployment sets it from the downward API).
    #[arg(long, env = "QUARTIER_POD_NAME")]
    pod_name: Option<String>,
    /// banlieue's controller service account, `namespace/name`: each instance's user-data
    /// Secret is readable by it (banlieue's admission policy requires that).
    #[arg(
        long,
        env = "QUARTIER_BANLIEUE_CONTROLLER_SA",
        default_value = quartier_controller::objects::DEFAULT_BANLIEUE_CONTROLLER_SA
    )]
    banlieue_controller_sa: quartier_controller::objects::ServiceAccountRef,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if cli.log_format == "json" {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    // Before any client exists: kube builds its TLS from the process default (ADR-0014).
    quartier_controller::tls::install_crypto_provider();

    let config = kube::Config::infer().await?;
    let client = kube::Client::try_from(config.clone())?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "quartier-controller starting"
    );
    quartier_controller::tls::report_api_server_group(&config).await;
    quartier_controller::run(
        client,
        quartier_controller::Settings {
            pod_name: cli.pod_name,
            banlieue_controller_sa: cli.banlieue_controller_sa,
        },
    )
    .await;
    tracing::info!("quartier-controller stopped");
    Ok(())
}
