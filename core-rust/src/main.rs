//! `ferrun-core` daemon entrypoint.
//!
//! Loads `config/policy.yaml`, initializes the SQLite audit log, Docker sandbox,
//! Git-Shadow snapshot engine, and serves dual isolated RPC sockets (`brain.sock`
//! and `ui.sock`).

mod rpc;
mod sandbox;

use std::path::PathBuf;
use std::sync::Arc;

use ferrun_core::{audit, policy, snapshot};

use audit::AuditLogger;
use policy::{PolicyConfig, PolicyEngine};
use rpc::{RpcCore, SocketRole};
use sandbox::docker::DockerSandboxSettings;
use sandbox::OptionalDockerSandbox;
use snapshot::git_shadow::{GitShadowConfig, GitShadowSnapshotManager};
use tracing::{error, info, warn};
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let policy_path = std::env::var("FERRUN_POLICY_PATH")
        .unwrap_or_else(|_| "config/policy.yaml".to_string());
    let config = PolicyConfig::from_file(&policy_path)?;
    let engine = PolicyEngine::new(config.clone());

    let audit_path = engine.expand_tilde(&config.runtime.audit_db_path);
    let audit = Arc::new(AuditLogger::open(&audit_path)?);

    let workspace_root = engine.workspace_root();
    let sandbox = Arc::new(OptionalDockerSandbox::connect_or_fallback(
        DockerSandboxSettings {
            default_image: config.sandbox.default_image.clone(),
            workspace_root: workspace_root.clone(),
            cpus: config.sandbox.resources.cpus,
            memory_mb: config.sandbox.resources.memory_mb,
            pids_limit: config.sandbox.resources.pids_limit,
            default_timeout_sec: config.sandbox.resources.timeout_seconds,
            user: config.sandbox.user.clone(),
            tmpfs_mount: config.sandbox.tmpfs_mount.clone(),
        },
    ));
    if let OptionalDockerSandbox::Unavailable(ref reason) = *sandbox {
        warn!(
            "Docker daemon unavailable ({reason}); running with policy gate, consensus arbiter, and Git-Shadow snapshots only"
        );
    }

    let snapshot = Arc::new(GitShadowSnapshotManager::new(GitShadowConfig {
        workspace_root: PathBuf::from(&workspace_root),
        git_shadow_dir: PathBuf::from(engine.expand_tilde(&config.snapshot.git_shadow_dir)),
        large_file_backup_dir: PathBuf::from(
            engine.expand_tilde(&config.snapshot.large_file_backup_dir),
        ),
        max_tracked_file_bytes: config.snapshot.max_tracked_file_mb * 1024 * 1024,
        retention_days: config.snapshot.retention_days,
    })?);

    let hmac_secret = Uuid::new_v4().as_bytes().to_vec();
    let core = Arc::new(RpcCore::new(engine.clone(), audit, sandbox, snapshot, hmac_secret));

    #[cfg(unix)]
    {
        let brain_sock = PathBuf::from(engine.expand_tilde(&config.runtime.brain_socket));
        let ui_sock = PathBuf::from(engine.expand_tilde(&config.runtime.ui_socket));
        info!("ferrun-core starting brain.sock at {}", brain_sock.display());
        info!("ferrun-core starting ui.sock at {}", ui_sock.display());

        let core_brain = Arc::clone(&core);
        let core_ui = Arc::clone(&core);
        tokio::select! {
            res = rpc::serve_unix_socket(core_brain, SocketRole::Brain, &brain_sock) => {
                if let Err(e) = res { error!("brain.sock stopped: {e}"); }
            }
            res = rpc::serve_unix_socket(core_ui, SocketRole::Ui, &ui_sock) => {
                if let Err(e) = res { error!("ui.sock stopped: {e}"); }
            }
            _ = tokio::signal::ctrl_c() => {
                info!("ferrun-core received Ctrl-C, shutting down");
            }
        }
    }

    #[cfg(not(unix))]
    {
        let brain_addr = std::env::var("FERRUN_BRAIN_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:7701".to_string());
        let ui_addr = std::env::var("FERRUN_UI_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:7702".to_string());
        info!("ferrun-core starting brain RPC on tcp://{brain_addr}");
        info!("ferrun-core starting ui RPC on tcp://{ui_addr}");

        let core_brain = Arc::clone(&core);
        let core_ui = Arc::clone(&core);
        tokio::select! {
            res = rpc::serve_tcp_loopback(core_brain, SocketRole::Brain, &brain_addr) => {
                if let Err(e) = res { error!("brain tcp stopped: {e}"); }
            }
            res = rpc::serve_tcp_loopback(core_ui, SocketRole::Ui, &ui_addr) => {
                if let Err(e) = res { error!("ui tcp stopped: {e}"); }
            }
            _ = tokio::signal::ctrl_c() => {
                info!("ferrun-core received Ctrl-C, shutting down");
            }
        }
    }

    Ok(())
}
