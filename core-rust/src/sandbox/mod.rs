//! Isolated container sandbox module.

pub mod docker;

use async_trait::async_trait;
use ferrun_core::{
    FerrunError, SandboxDiffRequest, SandboxDiffResult, SandboxExecRequest, SandboxExecResult,
    SandboxRunner,
};

use self::docker::{DockerSandboxRunner, DockerSandboxSettings};

/// Sandbox runner that connects to local Docker when available, or gracefully
/// degrades so policy gating, consensus arbitration, and Git-Shadow snapshots
/// can run without a Docker daemon.
pub enum OptionalDockerSandbox {
    Docker(DockerSandboxRunner),
    Unavailable(String),
}

impl OptionalDockerSandbox {
    pub fn connect_or_fallback(settings: DockerSandboxSettings) -> Self {
        match DockerSandboxRunner::connect_local(settings) {
            Ok(runner) => Self::Docker(runner),
            Err(err) => Self::Unavailable(err.to_string()),
        }
    }
}

#[async_trait]
impl SandboxRunner for OptionalDockerSandbox {
    async fn exec(&self, req: SandboxExecRequest) -> Result<SandboxExecResult, FerrunError> {
        match self {
            Self::Docker(runner) => runner.exec(req).await,
            Self::Unavailable(reason) => Err(FerrunError::Internal(format!(
                "sandbox.exec unavailable without Docker daemon ({reason})"
            ))),
        }
    }

    async fn exec_diff(&self, req: SandboxDiffRequest) -> Result<SandboxDiffResult, FerrunError> {
        match self {
            Self::Docker(runner) => runner.exec_diff(req).await,
            Self::Unavailable(reason) => Err(FerrunError::Internal(format!(
                "sandbox.diff_exec unavailable without Docker daemon ({reason})"
            ))),
        }
    }
}
