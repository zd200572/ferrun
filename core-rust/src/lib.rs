//! Shared traits, DTOs, error codes, and reusable core modules for `ferrun-core`.

pub mod audit;
pub mod policy;
pub mod snapshot;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RiskLevel {
    L0,
    L1,
    L2,
    L3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelFamily {
    OpenSource,
    ClosedSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsensusStatus {
    NotRequired,
    PendingQuorum,
    Verified,
    Diverged,
    QuorumFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusMeta {
    pub group_id: String,
    pub agent_id: String,
    pub model_id: String,
    pub model_family: ModelFamily,
    pub quorum_size: u8,
    pub blind_isolated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxExecRequest {
    pub task_id: String,
    pub language: String,
    pub code: String,
    pub readonly_workspace: bool,
    pub timeout_sec: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxExecResult {
    pub exit_code: i64,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffCandidate {
    pub agent_id: String,
    pub model_id: String,
    pub model_family: ModelFamily,
    pub code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxDiffRequest {
    pub task_id: String,
    pub group_id: String,
    pub language: String,
    pub timeout_sec: Option<u64>,
    pub candidates: Vec<DiffCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateRunResult {
    pub agent_id: String,
    pub model_id: String,
    pub exit_code: i64,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxDiffResult {
    pub outputs_match: bool,
    pub stdout_hash: Option<String>,
    pub results: Vec<CandidateRunResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub snapshot_id: String,
    pub diff_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub task_id: String,
    pub message: String,
    pub created_at: String,
    pub large_files_count: usize,
}

#[derive(Debug, Error)]
pub enum FerrunError {
    #[error("POLICY_DENIED: {0}")]
    PolicyDenied(String),
    #[error("TOKEN_INVALID: {0}")]
    TokenInvalid(String),
    #[error("SANDBOX_TIMEOUT: {0}")]
    SandboxTimeout(String),
    #[error("SNAPSHOT_FAILED: {0}")]
    SnapshotFailed(String),
    #[error("CONSENSUS_DIVERGENCE: {0}")]
    ConsensusDivergence(String),
    #[error("CONSENSUS_QUORUM_FAILED: {0}")]
    ConsensusQuorumFailed(String),
    #[error("SOCKET_PERMISSION_DENIED: {0}")]
    SocketPermissionDenied(String),
    #[error("INTERNAL_ERROR: {0}")]
    Internal(String),
}

impl FerrunError {
    pub fn rpc_code(&self) -> i32 {
        match self {
            Self::PolicyDenied(_) => -32001,
            Self::TokenInvalid(_) => -32002,
            Self::SandboxTimeout(_) => -32003,
            Self::SnapshotFailed(_) => -32004,
            Self::ConsensusDivergence(_) => -32005,
            Self::ConsensusQuorumFailed(_) => -32006,
            Self::SocketPermissionDenied(_) => -32007,
            Self::Internal(_) => -32603,
        }
    }
}

#[async_trait]
pub trait SandboxRunner: Send + Sync {
    async fn exec(&self, req: SandboxExecRequest) -> Result<SandboxExecResult, FerrunError>;
    async fn exec_diff(&self, req: SandboxDiffRequest) -> Result<SandboxDiffResult, FerrunError>;
}

#[async_trait]
pub trait SnapshotManager: Send + Sync {
    async fn create_snapshot(&self, task_id: &str, message: &str) -> Result<SnapshotInfo, FerrunError>;
    async fn list_snapshots(&self, limit: usize) -> Result<Vec<SnapshotSummary>, FerrunError>;
    async fn diff_since(&self, snapshot_id: &str) -> Result<String, FerrunError>;
    async fn rollback(&self, snapshot_id: &str) -> Result<u64, FerrunError>;
    async fn prune_snapshots(&self, retention_days: u32, max_keep: usize) -> Result<u64, FerrunError>;
}
