//! Dual-Socket NDJSON JSON-RPC 2.0 Server for `ferrun-core`.
//!
//! Enforces strict socket-level method isolation:
//! - `brain.sock` (`0600`): `system.handshake`, `tool.propose`, `sandbox.exec`,
//!   `sandbox.diff_exec`, `audit.list`
//! - `ui.sock` (`0600`): `system.handshake`, `approval.submit`, `snapshot.rollback`,
//!   `audit.list` (plus receives `approval.requested` push notifications)

use std::collections::HashMap;
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;

use ferrun_core::{
    ConsensusMeta, ConsensusStatus, FerrunError, RiskLevel, SandboxDiffRequest, SandboxExecRequest,
    SandboxRunner, SnapshotManager,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, Mutex};
use uuid::Uuid;

use crate::audit::AuditLogger;
use crate::policy::consensus::{ConsensusArbiter, ConsensusOutcome, DivergenceEntry};
use crate::policy::{compute_params_hash, CapabilityTokenStore, PolicyEngine};

pub const PROTOCOL_VERSION: &str = "1.0.0";
pub const MAX_MESSAGE_BYTES: usize = 4_194_304;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketRole {
    Brain,
    Ui,
}

impl SocketRole {
    pub fn is_method_allowed(self, method: &str) -> bool {
        match self {
            Self::Brain => matches!(
                method,
                "system.handshake"
                    | "tool.propose"
                    | "sandbox.exec"
                    | "sandbox.diff_exec"
                    | "snapshot.list"
                    | "snapshot.diff"
                    | "audit.list"
            ),
            Self::Ui => matches!(
                method,
                "system.handshake"
                    | "approval.submit"
                    | "snapshot.list"
                    | "snapshot.diff"
                    | "snapshot.rollback"
                    | "audit.list"
            ),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }

    pub fn from_ferrun_err(id: Value, err: FerrunError) -> Self {
        Self::err(id, err.rpc_code(), err.to_string(), None)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Clone)]
struct PendingApproval {
    approval_id: String,
    task_id: String,
    risk_level: RiskLevel,
    consensus_status: ConsensusStatus,
    tool: Option<String>,
    args: Option<Value>,
    reason: Option<String>,
    divergence_diff: Vec<DivergenceEntry>,
}

/// Core RPC dispatcher shared across `brain.sock` and `ui.sock` listeners.
pub struct RpcCore<S: SandboxRunner, M: SnapshotManager> {
    policy: PolicyEngine,
    audit: Arc<AuditLogger>,
    sandbox: Arc<S>,
    snapshot: Arc<M>,
    consensus: Mutex<ConsensusArbiter>,
    tokens: Mutex<CapabilityTokenStore>,
    pending_approvals: Mutex<HashMap<String, PendingApproval>>,
    ui_tx: broadcast::Sender<JsonRpcNotification>,
    brain_tx: broadcast::Sender<JsonRpcNotification>,
}

impl<S: SandboxRunner + 'static, M: SnapshotManager + 'static> RpcCore<S, M> {
    pub fn new(
        policy: PolicyEngine,
        audit: Arc<AuditLogger>,
        sandbox: Arc<S>,
        snapshot: Arc<M>,
        hmac_secret: Vec<u8>,
    ) -> Self {
        let consensus = ConsensusArbiter::new(policy.config().consensus.clone());
        let tokens = CapabilityTokenStore::new(hmac_secret, &policy.config().capability_token);
        let (ui_tx, _) = broadcast::channel(128);
        let (brain_tx, _) = broadcast::channel(128);
        Self {
            policy,
            audit,
            sandbox,
            snapshot,
            consensus: Mutex::new(consensus),
            tokens: Mutex::new(tokens),
            pending_approvals: Mutex::new(HashMap::new()),
            ui_tx,
            brain_tx,
        }
    }

    pub fn subscribe_ui(&self) -> broadcast::Receiver<JsonRpcNotification> {
        self.ui_tx.subscribe()
    }

    pub fn subscribe_brain(&self) -> broadcast::Receiver<JsonRpcNotification> {
        self.brain_tx.subscribe()
    }

    fn emit_progress(&self, task_id: &str, stage: &str, message: &str) {
        let notif = JsonRpcNotification {
            jsonrpc: "2.0".to_string(),
            method: "task.progress".to_string(),
            params: json!({
                "task_id": task_id,
                "stage": stage,
                "message": message,
            }),
        };
        let _ = self.brain_tx.send(notif.clone());
        let _ = self.ui_tx.send(notif);
    }

    fn emit_approval_requested(&self, pending: &PendingApproval, expires_in_sec: u64) {
        let mut params = json!({
            "approval_id": pending.approval_id,
            "task_id": pending.task_id,
            "risk_level": pending.risk_level,
            "consensus_status": pending.consensus_status,
            "expires_in_sec": expires_in_sec,
        });
        if let Some(obj) = params.as_object_mut() {
            if let Some(t) = &pending.tool {
                obj.insert("tool".to_string(), json!(t));
            }
            if let Some(a) = &pending.args {
                obj.insert("args".to_string(), a.clone());
            }
            if let Some(r) = &pending.reason {
                obj.insert("reason".to_string(), json!(r));
            }
            if !pending.divergence_diff.is_empty() {
                obj.insert("divergence_diff".to_string(), json!(pending.divergence_diff));
            }
        }
        let notif = JsonRpcNotification {
            jsonrpc: "2.0".to_string(),
            method: "approval.requested".to_string(),
            params,
        };
        let _ = self.ui_tx.send(notif);
    }

    /// Dispatches a single JSON-RPC request while enforcing socket permissions.
    pub async fn handle_request(&self, role: SocketRole, req: JsonRpcRequest) -> JsonRpcResponse {
        if req.jsonrpc != "2.0" {
            return JsonRpcResponse::err(req.id, -32600, "invalid jsonrpc version", None);
        }

        if !role.is_method_allowed(&req.method) {
            let err = FerrunError::SocketPermissionDenied(format!(
                "method '{}' is not allowed on {:?} socket",
                req.method, role
            ));
            let _ = self.audit.record(
                "system",
                &req.method,
                RiskLevel::L3,
                ConsensusStatus::NotRequired,
                "socket_denied",
                None,
                Some(&err.to_string()),
            );
            return JsonRpcResponse::from_ferrun_err(req.id, err);
        }

        match req.method.as_str() {
            "system.handshake" => self.handle_handshake(req.id, req.params),
            "tool.propose" => self.handle_tool_propose(req.id, req.params).await,
            "sandbox.exec" => self.handle_sandbox_exec(req.id, req.params).await,
            "sandbox.diff_exec" => self.handle_sandbox_diff_exec(req.id, req.params).await,
            "approval.submit" => self.handle_approval_submit(req.id, req.params).await,
            "snapshot.list" => self.handle_snapshot_list(req.id, req.params).await,
            "snapshot.diff" => self.handle_snapshot_diff(req.id, req.params).await,
            "snapshot.rollback" => self.handle_snapshot_rollback(req.id, req.params).await,
            "audit.list" => self.handle_audit_list(req.id, req.params),
            other => JsonRpcResponse::err(req.id, -32601, format!("method not found: {other}"), None),
        }
    }

    fn handle_handshake(&self, id: Value, params: Value) -> JsonRpcResponse {
        let _client_name = match params.get("client_name").and_then(Value::as_str) {
            Some(v) => v,
            None => return JsonRpcResponse::err(id, -32602, "missing client_name", None),
        };
        let _protocol_version = match params.get("protocol_version").and_then(Value::as_str) {
            Some(v) => v,
            None => return JsonRpcResponse::err(id, -32602, "missing protocol_version", None),
        };

        JsonRpcResponse::ok(
            id,
            json!({
                "server_name": "ferrun-core",
                "protocol_version": PROTOCOL_VERSION,
                "workspace_root": self.policy.workspace_root(),
                "consensus_enabled": self.policy.config().consensus.enabled,
                "tools": self.policy.list_tools(),
            }),
        )
    }

    async fn handle_tool_propose(&self, id: Value, params: Value) -> JsonRpcResponse {
        let task_id = match params.get("task_id").and_then(Value::as_str) {
            Some(v) if !v.is_empty() => v.to_string(),
            _ => return JsonRpcResponse::err(id, -32602, "missing or empty task_id", None),
        };
        let tool = match params.get("tool").and_then(Value::as_str) {
            Some(v) if !v.is_empty() => v.to_string(),
            _ => return JsonRpcResponse::err(id, -32602, "missing or empty tool", None),
        };
        let args = match params.get("args") {
            Some(v) if v.is_object() => v.clone(),
            _ => return JsonRpcResponse::err(id, -32602, "missing object args", None),
        };
        let reason = match params.get("reason").and_then(Value::as_str) {
            Some(v) if !v.is_empty() => v.to_string(),
            _ => return JsonRpcResponse::err(id, -32602, "missing or empty reason", None),
        };
        let force_verify = params
            .get("force_verify")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let consensus_meta: Option<ConsensusMeta> = match params.get("consensus") {
            Some(v) if !v.is_null() => match serde_json::from_value(v.clone()) {
                Ok(m) => Some(m),
                Err(e) => {
                    return JsonRpcResponse::err(id, -32602, format!("invalid consensus meta: {e}"), None)
                }
            },
            _ => None,
        };

        // 1. Deterministic L0–L3 policy check.
        let risk_level = match self.policy.evaluate(&tool, &args) {
            Ok(level) => level,
            Err(err) => {
                let _ = self.audit.record(
                    &task_id,
                    &tool,
                    RiskLevel::L3,
                    ConsensusStatus::NotRequired,
                    "denied",
                    None,
                    Some(&err.to_string()),
                );
                return JsonRpcResponse::from_ferrun_err(id, err);
            }
        };

        // 2. Consensus Mode arbitration when required by L2 or force_verify.
        let needs_consensus = self.policy.requires_consensus(risk_level, force_verify);
        if needs_consensus {
            let meta = match consensus_meta {
                Some(m) => m,
                None => {
                    let err = FerrunError::ConsensusQuorumFailed(
                        "consensus metadata is required for L2 or force_verify operations"
                            .to_string(),
                    );
                    let _ = self.audit.record(
                        &task_id,
                        &tool,
                        risk_level,
                        ConsensusStatus::QuorumFailed,
                        "quorum_failed",
                        None,
                        Some(&err.to_string()),
                    );
                    return JsonRpcResponse::from_ferrun_err(id, err);
                }
            };

            self.emit_progress(&task_id, "consensus_running", "Evaluating heterogeneous consensus proposal");

            let outcome = {
                let mut arbiter = self.consensus.lock().await;
                match arbiter.submit(task_id.clone(), meta, tool.clone(), args.clone(), reason.clone()) {
                    Ok(o) => o,
                    Err(err) => {
                        let _ = self.audit.record(
                            &task_id,
                            &tool,
                            risk_level,
                            ConsensusStatus::QuorumFailed,
                            "quorum_failed",
                            None,
                            Some(&err.to_string()),
                        );
                        return JsonRpcResponse::from_ferrun_err(id, err);
                    }
                }
            };

            let ttl = self.policy.config().capability_token.ttl_seconds;
            match outcome {
                ConsensusOutcome::PendingQuorum { .. } => {
                    return JsonRpcResponse::ok(
                        id,
                        json!({
                            "status": "waiting_consensus",
                            "risk_level": risk_level,
                            "consensus_status": ConsensusStatus::PendingQuorum,
                        }),
                    );
                }
                ConsensusOutcome::QuorumFailed { reason: fail_reason } => {
                    let err = FerrunError::ConsensusQuorumFailed(fail_reason);
                    let _ = self.audit.record(
                        &task_id,
                        &tool,
                        risk_level,
                        ConsensusStatus::QuorumFailed,
                        "quorum_failed",
                        None,
                        Some(&err.to_string()),
                    );
                    return JsonRpcResponse::from_ferrun_err(id, err);
                }
                ConsensusOutcome::Diverged { divergence_diff, .. } => {
                    let approval_id = format!("appr-{}", Uuid::new_v4());
                    let pending = PendingApproval {
                        approval_id: approval_id.clone(),
                        task_id: task_id.clone(),
                        risk_level: RiskLevel::L2,
                        consensus_status: ConsensusStatus::Diverged,
                        tool: None,
                        args: None,
                        reason: Some("Heterogeneous agents disagreed; human selection required".to_string()),
                        divergence_diff: divergence_diff.clone(),
                    };
                    self.pending_approvals
                        .lock()
                        .await
                        .insert(approval_id.clone(), pending.clone());
                    self.emit_approval_requested(&pending, ttl);
                    self.emit_progress(&task_id, "waiting_approval", "Consensus diverged; awaiting human decision");

                    let _ = self.audit.record(
                        &task_id,
                        &tool,
                        RiskLevel::L2,
                        ConsensusStatus::Diverged,
                        "needs_approval",
                        None,
                        Some("CONSENSUS_DIVERGENCE escalated to ui.sock"),
                    );

                    return JsonRpcResponse::err(
                        id,
                        FerrunError::ConsensusDivergence("".into()).rpc_code(),
                        "CONSENSUS_DIVERGENCE: heterogeneous agents disagreed; escalated to ui.sock",
                        Some(json!({
                            "approval_id": approval_id,
                            "risk_level": RiskLevel::L2,
                            "consensus_status": ConsensusStatus::Diverged,
                            "divergence_diff": divergence_diff,
                            "expires_in_sec": ttl,
                        })),
                    );
                }
                ConsensusOutcome::Verified {
                    tool: verified_tool,
                    args: verified_args,
                    params_hash,
                    ..
                } => {
                    if risk_level == RiskLevel::L2 {
                        let approval_id = format!("appr-{}", Uuid::new_v4());
                        {
                            let mut store = self.tokens.lock().await;
                            store.issue(&approval_id, &verified_tool, &verified_args);
                        }
                        let pending = PendingApproval {
                            approval_id: approval_id.clone(),
                            task_id: task_id.clone(),
                            risk_level,
                            consensus_status: ConsensusStatus::Verified,
                            tool: Some(verified_tool.clone()),
                            args: Some(verified_args.clone()),
                            reason: Some(reason.clone()),
                            divergence_diff: Vec::new(),
                        };
                        self.pending_approvals
                            .lock()
                            .await
                            .insert(approval_id.clone(), pending.clone());
                        self.emit_approval_requested(&pending, ttl);
                        self.emit_progress(&task_id, "waiting_approval", "Consensus verified; awaiting L2 human confirmation");

                        let _ = self.audit.record(
                            &task_id,
                            &verified_tool,
                            risk_level,
                            ConsensusStatus::Verified,
                            "needs_approval",
                            None,
                            None,
                        );

                        return JsonRpcResponse::ok(
                            id,
                            json!({
                                "status": "needs_approval",
                                "risk_level": risk_level,
                                "consensus_status": ConsensusStatus::Verified,
                                "approval_id": approval_id,
                                "params_hash": params_hash,
                                "expires_in_sec": ttl,
                            }),
                        );
                    }
                    // Verified L0/L1 (via force_verify) proceeds directly to execution.
                    return self
                        .execute_approved_tool(
                            id,
                            &task_id,
                            &verified_tool,
                            &verified_args,
                            risk_level,
                            ConsensusStatus::Verified,
                        )
                        .await;
                }
            }
        }

        // 3. Single-model fast path for L0/L1.
        self.execute_approved_tool(
            id,
            &task_id,
            &tool,
            &args,
            risk_level,
            ConsensusStatus::NotRequired,
        )
        .await
    }

    async fn execute_approved_tool(
        &self,
        id: Value,
        task_id: &str,
        tool: &str,
        args: &Value,
        risk_level: RiskLevel,
        consensus_status: ConsensusStatus,
    ) -> JsonRpcResponse {
        let mut snapshot_id: Option<String> = None;
        let mut diff_summary: Option<String> = None;

        if matches!(risk_level, RiskLevel::L1 | RiskLevel::L2)
            && self.policy.config().snapshot.require_before_l1_and_l2
        {
            self.emit_progress(task_id, "snapshot_creating", "Creating pre-write Git-Shadow snapshot");
            match self
                .snapshot
                .create_snapshot(task_id, &format!("pre-{tool} snapshot"))
                .await
            {
                Ok(info) => {
                    snapshot_id = Some(info.snapshot_id);
                    diff_summary = info.diff_summary;
                }
                Err(err) => {
                    let _ = self.audit.record(
                        task_id,
                        tool,
                        risk_level,
                        consensus_status,
                        "snapshot_failed",
                        None,
                        Some(&err.to_string()),
                    );
                    return JsonRpcResponse::from_ferrun_err(id, err);
                }
            }
        }

        let output = match self.execute_workspace_tool(tool, args) {
            Ok(out) => out,
            Err(err) => {
                let _ = self.audit.record(
                    task_id,
                    tool,
                    risk_level,
                    consensus_status,
                    "failed",
                    snapshot_id.as_deref(),
                    Some(&err.to_string()),
                );
                return JsonRpcResponse::from_ferrun_err(id, err);
            }
        };

        let params_hash = compute_params_hash(tool, args);
        let _ = self.audit.record(
            task_id,
            tool,
            risk_level,
            consensus_status,
            "executed",
            snapshot_id.as_deref(),
            diff_summary.as_deref(),
        );
        self.emit_progress(task_id, "completed", &format!("Tool '{tool}' executed"));

        let mut res = json!({
            "status": "executed",
            "risk_level": risk_level,
            "consensus_status": consensus_status,
            "params_hash": params_hash,
            "output": output,
        });
        if let (Some(obj), Some(sid)) = (res.as_object_mut(), snapshot_id) {
            obj.insert("snapshot_id".to_string(), json!(sid));
        }
        JsonRpcResponse::ok(id, res)
    }

    fn execute_workspace_tool(&self, tool: &str, args: &Value) -> Result<Value, FerrunError> {
        match tool {
            "fs.list" => {
                let raw = args
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or(&self.policy.config().runtime.workspace_root);
                let safe_path = self.policy.resolve_safe_path(raw)?;
                let mut entries = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&safe_path) {
                    for entry in rd.flatten() {
                        entries.push(entry.file_name().to_string_lossy().to_string());
                    }
                }
                entries.sort();
                Ok(json!({ "path": safe_path.to_string_lossy(), "entries": entries }))
            }
            "fs.read" => {
                let raw = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FerrunError::Internal("missing path".into()))?;
                let safe_path = self.policy.resolve_safe_path(raw)?;
                let content = std::fs::read_to_string(&safe_path)
                    .map_err(|e| FerrunError::Internal(format!("fs.read failed: {e}")))?;
                Ok(json!({ "path": safe_path.to_string_lossy(), "content": content }))
            }
            "fs.stat" => {
                let raw = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FerrunError::Internal("missing path".into()))?;
                let safe_path = self.policy.resolve_safe_path(raw)?;
                let meta = std::fs::metadata(&safe_path)
                    .map_err(|e| FerrunError::Internal(format!("fs.stat failed: {e}")))?;
                Ok(json!({
                    "path": safe_path.to_string_lossy(),
                    "is_dir": meta.is_dir(),
                    "len": meta.len(),
                }))
            }
            "fs.write" => {
                let raw = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FerrunError::Internal("missing path".into()))?;
                let content = args
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FerrunError::Internal("missing content".into()))?;
                let safe_path = self.policy.resolve_safe_path(raw)?;
                if let Some(parent) = safe_path.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| FerrunError::Internal(format!("mkdir failed: {e}")))?;
                }
                std::fs::write(&safe_path, content)
                    .map_err(|e| FerrunError::Internal(format!("fs.write failed: {e}")))?;
                Ok(json!({ "path": safe_path.to_string_lossy(), "bytes_written": content.len() }))
            }
            "fs.rename" => {
                let from = args
                    .get("from")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FerrunError::Internal("missing from".into()))?;
                let to = args
                    .get("to")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FerrunError::Internal("missing to".into()))?;
                let from_safe = self.policy.resolve_safe_path(from)?;
                let to_safe = self.policy.resolve_safe_path(to)?;
                std::fs::rename(&from_safe, &to_safe)
                    .map_err(|e| FerrunError::Internal(format!("fs.rename failed: {e}")))?;
                Ok(json!({ "from": from_safe.to_string_lossy(), "to": to_safe.to_string_lossy() }))
            }
            "fs.mkdir" => {
                let raw = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FerrunError::Internal("missing path".into()))?;
                let safe_path = self.policy.resolve_safe_path(raw)?;
                std::fs::create_dir_all(&safe_path)
                    .map_err(|e| FerrunError::Internal(format!("fs.mkdir failed: {e}")))?;
                Ok(json!({ "path": safe_path.to_string_lossy() }))
            }
            "fs.delete" => {
                let paths = args
                    .get("paths")
                    .and_then(Value::as_array)
                    .ok_or_else(|| FerrunError::Internal("missing paths array".into()))?;
                let mut deleted = Vec::new();
                for p in paths {
                    if let Some(raw) = p.as_str() {
                        let safe_path = self.policy.resolve_safe_path(raw)?;
                        if safe_path.exists() {
                            std::fs::remove_file(&safe_path)
                                .map_err(|e| FerrunError::Internal(format!("fs.delete failed: {e}")))?;
                        }
                        deleted.push(safe_path.to_string_lossy().to_string());
                    }
                }
                Ok(json!({ "deleted": deleted }))
            }
            _ => Ok(json!({ "tool": tool, "acknowledged": true })),
        }
    }

    async fn handle_sandbox_exec(&self, id: Value, params: Value) -> JsonRpcResponse {
        let req: SandboxExecRequest = match serde_json::from_value(params) {
            Ok(r) => r,
            Err(e) => return JsonRpcResponse::err(id, -32602, format!("invalid sandbox.exec params: {e}"), None),
        };
        let mut snapshot_id = None;
        if !req.readonly_workspace && self.policy.config().snapshot.require_before_l1_and_l2 {
            match self
                .snapshot
                .create_snapshot(&req.task_id, "pre-sandbox write snapshot")
                .await
            {
                Ok(info) => snapshot_id = Some(info.snapshot_id),
                Err(err) => return JsonRpcResponse::from_ferrun_err(id, err),
            }
        }
        self.emit_progress(&req.task_id, "sandbox_running", "Executing code inside hardened sandbox");
        match self.sandbox.exec(req.clone()).await {
            Ok(res) => {
                let _ = self.audit.record(
                    &req.task_id,
                    "sandbox.exec",
                    if req.readonly_workspace { RiskLevel::L0 } else { RiskLevel::L2 },
                    ConsensusStatus::NotRequired,
                    "executed",
                    snapshot_id.as_deref(),
                    None,
                );
                let mut val = serde_json::to_value(&res).unwrap_or_else(|_| json!({}));
                if let (Some(obj), Some(sid)) = (val.as_object_mut(), snapshot_id) {
                    obj.insert("snapshot_id".to_string(), json!(sid));
                }
                JsonRpcResponse::ok(id, val)
            }
            Err(err) => {
                let _ = self.audit.record(
                    &req.task_id,
                    "sandbox.exec",
                    RiskLevel::L0,
                    ConsensusStatus::NotRequired,
                    "failed",
                    snapshot_id.as_deref(),
                    Some(&err.to_string()),
                );
                JsonRpcResponse::from_ferrun_err(id, err)
            }
        }
    }

    async fn handle_sandbox_diff_exec(&self, id: Value, params: Value) -> JsonRpcResponse {
        let req: SandboxDiffRequest = match serde_json::from_value(params) {
            Ok(r) => r,
            Err(e) => {
                return JsonRpcResponse::err(id, -32602, format!("invalid sandbox.diff_exec params: {e}"), None)
            }
        };
        self.emit_progress(
            &req.task_id,
            "sandbox_running",
            "Running dual-sandbox differential execution",
        );
        match self.sandbox.exec_diff(req.clone()).await {
            Ok(res) => {
                let status_str = if res.outputs_match { "verified" } else { "diverged" };
                let _ = self.audit.record(
                    &req.task_id,
                    "sandbox.diff_exec",
                    RiskLevel::L0,
                    if res.outputs_match {
                        ConsensusStatus::Verified
                    } else {
                        ConsensusStatus::Diverged
                    },
                    status_str,
                    None,
                    res.stdout_hash.as_deref(),
                );
                JsonRpcResponse::ok(id, serde_json::to_value(&res).unwrap_or_else(|_| json!({})))
            }
            Err(err) => JsonRpcResponse::from_ferrun_err(id, err),
        }
    }

    async fn handle_approval_submit(&self, id: Value, params: Value) -> JsonRpcResponse {
        let approval_id = match params.get("approval_id").and_then(Value::as_str) {
            Some(v) if !v.is_empty() => v.to_string(),
            _ => return JsonRpcResponse::err(id, -32602, "missing approval_id", None),
        };
        let decision = match params.get("decision").and_then(Value::as_str) {
            Some(v @ ("approve" | "reject")) => v,
            _ => return JsonRpcResponse::err(id, -32602, "decision must be 'approve' or 'reject'", None),
        };
        let selected_agent_id = params.get("selected_agent_id").and_then(Value::as_str);
        let reviewer_note = params.get("reviewer_note").and_then(Value::as_str);

        let pending = match self.pending_approvals.lock().await.remove(&approval_id) {
            Some(p) => p,
            None => {
                return JsonRpcResponse::from_ferrun_err(
                    id,
                    FerrunError::TokenInvalid(format!("approval_id '{approval_id}' not found or already resolved")),
                );
            }
        };

        if decision == "reject" {
            let _ = self.audit.record(
                &pending.task_id,
                pending.tool.as_deref().unwrap_or("consensus_diverged"),
                pending.risk_level,
                pending.consensus_status,
                "rejected",
                None,
                reviewer_note,
            );
            return JsonRpcResponse::ok(
                id,
                json!({
                    "approval_id": approval_id,
                    "status": "rejected",
                }),
            );
        }

        // Resolve tool and args either from verified proposal or from selected_agent_id on divergence.
        let (tool, args) = if pending.consensus_status == ConsensusStatus::Diverged {
            let chosen_id = match selected_agent_id {
                Some(aid) => aid,
                None => {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "selected_agent_id is required when approving a CONSENSUS_DIVERGENCE event",
                        None,
                    );
                }
            };
            let chosen = match pending
                .divergence_diff
                .iter()
                .find(|d| d.agent_id == chosen_id)
            {
                Some(entry) => entry,
                None => {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        format!("selected_agent_id '{chosen_id}' not present in divergence_diff"),
                        None,
                    );
                }
            };
            // Issue and immediately verify a one-shot capability token bound to the chosen agent's params.
            let mut store = self.tokens.lock().await;
            store.issue(&approval_id, &chosen.tool, &chosen.args);
            if let Err(err) = store.verify_and_consume(&approval_id, &chosen.tool, &chosen.args) {
                return JsonRpcResponse::from_ferrun_err(id, err);
            }
            (chosen.tool.clone(), chosen.args.clone())
        } else {
            let t = pending.tool.clone().unwrap_or_default();
            let a = pending.args.clone().unwrap_or_else(|| json!({}));
            let mut store = self.tokens.lock().await;
            if let Err(err) = store.verify_and_consume(&approval_id, &t, &a) {
                return JsonRpcResponse::from_ferrun_err(id, err);
            }
            (t, a)
        };

        // Pre-write snapshot before executing L2 action.
        let snapshot_id = if self.policy.config().snapshot.require_before_l1_and_l2 {
            match self
                .snapshot
                .create_snapshot(&pending.task_id, &format!("pre-L2 {tool}"))
                .await
            {
                Ok(info) => Some(info.snapshot_id),
                Err(err) => return JsonRpcResponse::from_ferrun_err(id, err),
            }
        } else {
            None
        };

        let output = match self.execute_workspace_tool(&tool, &args) {
            Ok(o) => o,
            Err(err) => return JsonRpcResponse::from_ferrun_err(id, err),
        };

        let _ = self.audit.record(
            &pending.task_id,
            &tool,
            pending.risk_level,
            pending.consensus_status,
            "executed",
            snapshot_id.as_deref(),
            reviewer_note,
        );

        let mut res = json!({
            "approval_id": approval_id,
            "status": "executed",
            "output": output,
        });
        if let (Some(obj), Some(sid)) = (res.as_object_mut(), snapshot_id) {
            obj.insert("snapshot_id".to_string(), json!(sid));
        }
        JsonRpcResponse::ok(id, res)
    }

    async fn handle_snapshot_list(&self, id: Value, params: Value) -> JsonRpcResponse {
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(20)
            .min(100) as usize;
        match self.snapshot.list_snapshots(limit).await {
            Ok(snapshots) => JsonRpcResponse::ok(id, json!({ "snapshots": snapshots })),
            Err(err) => JsonRpcResponse::from_ferrun_err(id, err),
        }
    }

    async fn handle_snapshot_diff(&self, id: Value, params: Value) -> JsonRpcResponse {
        let snapshot_id = match params.get("snapshot_id").and_then(Value::as_str) {
            Some(v) if !v.is_empty() => v.to_string(),
            _ => return JsonRpcResponse::err(id, -32602, "missing snapshot_id", None),
        };
        match self.snapshot.diff_since(&snapshot_id).await {
            Ok(diff) => JsonRpcResponse::ok(id, json!({ "snapshot_id": snapshot_id, "diff": diff })),
            Err(err) => JsonRpcResponse::from_ferrun_err(id, err),
        }
    }

    async fn handle_snapshot_rollback(&self, id: Value, params: Value) -> JsonRpcResponse {
        let snapshot_id = match params.get("snapshot_id").and_then(Value::as_str) {
            Some(v) if !v.is_empty() => v.to_string(),
            _ => return JsonRpcResponse::err(id, -32602, "missing snapshot_id", None),
        };
        let reason = params.get("reason").and_then(Value::as_str);

        match self.snapshot.rollback(&snapshot_id).await {
            Ok(files_reverted) => {
                let _ = self.audit.record(
                    "rollback",
                    "snapshot.rollback",
                    RiskLevel::L1,
                    ConsensusStatus::NotRequired,
                    "restored",
                    Some(&snapshot_id),
                    reason,
                );
                JsonRpcResponse::ok(
                    id,
                    json!({
                        "restored": true,
                        "snapshot_id": snapshot_id,
                        "files_reverted": files_reverted,
                    }),
                )
            }
            Err(err) => JsonRpcResponse::from_ferrun_err(id, err),
        }
    }

    fn handle_audit_list(&self, id: Value, params: Value) -> JsonRpcResponse {
        let task_id = params.get("task_id").and_then(Value::as_str);
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(20) as usize;
        match self.audit.list(task_id, limit) {
            Ok(entries) => JsonRpcResponse::ok(id, json!({ "entries": entries })),
            Err(err) => JsonRpcResponse::from_ferrun_err(id, err),
        }
    }

    /// Serves an NDJSON stream connection for either `brain.sock` or `ui.sock`.
    pub async fn serve_stream<R, W>(self: Arc<Self>, role: SocketRole, reader: R, mut writer: W)
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let mut lines = BufReader::new(reader).lines();
        let mut rx = match role {
            SocketRole::Brain => self.subscribe_brain(),
            SocketRole::Ui => self.subscribe_ui(),
        };

        loop {
            tokio::select! {
                line_res = lines.next_line() => {
                    match line_res {
                        Ok(Some(line)) => {
                            if line.len() > MAX_MESSAGE_BYTES {
                                let resp = JsonRpcResponse::err(Value::Null, -32600, "message exceeds max_message_bytes", None);
                                if write_ndjson(&mut writer, &resp).await.is_err() {
                                    break;
                                }
                                continue;
                            }
                            if line.trim().is_empty() {
                                continue;
                            }
                            let resp = match serde_json::from_str::<JsonRpcRequest>(&line) {
                                Ok(req) => self.handle_request(role, req).await,
                                Err(e) => JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {e}"), None),
                            };
                            if write_ndjson(&mut writer, &resp).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
                notif = rx.recv() => {
                    if let Ok(n) = notif {
                        if write_ndjson(&mut writer, &n).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }
}

async fn write_ndjson<W, T>(writer: &mut W, payload: &T) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: Serialize,
{
    let mut bytes = serde_json::to_vec(payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

/// Binds a `0600` Unix Domain Socket on Unix platforms and serves NDJSON RPC traffic.
#[cfg(unix)]
pub async fn serve_unix_socket<S, M>(
    core: Arc<RpcCore<S, M>>,
    role: SocketRole,
    socket_path: &Path,
) -> Result<(), FerrunError>
where
    S: SandboxRunner + 'static,
    M: SnapshotManager + 'static,
{
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| FerrunError::Internal(format!("failed to create socket dir: {e}")))?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)
        .map_err(|e| FerrunError::Internal(format!("failed to bind unix socket: {e}")))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| FerrunError::Internal(format!("failed to chmod 0600 socket: {e}")))?;

    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| FerrunError::Internal(format!("unix accept error: {e}")))?;
        let core_clone = Arc::clone(&core);
        tokio::spawn(async move {
            let (reader, writer) = stream.into_split();
            core_clone.serve_stream(role, reader, writer).await;
        });
    }
}

/// Loopback TCP fallback for non-Unix hosts (e.g., Windows development).
#[cfg(not(unix))]
pub async fn serve_tcp_loopback<S, M>(
    core: Arc<RpcCore<S, M>>,
    role: SocketRole,
    addr: &str,
) -> Result<(), FerrunError>
where
    S: SandboxRunner + 'static,
    M: SnapshotManager + 'static,
{
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| FerrunError::Internal(format!("failed to bind tcp {addr}: {e}")))?;
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|e| FerrunError::Internal(format!("tcp accept error: {e}")))?;
        let core_clone = Arc::clone(&core);
        tokio::spawn(async move {
            let (reader, writer) = stream.into_split();
            core_clone.serve_stream(role, reader, writer).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use ferrun_core::{SandboxDiffResult, SandboxExecResult, SnapshotInfo, SnapshotSummary};

    struct MockSandbox;
    #[async_trait]
    impl SandboxRunner for MockSandbox {
        async fn exec(&self, _req: SandboxExecRequest) -> Result<SandboxExecResult, FerrunError> {
            Ok(SandboxExecResult {
                exit_code: 0,
                stdout: "ok\n".into(),
                stderr: String::new(),
                duration_ms: 12,
            })
        }
        async fn exec_diff(&self, _req: SandboxDiffRequest) -> Result<SandboxDiffResult, FerrunError> {
            Ok(SandboxDiffResult {
                outputs_match: true,
                stdout_hash: Some("sha256:00".into()),
                results: vec![],
            })
        }
    }

    struct MockSnapshot;
    #[async_trait]
    impl SnapshotManager for MockSnapshot {
        async fn create_snapshot(&self, task_id: &str, _msg: &str) -> Result<SnapshotInfo, FerrunError> {
            Ok(SnapshotInfo {
                snapshot_id: format!("snap-{task_id}"),
                diff_summary: Some("mock snapshot".into()),
            })
        }
        async fn list_snapshots(&self, _limit: usize) -> Result<Vec<SnapshotSummary>, FerrunError> {
            Ok(vec![SnapshotSummary {
                snapshot_id: "snap-mock".into(),
                task_id: "task-mock".into(),
                message: "mock snapshot".into(),
                created_at: "2026-01-01T00:00:00Z".into(),
                large_files_count: 0,
            }])
        }
        async fn diff_since(&self, _snapshot_id: &str) -> Result<String, FerrunError> {
            Ok("mock diff".into())
        }
        async fn rollback(&self, _snapshot_id: &str) -> Result<u64, FerrunError> {
            Ok(2)
        }
        async fn prune_snapshots(&self, _retention_days: u32, _max_keep: usize) -> Result<u64, FerrunError> {
            Ok(0)
        }
    }

    fn build_core() -> Arc<RpcCore<MockSandbox, MockSnapshot>> {
        let cfg = serde_yaml::from_str(include_str!("../../../config/policy.yaml")).unwrap();
        let engine = PolicyEngine::new(cfg);
        let audit = Arc::new(AuditLogger::in_memory().unwrap());
        Arc::new(RpcCore::new(
            engine,
            audit,
            Arc::new(MockSandbox),
            Arc::new(MockSnapshot),
            b"unit-test-secret".to_vec(),
        ))
    }

    #[tokio::test]
    async fn test_brain_socket_cannot_call_approval_submit() {
        let core = build_core();
        let resp = core
            .handle_request(
                SocketRole::Brain,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: json!(1),
                    method: "approval.submit".into(),
                    params: json!({"approval_id": "a1", "decision": "approve"}),
                },
            )
            .await;
        assert_eq!(resp.error.unwrap().code, -32007);
    }

    #[tokio::test]
    async fn test_consensus_divergence_and_selected_agent_approval() {
        let core = build_core();
        let mut ui_rx = core.subscribe_ui();

        let p1 = core
            .handle_request(
                SocketRole::Brain,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: json!(1),
                    method: "tool.propose".into(),
                    params: json!({
                        "task_id": "t-div",
                        "tool": "fs.delete",
                        "args": {"paths": ["~/ferrun-workspace/a.tmp"]},
                        "reason": "open model choice",
                        "consensus": {
                            "group_id": "g-div",
                            "agent_id": "open-1",
                            "model_id": "qwen2.5",
                            "model_family": "open_source",
                            "quorum_size": 2,
                            "blind_isolated": true
                        }
                    }),
                },
            )
            .await;
        assert_eq!(p1.result.unwrap()["status"], "waiting_consensus");

        let p2 = core
            .handle_request(
                SocketRole::Brain,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: json!(2),
                    method: "tool.propose".into(),
                    params: json!({
                        "task_id": "t-div",
                        "tool": "fs.delete",
                        "args": {"paths": ["~/ferrun-workspace/b.tmp"]},
                        "reason": "closed model choice",
                        "consensus": {
                            "group_id": "g-div",
                            "agent_id": "closed-1",
                            "model_id": "claude-sonnet",
                            "model_family": "closed_source",
                            "quorum_size": 2,
                            "blind_isolated": true
                        }
                    }),
                },
            )
            .await;
        let err = p2.error.expect("expected -32005 error");
        assert_eq!(err.code, -32005);
        let approval_id = err.data.unwrap()["approval_id"].as_str().unwrap().to_string();

        // Confirm ui.sock received approval.requested notification
        let mut saw_approval = false;
        while let Ok(notif) = ui_rx.try_recv() {
            if notif.method == "approval.requested" {
                saw_approval = true;
                assert_eq!(notif.params["consensus_status"], "diverged");
            }
        }
        assert!(saw_approval);

        // Human approves selecting open-1 on ui.sock
        let approve = core
            .handle_request(
                SocketRole::Ui,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: json!(3),
                    method: "approval.submit".into(),
                    params: json!({
                        "approval_id": approval_id,
                        "decision": "approve",
                        "selected_agent_id": "open-1"
                    }),
                },
            )
            .await;
        assert_eq!(approve.result.unwrap()["status"], "executed");
    }
}
