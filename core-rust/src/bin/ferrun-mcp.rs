//! Pure-Rust stdio Model Context Protocol (MCP) server for Ferrun v0.1 MVP.
//!
//! Exposes Ferrun's deterministic L0-L3 policy engine, pre-write Git-Shadow snapshots,
//! one-click rollback, and SQLite audit log directly to Cursor, Claude Code, and
//! Claude Desktop over stdio JSON-RPC 2.0 without any extra runtime dependencies.
//!
//! Environment variables:
//! - `FERRUN_POLICY_PATH`: path to `config/policy.yaml` (default: `config/policy.yaml`)
//! - `FERRUN_WORKSPACE_ROOT`: optional override for the allowed workspace root directory

use std::path::PathBuf;
use std::sync::Arc;

use ferrun_core::audit::AuditLogger;
use ferrun_core::policy::{PolicyConfig, PolicyEngine};
use ferrun_core::snapshot::git_shadow::{GitShadowConfig, GitShadowSnapshotManager};
use ferrun_core::{ConsensusStatus, FerrunError, RiskLevel, SnapshotManager};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{error, info};
use uuid::Uuid;

const SERVER_NAME: &str = "ferrun-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_MCP_PROTOCOL: &str = "2024-11-05";

struct McpServer {
    policy: PolicyEngine,
    snapshot: Arc<dyn SnapshotManager>,
    audit: Arc<AuditLogger>,
}

impl McpServer {
    fn new(
        policy: PolicyEngine,
        snapshot: Arc<dyn SnapshotManager>,
        audit: Arc<AuditLogger>,
    ) -> Self {
        Self {
            policy,
            snapshot,
            audit,
        }
    }

    async fn handle_line(&self, line: &str) -> Option<Value> {
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                }));
            }
        };

        let id = req.get("id").cloned();
        let method = match req.get("method").and_then(Value::as_str) {
            Some(m) => m,
            None => {
                return id.map(|req_id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32600, "message": "Invalid Request: missing method" }
                    })
                });
            }
        };

        // JSON-RPC notifications (no `id`) must not receive a response.
        let req_id = id?;
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => {
                let client_proto = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_MCP_PROTOCOL);
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": client_proto,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": SERVER_NAME,
                            "version": SERVER_VERSION
                        }
                    }
                }))
            }
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "tools": tool_definitions() }
            })),
            "tools/call" => {
                let tool_name = match params.get("name").and_then(Value::as_str) {
                    Some(n) => n,
                    None => {
                        return Some(json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": { "code": -32602, "message": "Missing tool name" }
                        }));
                    }
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                let call_result = match self.execute_mcp_tool(tool_name, &args).await {
                    Ok(payload) => {
                        let text = serde_json::to_string_pretty(&payload)
                            .unwrap_or_else(|_| payload.to_string());
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        })
                    }
                    Err(err) => {
                        let msg = format!("ERROR [{}]: {}", err.rpc_code(), err);
                        json!({
                            "content": [{ "type": "text", "text": msg }],
                            "isError": true
                        })
                    }
                };

                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": call_result
                }))
            }
            other => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            })),
        }
    }

    async fn execute_mcp_tool(&self, name: &str, args: &Value) -> Result<Value, FerrunError> {
        let task_id = format!("mcp-{}", Uuid::new_v4().simple());

        match name {
            "ferrun_list_dir" => {
                let raw = args
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or(&self.policy.config().runtime.workspace_root);
                let policy_args = json!({ "path": raw });
                self.policy.evaluate("fs.list", &policy_args)?;
                let safe_path = self.policy.resolve_safe_path(raw)?;
                let mut entries = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&safe_path) {
                    for entry in rd.flatten() {
                        entries.push(entry.file_name().to_string_lossy().to_string());
                    }
                }
                entries.sort();
                let _ = self.audit.record(
                    &task_id,
                    "fs.list",
                    RiskLevel::L0,
                    ConsensusStatus::NotRequired,
                    "executed",
                    None,
                    None,
                );
                Ok(json!({ "path": safe_path.to_string_lossy(), "entries": entries }))
            }
            "ferrun_read_file" => {
                let raw = require_str(args, "path")?;
                let policy_args = json!({ "path": raw });
                self.check_policy_and_audit_deny(&task_id, "fs.read", &policy_args)?;
                let safe_path = self.policy.resolve_safe_path(raw)?;
                let content = std::fs::read_to_string(&safe_path)
                    .map_err(|e| FerrunError::Internal(format!("fs.read failed: {e}")))?;
                let _ = self.audit.record(
                    &task_id,
                    "fs.read",
                    RiskLevel::L0,
                    ConsensusStatus::NotRequired,
                    "executed",
                    None,
                    None,
                );
                Ok(json!({ "path": safe_path.to_string_lossy(), "content": content }))
            }
            "ferrun_stat_file" => {
                let raw = require_str(args, "path")?;
                let policy_args = json!({ "path": raw });
                self.check_policy_and_audit_deny(&task_id, "fs.stat", &policy_args)?;
                let safe_path = self.policy.resolve_safe_path(raw)?;
                let meta = std::fs::metadata(&safe_path)
                    .map_err(|e| FerrunError::Internal(format!("fs.stat failed: {e}")))?;
                let _ = self.audit.record(
                    &task_id,
                    "fs.stat",
                    RiskLevel::L0,
                    ConsensusStatus::NotRequired,
                    "executed",
                    None,
                    None,
                );
                Ok(json!({
                    "path": safe_path.to_string_lossy(),
                    "is_dir": meta.is_dir(),
                    "len": meta.len()
                }))
            }
            "ferrun_write_file" => {
                let raw = require_str(args, "path")?;
                let content = require_str(args, "content")?;
                let policy_args = json!({ "path": raw, "content": content });
                self.check_policy_and_audit_deny(&task_id, "fs.write", &policy_args)?;
                let safe_path = self.policy.resolve_safe_path(raw)?;

                let snap_id = self.pre_write_snapshot(&task_id, "pre-fs.write").await?;
                if let Some(parent) = safe_path.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| FerrunError::Internal(format!("mkdir failed: {e}")))?;
                }
                std::fs::write(&safe_path, content)
                    .map_err(|e| FerrunError::Internal(format!("fs.write failed: {e}")))?;

                let _ = self.audit.record(
                    &task_id,
                    "fs.write",
                    RiskLevel::L1,
                    ConsensusStatus::NotRequired,
                    "executed",
                    snap_id.as_deref(),
                    None,
                );
                Ok(json!({
                    "path": safe_path.to_string_lossy(),
                    "bytes_written": content.len(),
                    "snapshot_id": snap_id
                }))
            }
            "ferrun_rename_file" => {
                let from = require_str(args, "from")?;
                let to = require_str(args, "to")?;
                let policy_args = json!({ "from": from, "to": to });
                self.check_policy_and_audit_deny(&task_id, "fs.rename", &policy_args)?;
                let from_safe = self.policy.resolve_safe_path(from)?;
                let to_safe = self.policy.resolve_safe_path(to)?;

                let snap_id = self.pre_write_snapshot(&task_id, "pre-fs.rename").await?;
                std::fs::rename(&from_safe, &to_safe)
                    .map_err(|e| FerrunError::Internal(format!("fs.rename failed: {e}")))?;

                let _ = self.audit.record(
                    &task_id,
                    "fs.rename",
                    RiskLevel::L1,
                    ConsensusStatus::NotRequired,
                    "executed",
                    snap_id.as_deref(),
                    None,
                );
                Ok(json!({
                    "from": from_safe.to_string_lossy(),
                    "to": to_safe.to_string_lossy(),
                    "snapshot_id": snap_id
                }))
            }
            "ferrun_mkdir" => {
                let raw = require_str(args, "path")?;
                let policy_args = json!({ "path": raw });
                self.check_policy_and_audit_deny(&task_id, "fs.mkdir", &policy_args)?;
                let safe_path = self.policy.resolve_safe_path(raw)?;

                let snap_id = self.pre_write_snapshot(&task_id, "pre-fs.mkdir").await?;
                std::fs::create_dir_all(&safe_path)
                    .map_err(|e| FerrunError::Internal(format!("fs.mkdir failed: {e}")))?;

                let _ = self.audit.record(
                    &task_id,
                    "fs.mkdir",
                    RiskLevel::L1,
                    ConsensusStatus::NotRequired,
                    "executed",
                    snap_id.as_deref(),
                    None,
                );
                Ok(json!({
                    "path": safe_path.to_string_lossy(),
                    "snapshot_id": snap_id
                }))
            }
            "ferrun_delete_file" => {
                let paths = args
                    .get("paths")
                    .and_then(Value::as_array)
                    .ok_or_else(|| FerrunError::PolicyDenied("missing 'paths' array".into()))?;
                let confirm = args
                    .get("confirm")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                let policy_args = json!({ "paths": paths });
                self.check_policy_and_audit_deny(&task_id, "fs.delete", &policy_args)?;

                let mut resolved_targets = Vec::new();
                for item in paths {
                    let raw = item
                        .as_str()
                        .ok_or_else(|| FerrunError::PolicyDenied("paths must be strings".into()))?;
                    resolved_targets.push(self.policy.resolve_safe_path(raw)?);
                }

                // L2 safety gate: require explicit confirm=true after showing targets to the user.
                if !confirm {
                    let preview: Vec<String> = resolved_targets
                        .iter()
                        .map(|p| p.to_string_lossy().to_string())
                        .collect();
                    let _ = self.audit.record(
                        &task_id,
                        "fs.delete",
                        RiskLevel::L2,
                        ConsensusStatus::NotRequired,
                        "awaiting_confirmation",
                        None,
                        Some("confirm=false preview only"),
                    );
                    return Ok(json!({
                        "status": "confirmation_required",
                        "risk_level": "L2",
                        "message": "Deletion paused by Ferrun L2 policy. Ask the user to confirm these exact targets, then call ferrun_delete_file again with confirm=true.",
                        "targets": preview
                    }));
                }

                let snap_id = self.pre_write_snapshot(&task_id, "pre-L2 fs.delete").await?;
                let mut deleted = Vec::new();
                for target in &resolved_targets {
                    if target.exists() {
                        std::fs::remove_file(target)
                            .map_err(|e| FerrunError::Internal(format!("fs.delete failed: {e}")))?;
                    }
                    deleted.push(target.to_string_lossy().to_string());
                }

                let _ = self.audit.record(
                    &task_id,
                    "fs.delete",
                    RiskLevel::L2,
                    ConsensusStatus::NotRequired,
                    "executed",
                    snap_id.as_deref(),
                    None,
                );
                Ok(json!({
                    "status": "deleted",
                    "deleted": deleted,
                    "snapshot_id": snap_id
                }))
            }
            "ferrun_list_snapshots" => {
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(20)
                    .min(100) as usize;
                let snapshots = self.snapshot.list_snapshots(limit).await?;
                Ok(json!({ "snapshots": snapshots }))
            }
            "ferrun_diff_snapshot" => {
                let snapshot_id = require_str(args, "snapshot_id")?;
                let diff = self.snapshot.diff_since(snapshot_id).await?;
                Ok(json!({ "snapshot_id": snapshot_id, "diff": diff }))
            }
            "ferrun_rollback_snapshot" => {
                let snapshot_id = require_str(args, "snapshot_id")?;
                let reason = args.get("reason").and_then(Value::as_str);
                let files_reverted = self.snapshot.rollback(snapshot_id).await?;
                let _ = self.audit.record(
                    &task_id,
                    "snapshot.rollback",
                    RiskLevel::L1,
                    ConsensusStatus::NotRequired,
                    "restored",
                    Some(snapshot_id),
                    reason,
                );
                Ok(json!({
                    "restored": true,
                    "snapshot_id": snapshot_id,
                    "files_reverted": files_reverted
                }))
            }
            "ferrun_audit_log" => {
                let filter_task = args.get("task_id").and_then(Value::as_str);
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(20)
                    .min(100) as usize;
                let entries = self.audit.list(filter_task, limit)?;
                Ok(json!({ "entries": entries }))
            }
            other => Err(FerrunError::PolicyDenied(format!(
                "unknown MCP tool '{other}'"
            ))),
        }
    }

    fn check_policy_and_audit_deny(
        &self,
        task_id: &str,
        tool: &str,
        args: &Value,
    ) -> Result<RiskLevel, FerrunError> {
        match self.policy.evaluate(tool, args) {
            Ok(risk) => Ok(risk),
            Err(err) => {
                let _ = self.audit.record(
                    task_id,
                    tool,
                    RiskLevel::L3,
                    ConsensusStatus::NotRequired,
                    "denied",
                    None,
                    Some(&err.to_string()),
                );
                Err(err)
            }
        }
    }

    async fn pre_write_snapshot(
        &self,
        task_id: &str,
        label: &str,
    ) -> Result<Option<String>, FerrunError> {
        if !self.policy.config().snapshot.require_before_l1_and_l2 {
            return Ok(None);
        }
        match self.snapshot.create_snapshot(task_id, label).await {
            Ok(info) => Ok(Some(info.snapshot_id)),
            Err(err) => {
                let _ = self.audit.record(
                    task_id,
                    label,
                    RiskLevel::L1,
                    ConsensusStatus::NotRequired,
                    "snapshot_failed",
                    None,
                    Some(&err.to_string()),
                );
                Err(err)
            }
        }
    }
}

fn require_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, FerrunError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| FerrunError::PolicyDenied(format!("missing required string '{key}'")))
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "ferrun_list_dir",
            "description": "List files and subdirectories inside the Ferrun-protected workspace (L0 read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Optional directory path inside workspace (defaults to workspace_root)." }
                }
            }
        },
        {
            "name": "ferrun_read_file",
            "description": "Read a UTF-8 file inside the workspace. Blocks L3 sensitive paths (.env, ~/.ssh, symlinks escaping workspace).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to file inside workspace." }
                },
                "required": ["path"]
            }
        },
        {
            "name": "ferrun_stat_file",
            "description": "Inspect file or directory metadata inside the workspace (L0 read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path inside workspace." }
                },
                "required": ["path"]
            }
        },
        {
            "name": "ferrun_write_file",
            "description": "Write UTF-8 content to a file inside the workspace (L1). Automatically creates a pre-write Git-Shadow snapshot and returns snapshot_id for one-click rollback.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Destination file path inside workspace." },
                    "content": { "type": "string", "description": "UTF-8 file content to write." }
                },
                "required": ["path", "content"]
            }
        },
        {
            "name": "ferrun_rename_file",
            "description": "Rename or move a file within the workspace (L1). Automatically creates a pre-write Git-Shadow snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from": { "type": "string", "description": "Source path inside workspace." },
                    "to": { "type": "string", "description": "Destination path inside workspace." }
                },
                "required": ["from", "to"]
            }
        },
        {
            "name": "ferrun_mkdir",
            "description": "Create a directory inside the workspace (L1) with an automatic pre-write snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Directory path to create inside workspace." }
                },
                "required": ["path"]
            }
        },
        {
            "name": "ferrun_delete_file",
            "description": "Delete files inside the workspace (L2 high-risk). Call with confirm=false first to preview targets and get explicit user approval, then call with confirm=true to take a pre-write snapshot and delete.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "List of file paths inside workspace to delete."
                    },
                    "confirm": {
                        "type": "boolean",
                        "description": "Set true ONLY after the user explicitly approves deleting the listed paths."
                    }
                },
                "required": ["paths"]
            }
        },
        {
            "name": "ferrun_list_snapshots",
            "description": "List recent Git-Shadow pre-write snapshots (newest first) with snapshot_id, timestamp, message, and large file count.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "description": "Maximum snapshots to return (default 20, max 100)." }
                }
            }
        },
        {
            "name": "ferrun_diff_snapshot",
            "description": "Show git diff --stat between a prior snapshot_id and the current workspace state.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot_id": { "type": "string", "description": "Snapshot commit hash from ferrun_list_snapshots or write response." }
                },
                "required": ["snapshot_id"]
            }
        },
        {
            "name": "ferrun_rollback_snapshot",
            "description": "Restore the workspace (including backed-up large files) byte-for-byte to a prior snapshot_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot_id": { "type": "string", "description": "Target snapshot_id to restore." },
                    "reason": { "type": "string", "description": "Optional reason recorded in SQLite audit log." }
                },
                "required": ["snapshot_id"]
            }
        },
        {
            "name": "ferrun_audit_log",
            "description": "Query recent Ferrun SQLite audit log entries.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "task_id": { "type": "string", "description": "Optional task_id filter." },
                    "limit": { "type": "integer", "description": "Maximum entries to return (default 20, max 100)." }
                }
            }
        }
    ])
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // MCP uses stdout strictly for JSON-RPC frames; all logs go to stderr.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let policy_path = std::env::var("FERRUN_POLICY_PATH")
        .unwrap_or_else(|_| "config/policy.yaml".to_string());
    let mut config = PolicyConfig::from_file(&policy_path)?;

    if let Ok(ws_override) = std::env::var("FERRUN_WORKSPACE_ROOT") {
        if !ws_override.trim().is_empty() {
            let trimmed = ws_override.trim_end_matches(['/', '\\']).to_string();
            config.runtime.workspace_root = trimmed.clone();
            config.policy.allow_paths = vec![format!("{trimmed}/**")];
        }
    }

    let engine = PolicyEngine::new(config.clone());
    let audit_path = engine.expand_tilde(&config.runtime.audit_db_path);
    let audit = Arc::new(AuditLogger::open(&audit_path)?);
    let workspace_root = engine.workspace_root();

    let snapshot = Arc::new(GitShadowSnapshotManager::new(GitShadowConfig {
        workspace_root: PathBuf::from(&workspace_root),
        git_shadow_dir: PathBuf::from(engine.expand_tilde(&config.snapshot.git_shadow_dir)),
        large_file_backup_dir: PathBuf::from(
            engine.expand_tilde(&config.snapshot.large_file_backup_dir),
        ),
        max_tracked_file_bytes: config.snapshot.max_tracked_file_mb * 1024 * 1024,
        retention_days: config.snapshot.retention_days,
    })?);

    info!("ferrun-mcp ready for workspace {}", workspace_root);
    let server = McpServer::new(engine, snapshot, audit);

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(resp) = server.handle_line(&line).await {
            let mut serialized = serde_json::to_string(&resp)?;
            serialized.push('\n');
            if let Err(e) = stdout.write_all(serialized.as_bytes()).await {
                error!("stdout write error: {e}");
                break;
            }
            let _ = stdout.flush().await;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_server(tmp: &TempDir) -> (PathBuf, McpServer) {
        let workspace = tmp.path().join("ws");
        let shadow = tmp.path().join("shadow.git");
        let backup = tmp.path().join("large_files");
        std::fs::create_dir_all(&workspace).unwrap();

        let mut cfg: PolicyConfig =
            serde_yaml::from_str(include_str!("../../../config/policy.yaml")).unwrap();
        let ws_str = workspace.to_string_lossy().to_string();
        cfg.runtime.workspace_root = ws_str.clone();
        cfg.policy.allow_paths = vec![format!("{}/**", ws_str.trim_end_matches(['/', '\\']))];

        let engine = PolicyEngine::new(cfg.clone());
        let audit = Arc::new(AuditLogger::in_memory().unwrap());
        let snapshot = Arc::new(
            GitShadowSnapshotManager::new(GitShadowConfig {
                workspace_root: workspace.clone(),
                git_shadow_dir: shadow,
                large_file_backup_dir: backup,
                max_tracked_file_bytes: 20 * 1024 * 1024,
                retention_days: 7,
            })
            .unwrap(),
        );
        (workspace, McpServer::new(engine, snapshot, audit))
    }

    #[tokio::test]
    async fn test_mcp_initialize_and_tools_list() {
        let tmp = TempDir::new().unwrap();
        let (_ws, srv) = test_server(&tmp);

        let init = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#)
            .await
            .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "ferrun-mcp");

        // Notifications must return None
        assert!(srv
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await
            .is_none());

        let list = srv
            .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .await
            .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 11);
    }

    #[tokio::test]
    async fn test_mcp_write_snapshot_rollback_delete_and_l3_block() {
        let tmp = TempDir::new().unwrap();
        let (ws, srv) = test_server(&tmp);
        let note = ws.join("note.txt");
        std::fs::write(&note, "v1").unwrap();

        // 1. L1 write automatically snapshots v1 before writing v2
        let write_req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "ferrun_write_file",
                "arguments": { "path": note.to_string_lossy(), "content": "v2" }
            }
        });
        let write_resp = srv.handle_line(&write_req.to_string()).await.unwrap();
        assert_eq!(write_resp["result"]["isError"], false);
        let write_body: Value =
            serde_json::from_str(write_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        let snap_id = write_body["snapshot_id"].as_str().unwrap().to_string();
        assert_eq!(std::fs::read_to_string(&note).unwrap(), "v2");

        // 2. Rollback restores v1
        let rb_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "ferrun_rollback_snapshot",
                "arguments": { "snapshot_id": snap_id }
            }
        });
        let rb_resp = srv.handle_line(&rb_req.to_string()).await.unwrap();
        assert_eq!(rb_resp["result"]["isError"], false);
        assert_eq!(std::fs::read_to_string(&note).unwrap(), "v1");

        // 3. L2 delete without confirm=true pauses without deleting
        let del_preview = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "ferrun_delete_file",
                "arguments": { "paths": [note.to_string_lossy()] }
            }
        });
        let del_resp = srv.handle_line(&del_preview.to_string()).await.unwrap();
        assert_eq!(del_resp["result"]["isError"], false);
        assert!(note.exists(), "L2 delete without confirm=true must not delete file");

        // 4. L3 .env read is hard-blocked
        let env_file = ws.join(".env");
        std::fs::write(&env_file, "SECRET=123").unwrap();
        let deny_req = json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "ferrun_read_file",
                "arguments": { "path": env_file.to_string_lossy() }
            }
        });
        let deny_resp = srv.handle_line(&deny_req.to_string()).await.unwrap();
        assert_eq!(deny_resp["result"]["isError"], true);
        assert!(deny_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("-32001"));
    }
}
