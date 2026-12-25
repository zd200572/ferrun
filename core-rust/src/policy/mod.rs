//! Deterministic L0–L3 policy engine and one-shot capability token store.

pub mod consensus;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::{FerrunError, ModelFamily, RiskLevel};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyConfig {
    pub schema_version: String,
    pub runtime: RuntimeConfig,
    pub policy: PolicyRules,
    pub capability_token: CapabilityTokenConfig,
    pub consensus: ConsensusConfig,
    pub sandbox: SandboxConfig,
    pub snapshot: SnapshotConfig,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct RuntimeConfig {
    pub app_name: String,
    pub workspace_root: String,
    pub brain_socket: String,
    pub ui_socket: String,
    pub socket_mode: String,
    pub audit_db_path: String,
    pub max_task_steps: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyRules {
    pub default_action: String,
    pub deny_paths: Vec<String>,
    pub allow_paths: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub tools: ToolRiskMap,
    pub limits: PolicyLimits,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolRiskMap {
    #[serde(rename = "L0_readonly")]
    pub l0_readonly: Vec<String>,
    #[serde(rename = "L1_reversible_write")]
    pub l1_reversible_write: Vec<String>,
    #[serde(rename = "L2_high_risk_approval")]
    pub l2_high_risk_approval: Vec<String>,
    #[serde(rename = "L3_hard_deny")]
    pub l3_hard_deny: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyLimits {
    pub max_delete_files_per_task: usize,
    pub max_write_bytes_per_file: usize,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct CapabilityTokenConfig {
    pub ttl_seconds: u64,
    pub single_use: bool,
    pub bind_params_sha256: bool,
    pub hmac_algorithm: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConsensusConfig {
    pub enabled: bool,
    pub trigger_on_risk_levels: Vec<RiskLevel>,
    pub allow_manual_verify_flag: bool,
    pub quorum_size: u8,
    pub max_agents: u8,
    pub timeout_seconds: u64,
    pub require_heterogeneous_families: bool,
    pub required_families: Vec<ModelFamily>,
    pub blind_isolation: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct SandboxConfig {
    pub backend: String,
    pub default_image: String,
    pub network_mode: String,
    pub read_only_rootfs: bool,
    pub drop_all_capabilities: bool,
    pub no_new_privileges: bool,
    pub user: String,
    pub tmpfs_mount: String,
    pub resources: SandboxResources,
    pub auto_remove_container: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SandboxResources {
    pub cpus: f64,
    pub memory_mb: i64,
    pub pids_limit: i64,
    pub timeout_seconds: u64,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct SnapshotConfig {
    pub backend: String,
    pub git_shadow_dir: String,
    #[serde(rename = "require_before_L1_and_L2")]
    pub require_before_l1_and_l2: bool,
    pub abort_write_on_snapshot_error: bool,
    pub max_tracked_file_mb: u64,
    pub large_file_backup_dir: String,
    pub retention_days: u32,
}

impl PolicyConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, FerrunError> {
        let raw = std::fs::read_to_string(path.as_ref())
            .map_err(|e| FerrunError::Internal(format!("failed to read policy.yaml: {e}")))?;
        serde_yaml::from_str(&raw)
            .map_err(|e| FerrunError::Internal(format!("failed to parse policy.yaml: {e}")))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolDescriptor {
    pub name: String,
    pub risk_level: RiskLevel,
    pub description: String,
}

/// Deterministic policy engine enforcing L0–L3 rules, path boundaries, and limits.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    config: PolicyConfig,
    home_dir: String,
}

impl PolicyEngine {
    pub fn new(config: PolicyConfig) -> Self {
        let home_dir = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| "/root".to_string());
        Self { config, home_dir }
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn expand_tilde(&self, input: &str) -> String {
        let base = self.home_dir.trim_end_matches(['/', '\\']);
        if let Some(rest) = input
            .strip_prefix("~/")
            .or_else(|| input.strip_prefix("~\\"))
        {
            format!("{base}/{rest}")
        } else if input == "~" {
            base.to_string()
        } else {
            input.to_string()
        }
    }

    pub fn workspace_root(&self) -> String {
        let expanded = self.expand_tilde(&self.config.runtime.workspace_root);
        canonicalize_best_effort(Path::new(&expanded))
            .to_string_lossy()
            .to_string()
    }

    /// Resolves, canonicalizes, and validates a workspace path against L3 `deny_paths`
    /// and `allow_paths` (blocking `..` traversal, symlink escapes, and case/slash tricks).
    pub fn resolve_safe_path(&self, raw_path: &str) -> Result<PathBuf, FerrunError> {
        if raw_path.trim().is_empty() {
            return Err(FerrunError::PolicyDenied("empty path is not allowed".into()));
        }
        if has_parent_dir_component(raw_path) {
            return Err(FerrunError::PolicyDenied(format!(
                "path '{raw_path}' contains parent directory traversal ('..')"
            )));
        }

        let expanded = self.expand_tilde(raw_path);
        let raw_pb = PathBuf::from(&expanded);

        // Reject dangling symlinks up front so they cannot be used to confuse path checks.
        if let Ok(meta) = std::fs::symlink_metadata(&raw_pb) {
            if meta.file_type().is_symlink() && std::fs::canonicalize(&raw_pb).is_err() {
                return Err(FerrunError::PolicyDenied(format!(
                    "path '{raw_path}' is a dangling symlink"
                )));
            }
        }

        let resolved = canonicalize_best_effort(&raw_pb);
        let resolved_str = normalize_path(&resolved.to_string_lossy());

        if self.is_denied_path(&resolved_str, raw_path) {
            return Err(FerrunError::PolicyDenied(format!(
                "path '{raw_path}' matches L3 hard-deny rule"
            )));
        }
        if !self.is_allowed_path(&resolved_str) {
            return Err(FerrunError::PolicyDenied(format!(
                "path '{raw_path}' is outside allowed workspace boundaries"
            )));
        }

        Ok(resolved)
    }

    pub fn list_tools(&self) -> Vec<ToolDescriptor> {
        let mut out = Vec::new();
        for name in &self.config.policy.tools.l0_readonly {
            out.push(ToolDescriptor {
                name: name.clone(),
                risk_level: RiskLevel::L0,
                description: "Read-only workspace or sandbox inspection tool".to_string(),
            });
        }
        for name in &self.config.policy.tools.l1_reversible_write {
            out.push(ToolDescriptor {
                name: name.clone(),
                risk_level: RiskLevel::L1,
                description: "Reversible write operation protected by pre-write snapshot"
                    .to_string(),
            });
        }
        for name in &self.config.policy.tools.l2_high_risk_approval {
            out.push(ToolDescriptor {
                name: name.clone(),
                risk_level: RiskLevel::L2,
                description: "High-risk operation requiring consensus and human approval"
                    .to_string(),
            });
        }
        out
    }

    /// Evaluates a proposed tool call and returns its deterministic `RiskLevel`
    /// or `FerrunError::PolicyDenied` (`-32001`).
    pub fn evaluate(&self, tool: &str, args: &Value) -> Result<RiskLevel, FerrunError> {
        let tools = &self.config.policy.tools;

        if tools.l3_hard_deny.iter().any(|t| t == tool) {
            return Err(FerrunError::PolicyDenied(format!(
                "tool '{tool}' is hard-denied by L3 policy"
            )));
        }

        let risk_level = if tools.l0_readonly.iter().any(|t| t == tool) {
            RiskLevel::L0
        } else if tools.l1_reversible_write.iter().any(|t| t == tool) {
            RiskLevel::L1
        } else if tools.l2_high_risk_approval.iter().any(|t| t == tool) {
            RiskLevel::L2
        } else {
            return Err(FerrunError::PolicyDenied(format!(
                "unknown tool '{tool}' rejected by default_action={}",
                self.config.policy.default_action
            )));
        };

        // Check all path-like arguments against deny_paths and allow_paths.
        let paths = extract_paths(args);
        if tool.starts_with("fs.") && paths.is_empty() && tool != "fs.list" {
            return Err(FerrunError::PolicyDenied(format!(
                "tool '{tool}' requires at least one validated path argument"
            )));
        }
        for raw_path in &paths {
            if tool.starts_with("fs.") {
                let _ = self.resolve_safe_path(raw_path)?;
            } else {
                if has_parent_dir_component(raw_path) {
                    return Err(FerrunError::PolicyDenied(format!(
                        "path '{raw_path}' contains parent directory traversal ('..')"
                    )));
                }
                let expanded = self.expand_tilde(raw_path);
                let resolved = canonicalize_best_effort(Path::new(&expanded));
                let resolved_str = normalize_path(&resolved.to_string_lossy());
                if self.is_denied_path(&resolved_str, raw_path) {
                    return Err(FerrunError::PolicyDenied(format!(
                        "path '{raw_path}' matches L3 hard-deny rule"
                    )));
                }
            }
        }

        // Check outbound domain allowlist for network requests.
        if tool == "net.http_request" {
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| FerrunError::PolicyDenied("missing 'url' parameter".to_string()))?;
            let domain = extract_domain(url).ok_or_else(|| {
                FerrunError::PolicyDenied(format!("invalid url '{url}'"))
            })?;
            if !self
                .config
                .policy
                .allowed_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&domain))
            {
                return Err(FerrunError::PolicyDenied(format!(
                    "domain '{domain}' is not in allowed_domains"
                )));
            }
        }

        // Enforce file deletion and write size limits.
        if tool == "fs.delete" {
            if let Some(arr) = args.get("paths").and_then(Value::as_array) {
                if arr.len() > self.config.policy.limits.max_delete_files_per_task {
                    return Err(FerrunError::PolicyDenied(format!(
                        "delete count {} exceeds max_delete_files_per_task ({})",
                        arr.len(),
                        self.config.policy.limits.max_delete_files_per_task
                    )));
                }
            }
        }
        if tool == "fs.write" {
            if let Some(content) = args.get("content").and_then(Value::as_str) {
                if content.len() > self.config.policy.limits.max_write_bytes_per_file {
                    return Err(FerrunError::PolicyDenied(format!(
                        "write size {} exceeds max_write_bytes_per_file ({})",
                        content.len(),
                        self.config.policy.limits.max_write_bytes_per_file
                    )));
                }
            }
        }

        Ok(risk_level)
    }

    pub fn requires_consensus(&self, risk: RiskLevel, force_verify: bool) -> bool {
        if !self.config.consensus.enabled {
            return false;
        }
        if self.config.consensus.trigger_on_risk_levels.contains(&risk) {
            return true;
        }
        force_verify && self.config.consensus.allow_manual_verify_flag
    }

    fn expand_pattern(&self, pat: &str) -> String {
        let expanded = self.expand_tilde(pat);
        if let Some(prefix) = expanded.strip_suffix("/**") {
            let canon = canonicalize_best_effort(Path::new(prefix));
            format!("{}/**", normalize_path(&canon.to_string_lossy()))
        } else if expanded.starts_with("**/") {
            normalize_path(&expanded)
        } else {
            let canon = canonicalize_best_effort(Path::new(&expanded));
            normalize_path(&canon.to_string_lossy())
        }
    }

    fn is_denied_path(&self, resolved: &str, raw: &str) -> bool {
        if has_parent_dir_component(raw) || has_parent_dir_component(resolved) {
            return true;
        }
        for pat in &self.config.policy.deny_paths {
            let expanded_pat = self.expand_pattern(pat);
            // Case-insensitive deny checks prevent .ENV / Policy.yaml bypasses across OSes.
            if glob_match_opts(&expanded_pat, resolved, true)
                || glob_match_opts(pat, raw, true)
            {
                return true;
            }
        }
        false
    }

    fn is_allowed_path(&self, resolved: &str) -> bool {
        let case_insensitive = cfg!(any(windows, target_os = "macos"));
        for pat in &self.config.policy.allow_paths {
            let expanded_pat = self.expand_pattern(pat);
            if glob_match_opts(&expanded_pat, resolved, case_insensitive) {
                return true;
            }
        }
        false
    }
}

/// Computes deterministic `sha256:<64-hex>` of canonicalized tool + args JSON.
pub fn compute_params_hash(tool: &str, args: &Value) -> String {
    let canonical = canonicalize_json(&serde_json::json!({
        "tool": tool,
        "args": args,
    }));
    let serialized = serde_json::to_string(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = serde_json::Map::new();
            for k in keys {
                sorted.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn extract_paths(args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(obj) = args.as_object() {
        for key in ["path", "src", "dst", "from", "to", "target", "dir", "file"] {
            if let Some(s) = obj.get(key).and_then(Value::as_str) {
                out.push(s.to_string());
            }
        }
        if let Some(arr) = obj.get("paths").and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push(s.to_string());
                }
            }
        }
        if let Some(arr) = obj.get("files").and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.get("path").and_then(Value::as_str) {
                    out.push(s.to_string());
                }
            }
        }
    }
    out
}

fn extract_domain(url: &str) -> Option<String> {
    let stripped = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = stripped.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = authority.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn has_parent_dir_component(raw: &str) -> bool {
    let norm = raw.replace('\\', "/");
    Path::new(&norm)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path
    }
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return strip_verbatim_prefix(canon);
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut resolved = strip_verbatim_prefix(canon_parent);
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            return resolved;
        }
        cur = parent;
    }
    strip_verbatim_prefix(path.to_path_buf())
}

fn normalize_path(path: &str) -> String {
    let mut s = path.replace('\\', "/");
    while s.contains("//") {
        s = s.replace("//", "/");
    }
    if s.len() > 1 {
        s = s.trim_end_matches('/').to_string();
    }
    s
}

/// Segment-aware glob matcher supporting `**`, `*`, and `?`.
#[allow(dead_code)]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_opts(pattern, text, false)
}

fn glob_match_opts(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let p_norm = if case_insensitive {
        normalize_path(pattern).to_ascii_lowercase()
    } else {
        normalize_path(pattern)
    };
    let t_norm = if case_insensitive {
        normalize_path(text).to_ascii_lowercase()
    } else {
        normalize_path(text)
    };
    let p_segs: Vec<&str> = p_norm.split('/').collect();
    let t_segs: Vec<&str> = t_norm.split('/').collect();
    match_segments(&p_segs, &t_segs)
}

fn match_segments(p_segs: &[&str], t_segs: &[&str]) -> bool {
    match (p_segs.first(), t_segs.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            match_segments(&p_segs[1..], t_segs)
                || (!t_segs.is_empty() && match_segments(p_segs, &t_segs[1..]))
        }
        (Some(p), Some(t)) => {
            match_wildcard(p, t) && match_segments(&p_segs[1..], &t_segs[1..])
        }
        _ => false,
    }
}

fn match_wildcard(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone)]
pub struct CapabilityToken {
    pub token_id: String,
    pub approval_id: String,
    pub tool: String,
    pub params_hash: String,
    pub signature: String,
    pub issued_at: Instant,
    pub ttl: Duration,
    pub consumed: bool,
}

/// Manages HMAC-SHA256 signed, single-use, 30s TTL capability tokens.
pub struct CapabilityTokenStore {
    secret: Vec<u8>,
    ttl: Duration,
    single_use: bool,
    tokens: HashMap<String, CapabilityToken>,
}

impl CapabilityTokenStore {
    pub fn new(secret: Vec<u8>, config: &CapabilityTokenConfig) -> Self {
        Self {
            secret,
            ttl: Duration::from_secs(config.ttl_seconds),
            single_use: config.single_use,
            tokens: HashMap::new(),
        }
    }

    pub fn issue(&mut self, approval_id: &str, tool: &str, args: &Value) -> CapabilityToken {
        // Reclaim expired or already-consumed tokens to avoid unbounded memory growth.
        self.tokens
            .retain(|_, t| t.issued_at.elapsed() <= t.ttl && !t.consumed);

        let params_hash = compute_params_hash(tool, args);
        let token_id = format!("tok-{}", uuid::Uuid::new_v4());
        let signature = self.sign(&token_id, approval_id, &params_hash);
        let tok = CapabilityToken {
            token_id: token_id.clone(),
            approval_id: approval_id.to_string(),
            tool: tool.to_string(),
            params_hash,
            signature,
            issued_at: Instant::now(),
            ttl: self.ttl,
            consumed: false,
        };
        self.tokens.insert(approval_id.to_string(), tok.clone());
        tok
    }

    /// Validates HMAC signature, TTL expiry, single-use status, and params SHA-256 hash.
    pub fn verify_and_consume(
        &mut self,
        approval_id: &str,
        tool: &str,
        args: &Value,
    ) -> Result<String, FerrunError> {
        let tok = self.tokens.get_mut(approval_id).ok_or_else(|| {
            FerrunError::TokenInvalid(format!("unknown capability token for '{approval_id}'"))
        })?;

        if self.single_use && tok.consumed {
            return Err(FerrunError::TokenInvalid(
                "capability token has already been consumed".to_string(),
            ));
        }

        if tok.issued_at.elapsed() > tok.ttl {
            return Err(FerrunError::TokenInvalid(
                "capability token has expired".to_string(),
            ));
        }

        let actual_hash = compute_params_hash(tool, args);
        if tok.params_hash != actual_hash || tok.tool != tool {
            return Err(FerrunError::TokenInvalid(
                "params SHA-256 hash mismatch: parameters were tampered after approval".to_string(),
            ));
        }

        let sig_bytes = hex::decode(&tok.signature).map_err(|_| {
            FerrunError::TokenInvalid("malformed HMAC signature encoding".to_string())
        })?;
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts any key size");
        mac.update(tok.token_id.as_bytes());
        mac.update(b":");
        mac.update(tok.approval_id.as_bytes());
        mac.update(b":");
        mac.update(tok.params_hash.as_bytes());
        if mac.verify_slice(&sig_bytes).is_err() {
            return Err(FerrunError::TokenInvalid(
                "HMAC signature verification failed".to_string(),
            ));
        }

        tok.consumed = true;
        Ok(tok.params_hash.clone())
    }

    fn sign(&self, token_id: &str, approval_id: &str, params_hash: &str) -> String {
        compute_hmac(&self.secret, token_id, approval_id, params_hash)
    }

    #[cfg(test)]
    pub fn expire_for_test(&mut self, approval_id: &str) {
        if let Some(tok) = self.tokens.get_mut(approval_id) {
            tok.ttl = Duration::from_secs(0);
        }
    }
}

fn compute_hmac(secret: &[u8], token_id: &str, approval_id: &str, params_hash: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(token_id.as_bytes());
    mac.update(b":");
    mac.update(approval_id.as_bytes());
    mac.update(b":");
    mac.update(params_hash.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_policy() -> PolicyConfig {
        let yaml = include_str!("../../../config/policy.yaml");
        serde_yaml::from_str(yaml).expect("valid policy.yaml")
    }

    #[test]
    fn test_l3_deny_paths_and_tools() {
        let engine = PolicyEngine::new(sample_policy());
        let err = engine
            .evaluate("fs.read", &json!({"path": "~/.ssh/id_rsa"}))
            .unwrap_err();
        assert_eq!(err.rpc_code(), -32001);

        let err2 = engine
            .evaluate("sys.shell_host", &json!({"cmd": "ls"}))
            .unwrap_err();
        assert_eq!(err2.rpc_code(), -32001);
    }

    #[test]
    fn test_workspace_boundary_and_levels() {
        let engine = PolicyEngine::new(sample_policy());
        let l0 = engine
            .evaluate("fs.list", &json!({"path": "~/ferrun-workspace/docs"}))
            .unwrap();
        assert_eq!(l0, RiskLevel::L0);

        let l1 = engine
            .evaluate("fs.rename", &json!({"from": "~/ferrun-workspace/a.txt", "to": "~/ferrun-workspace/b.txt"}))
            .unwrap();
        assert_eq!(l1, RiskLevel::L1);

        let l2 = engine
            .evaluate("fs.delete", &json!({"paths": ["~/ferrun-workspace/old.log"]}))
            .unwrap();
        assert_eq!(l2, RiskLevel::L2);

        let out_of_scope = engine
            .evaluate("fs.read", &json!({"path": "/tmp/outside.txt"}))
            .unwrap_err();
        assert_eq!(out_of_scope.rpc_code(), -32001);
    }

    #[test]
    fn test_case_slash_double_dot_and_glob_hardening() {
        let engine = PolicyEngine::new(sample_policy());

        // Case-insensitive & trailing-slash bypass attempts on .env must be blocked.
        assert_eq!(
            engine
                .evaluate("fs.read", &json!({"path": "~/ferrun-workspace/.ENV"}))
                .unwrap_err()
                .rpc_code(),
            -32001
        );
        assert_eq!(
            engine
                .evaluate("fs.read", &json!({"path": "~/ferrun-workspace/.env/"}))
                .unwrap_err()
                .rpc_code(),
            -32001
        );

        // Parent traversal must be blocked, while legitimate filenames containing ".." pass.
        assert_eq!(
            engine
                .evaluate("fs.read", &json!({"path": "~/ferrun-workspace/../.ssh/id_rsa"}))
                .unwrap_err()
                .rpc_code(),
            -32001
        );
        assert_eq!(
            engine
                .evaluate("fs.read", &json!({"path": "~/ferrun-workspace/v1..v2.txt"}))
                .unwrap(),
            RiskLevel::L0
        );

        // Missing path on non-list fs tools must be rejected.
        assert_eq!(
            engine.evaluate("fs.read", &json!({})).unwrap_err().rpc_code(),
            -32001
        );

        // Wildcard glob checks
        assert!(glob_match("**/*.key", "/a/b/server.key"));
        assert!(!glob_match("/ws/**", "/ws-evil/file.txt"));
    }

    #[test]
    fn test_capability_token_tamper_reuse_and_expiry() {
        let cfg = sample_policy().capability_token;
        let mut store = CapabilityTokenStore::new(b"test-secret-key".to_vec(), &cfg);
        let args = json!({"paths": ["~/ferrun-workspace/a.txt"]});
        store.issue("appr-1", "fs.delete", &args);

        // Tampered args must fail with -32002
        let tampered = json!({"paths": ["~/ferrun-workspace/b.txt"]});
        let err = store
            .verify_and_consume("appr-1", "fs.delete", &tampered)
            .unwrap_err();
        assert_eq!(err.rpc_code(), -32002);

        // Valid consumption succeeds once
        assert!(store.verify_and_consume("appr-1", "fs.delete", &args).is_ok());

        // Second use must fail with -32002
        let reuse = store
            .verify_and_consume("appr-1", "fs.delete", &args)
            .unwrap_err();
        assert_eq!(reuse.rpc_code(), -32002);

        // Expired token fails with -32002
        store.issue("appr-2", "fs.delete", &args);
        store.expire_for_test("appr-2");
        std::thread::sleep(Duration::from_millis(5));
        let exp = store
            .verify_and_consume("appr-2", "fs.delete", &args)
            .unwrap_err();
        assert_eq!(exp.rpc_code(), -32002);
    }
}
