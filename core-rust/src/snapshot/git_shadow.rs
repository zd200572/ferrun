//! Git-Shadow pre-write snapshot and one-click rollback engine.
//!
//! Uses a separate `--git-dir` pointing at the workspace via `--work-tree` so the
//! user's workspace `.git` directory is never created or polluted. Files larger
//! than `max_tracked_file_mb` (default 20 MB) are stored in a content-addressed
//! SHA-256 blob pool (`large_file_backup_dir/blobs/<sha256>`) and referenced by
//! per-snapshot JSON manifests so rollback restores them byte-for-byte.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use crate::{FerrunError, SnapshotInfo, SnapshotManager, SnapshotSummary};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct GitShadowConfig {
    pub workspace_root: PathBuf,
    pub git_shadow_dir: PathBuf,
    pub large_file_backup_dir: PathBuf,
    pub max_tracked_file_bytes: u64,
    pub retention_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LargeFileEntry {
    rel_path: String,
    sha256: String,
    size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotManifest {
    snapshot_id: String,
    task_id: String,
    message: String,
    created_at: String,
    large_files: Vec<LargeFileEntry>,
}

pub struct GitShadowSnapshotManager {
    config: GitShadowConfig,
    op_lock: Mutex<()>,
}

impl GitShadowSnapshotManager {
    pub fn new(config: GitShadowConfig) -> Result<Self, FerrunError> {
        std::fs::create_dir_all(&config.workspace_root).map_err(|e| {
            FerrunError::SnapshotFailed(format!("failed to ensure workspace_root: {e}"))
        })?;
        std::fs::create_dir_all(config.large_file_backup_dir.join("blobs")).map_err(|e| {
            FerrunError::SnapshotFailed(format!("failed to ensure large_file_backup_dir: {e}"))
        })?;

        let mgr = Self {
            config,
            op_lock: Mutex::new(()),
        };
        mgr.ensure_shadow_repo()?;
        std::fs::create_dir_all(mgr.manifests_dir()).map_err(|e| {
            FerrunError::SnapshotFailed(format!("failed to ensure manifests_dir: {e}"))
        })?;
        Ok(mgr)
    }

    fn manifests_dir(&self) -> PathBuf {
        self.config.git_shadow_dir.join("ferrun-manifests")
    }

    fn blobs_dir(&self) -> PathBuf {
        self.config.large_file_backup_dir.join("blobs")
    }

    fn manifest_path(&self, commit_hash: &str) -> PathBuf {
        self.manifests_dir().join(format!("{commit_hash}.json"))
    }

    fn ensure_shadow_repo(&self) -> Result<(), FerrunError> {
        if !self.config.git_shadow_dir.join("HEAD").exists() {
            std::fs::create_dir_all(&self.config.git_shadow_dir).map_err(|e| {
                FerrunError::SnapshotFailed(format!("failed to create git_shadow_dir: {e}"))
            })?;
            let init_out = Command::new("git")
                .arg("init")
                .arg("--bare")
                .arg(&self.config.git_shadow_dir)
                .output()
                .map_err(|e| FerrunError::SnapshotFailed(format!("failed to spawn git init: {e}")))?;
            if !init_out.status.success() {
                let stderr = String::from_utf8_lossy(&init_out.stderr);
                return Err(FerrunError::SnapshotFailed(format!(
                    "git init --bare failed: {}",
                    stderr.trim()
                )));
            }
            self.run_git(&["config", "user.name", "Ferrun Snapshot"])?;
            self.run_git(&["config", "user.email", "snapshot@ferrun.local"])?;
        }
        Ok(())
    }

    fn run_git(&self, args: &[&str]) -> Result<String, FerrunError> {
        let output = Command::new("git")
            .current_dir(&self.config.workspace_root)
            .arg(format!(
                "--git-dir={}",
                self.config.git_shadow_dir.display()
            ))
            .arg(format!(
                "--work-tree={}",
                self.config.workspace_root.display()
            ))
            .args(args)
            .output()
            .map_err(|e| FerrunError::SnapshotFailed(format!("failed to spawn git: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(FerrunError::SnapshotFailed(format!(
                "git {:?} failed: {}",
                args,
                stderr.trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Scans workspace for files larger than `max_tracked_file_bytes` (skipping symlinks and `.git`),
    /// stores deduplicated copies in `blobs/<sha256>`, and writes shadow repo `info/exclude`.
    fn stage_large_files(&self) -> Result<Vec<LargeFileEntry>, FerrunError> {
        let mut large_rel_paths = Vec::new();
        collect_large_files(
            &self.config.workspace_root,
            &self.config.workspace_root,
            self.config.max_tracked_file_bytes,
            &mut large_rel_paths,
        )?;

        let exclude_path = self.config.git_shadow_dir.join("info").join("exclude");
        if let Some(parent) = exclude_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut exclude_lines = vec![".git/".to_string()];
        let mut entries = Vec::new();

        for rel in &large_rel_paths {
            let src = self.config.workspace_root.join(rel);
            let size_bytes = std::fs::symlink_metadata(&src)
                .map(|m| m.len())
                .unwrap_or(0);
            let digest = sha256_file(&src)?;
            let blob_path = self.blobs_dir().join(&digest);
            if !blob_path.exists() {
                std::fs::copy(&src, &blob_path).map_err(|e| {
                    FerrunError::SnapshotFailed(format!("large file blob copy failed: {e}"))
                })?;
            }
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            exclude_lines.push(rel_posix.clone());
            entries.push(LargeFileEntry {
                rel_path: rel_posix,
                sha256: digest,
                size_bytes,
            });
        }

        std::fs::write(&exclude_path, exclude_lines.join("\n") + "\n").map_err(|e| {
            FerrunError::SnapshotFailed(format!("failed to update shadow exclude file: {e}"))
        })?;

        Ok(entries)
    }

    fn load_manifest(&self, commit_hash: &str) -> Option<SnapshotManifest> {
        let path = self.manifest_path(commit_hash);
        let raw = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }
}

fn sha256_file(path: &Path) -> Result<String, FerrunError> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| FerrunError::SnapshotFailed(format!("failed to open file for hash: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| FerrunError::SnapshotFailed(format!("failed to read file for hash: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn collect_large_files(
    root: &Path,
    current: &Path,
    threshold: u64,
    out: &mut Vec<PathBuf>,
) -> Result<(), FerrunError> {
    let entries = std::fs::read_dir(current)
        .map_err(|e| FerrunError::SnapshotFailed(format!("read_dir failed: {e}")))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_name() == ".git" {
            continue;
        }
        // Use file_type() (does not follow symlinks) to prevent escaping workspace or loops.
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_large_files(root, &path, threshold, out)?;
        } else if ft.is_file() {
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if meta.len() > threshold {
                    if let Ok(rel) = path.strip_prefix(root) {
                        out.push(rel.to_path_buf());
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_commit_subject(subject: &str) -> (String, String) {
    if let Some(rest) = subject.strip_prefix('[') {
        if let Some((task_id, msg)) = rest.split_once("] ") {
            return (task_id.to_string(), msg.to_string());
        }
    }
    ("unknown".to_string(), subject.to_string())
}

#[async_trait]
impl SnapshotManager for GitShadowSnapshotManager {
    async fn create_snapshot(
        &self,
        task_id: &str,
        message: &str,
    ) -> Result<SnapshotInfo, FerrunError> {
        let _guard = self.op_lock.lock().await;

        let large_files = self.stage_large_files()?;

        self.run_git(&["add", "-A"])?;
        let commit_msg = format!("[{task_id}] {message}");
        self.run_git(&["commit", "--allow-empty", "-m", &commit_msg])?;

        let commit_hash = self.run_git(&["rev-parse", "HEAD"])?.trim().to_string();
        let created_at = Utc::now().to_rfc3339();
        let manifest = SnapshotManifest {
            snapshot_id: commit_hash.clone(),
            task_id: task_id.to_string(),
            message: message.to_string(),
            created_at,
            large_files,
        };
        let manifest_json = serde_json::to_string_pretty(&manifest).map_err(|e| {
            FerrunError::SnapshotFailed(format!("failed to serialize snapshot manifest: {e}"))
        })?;
        std::fs::write(self.manifest_path(&commit_hash), manifest_json).map_err(|e| {
            FerrunError::SnapshotFailed(format!("failed to write snapshot manifest: {e}"))
        })?;

        let diff_summary = self
            .run_git(&["show", "--stat", "--oneline", &commit_hash])
            .ok()
            .map(|s| s.trim().to_string());

        Ok(SnapshotInfo {
            snapshot_id: commit_hash,
            diff_summary,
        })
    }

    async fn list_snapshots(&self, limit: usize) -> Result<Vec<SnapshotSummary>, FerrunError> {
        let _guard = self.op_lock.lock().await;
        if limit == 0 {
            return Ok(Vec::new());
        }
        // Gracefully return empty list if no snapshots exist yet.
        if self.run_git(&["rev-parse", "--verify", "HEAD"]).is_err() {
            return Ok(Vec::new());
        }

        let limit_str = limit.to_string();
        let log_out = self.run_git(&[
            "log",
            "-n",
            &limit_str,
            "--format=%H%x1f%aI%x1f%s",
        ])?;

        let mut out = Vec::new();
        for line in log_out.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\x1f').collect();
            if parts.len() < 3 {
                continue;
            }
            let hash = parts[0].trim();
            let git_time = parts[1].trim();
            let subject = parts[2].trim();

            if let Some(m) = self.load_manifest(hash) {
                out.push(SnapshotSummary {
                    snapshot_id: m.snapshot_id,
                    task_id: m.task_id,
                    message: m.message,
                    created_at: m.created_at,
                    large_files_count: m.large_files.len(),
                });
            } else {
                let (task_id, message) = parse_commit_subject(subject);
                out.push(SnapshotSummary {
                    snapshot_id: hash.to_string(),
                    task_id,
                    message,
                    created_at: git_time.to_string(),
                    large_files_count: 0,
                });
            }
        }
        Ok(out)
    }

    async fn diff_since(&self, snapshot_id: &str) -> Result<String, FerrunError> {
        let _guard = self.op_lock.lock().await;
        self.run_git(&["diff", "--stat", snapshot_id])
    }

    async fn rollback(&self, snapshot_id: &str) -> Result<u64, FerrunError> {
        let _guard = self.op_lock.lock().await;

        let commit_ref = format!("{snapshot_id}^{{commit}}");
        let resolved = self
            .run_git(&["rev-parse", "--verify", &commit_ref])?
            .trim()
            .to_string();

        // Count changed + untracked files before reverting.
        let status = self.run_git(&["status", "--porcelain"])?;
        let changed_working = status.lines().filter(|l| !l.trim().is_empty()).count() as u64;

        let diff_names = self
            .run_git(&["diff", "--name-only", &resolved])
            .unwrap_or_default();
        let changed_since_snap = diff_names
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count() as u64;

        // `read-tree --reset -u` accurately restores deleted files, reverts edits,
        // removes files added in later commits, and handles empty-tree snapshots.
        self.run_git(&["read-tree", "--reset", "-u", &resolved])?;
        self.run_git(&["clean", "-fd"])?;

        // Restore large files recorded in the target snapshot manifest and remove
        // any large files currently in workspace that were not in that snapshot.
        let mut large_reverted: u64 = 0;
        let target_manifest = self.load_manifest(&resolved);
        let target_large_set: HashSet<String> = target_manifest
            .as_ref()
            .map(|m| m.large_files.iter().map(|e| e.rel_path.clone()).collect())
            .unwrap_or_default();

        let mut current_large = Vec::new();
        let _ = collect_large_files(
            &self.config.workspace_root,
            &self.config.workspace_root,
            self.config.max_tracked_file_bytes,
            &mut current_large,
        );
        for rel in current_large {
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if !target_large_set.contains(&rel_posix) {
                let p = self.config.workspace_root.join(&rel);
                if std::fs::remove_file(&p).is_ok() {
                    large_reverted += 1;
                }
            }
        }

        if let Some(manifest) = target_manifest {
            for entry in &manifest.large_files {
                let blob = self.blobs_dir().join(&entry.sha256);
                if !blob.exists() {
                    return Err(FerrunError::SnapshotFailed(format!(
                        "missing large file blob '{}' for '{}'",
                        entry.sha256, entry.rel_path
                    )));
                }
                let dst = self.config.workspace_root.join(&entry.rel_path);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        FerrunError::SnapshotFailed(format!(
                            "failed to create parent dir for large file restore: {e}"
                        ))
                    })?;
                }
                std::fs::copy(&blob, &dst).map_err(|e| {
                    FerrunError::SnapshotFailed(format!(
                        "failed to restore large file '{}': {e}",
                        entry.rel_path
                    ))
                })?;
                large_reverted += 1;
            }
        }

        Ok(changed_working.max(changed_since_snap) + large_reverted)
    }

    async fn prune_snapshots(
        &self,
        retention_days: u32,
        max_keep: usize,
    ) -> Result<u64, FerrunError> {
        let _guard = self.op_lock.lock().await;

        let effective_days = if retention_days == 0 {
            self.config.retention_days
        } else {
            retention_days
        };
        let cutoff = Utc::now() - ChronoDuration::days(i64::from(effective_days));

        let mut manifests: Vec<(PathBuf, SnapshotManifest)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(self.manifests_dir()) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = std::fs::read_to_string(&p) {
                    if let Ok(m) = serde_json::from_str::<SnapshotManifest>(&raw) {
                        manifests.push((p, m));
                    }
                }
            }
        }

        // Sort newest first by ISO-8601 timestamp.
        manifests.sort_by(|a, b| b.1.created_at.cmp(&a.1.created_at));

        let mut kept_blobs: HashSet<String> = HashSet::new();
        let mut pruned: u64 = 0;

        for (idx, (path, m)) in manifests.into_iter().enumerate() {
            let parsed_time = DateTime::parse_from_rfc3339(&m.created_at)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let keep = idx == 0 || (idx < max_keep && parsed_time >= cutoff);
            if keep {
                for lf in &m.large_files {
                    kept_blobs.insert(lf.sha256.clone());
                }
            } else if std::fs::remove_file(&path).is_ok() {
                pruned += 1;
            }
        }

        // Garbage-collect unreferenced large file blobs.
        if let Ok(rd) = std::fs::read_dir(self.blobs_dir()) {
            for entry in rd.flatten() {
                let p = entry.path();
                let fname = entry.file_name().to_string_lossy().to_string();
                if !kept_blobs.contains(&fname) && std::fs::remove_file(&p).is_ok() {
                    pruned += 1;
                }
            }
        }

        Ok(pruned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_manager(tmp: &TempDir, max_bytes: u64) -> (PathBuf, GitShadowSnapshotManager) {
        let workspace = tmp.path().join("workspace");
        let shadow = tmp.path().join("shadow.git");
        let backup = tmp.path().join("large_files");
        std::fs::create_dir_all(&workspace).unwrap();
        let mgr = GitShadowSnapshotManager::new(GitShadowConfig {
            workspace_root: workspace.clone(),
            git_shadow_dir: shadow,
            large_file_backup_dir: backup,
            max_tracked_file_bytes: max_bytes,
            retention_days: 7,
        })
        .unwrap();
        (workspace, mgr)
    }

    #[tokio::test]
    async fn test_git_shadow_snapshot_and_rollback_without_polluting_workspace() {
        let tmp = TempDir::new().unwrap();
        let (workspace, mgr) = make_manager(&tmp, 20 * 1024 * 1024);

        let file_a = workspace.join("notes.txt");
        std::fs::write(&file_a, "v1 content").unwrap();

        let snap = mgr.create_snapshot("task-1", "before edit").await.unwrap();
        assert!(!workspace.join(".git").exists(), "workspace .git must not be polluted");

        // Mutate workspace: edit file_a and create an extra file
        std::fs::write(&file_a, "v2 mutated").unwrap();
        let extra = workspace.join("extra.tmp");
        std::fs::write(&extra, "should be removed").unwrap();

        let diff = mgr.diff_since(&snap.snapshot_id).await.unwrap();
        assert!(diff.contains("notes.txt"));

        let reverted = mgr.rollback(&snap.snapshot_id).await.unwrap();
        assert!(reverted >= 1);
        assert_eq!(std::fs::read_to_string(&file_a).unwrap(), "v1 content");
        assert!(!extra.exists());
    }

    #[tokio::test]
    async fn test_rollback_to_earlier_snapshot_removes_later_files_and_restores_deleted() {
        let tmp = TempDir::new().unwrap();
        let (workspace, mgr) = make_manager(&tmp, 20 * 1024 * 1024);

        let file_a = workspace.join("a.txt");
        std::fs::write(&file_a, "alpha").unwrap();
        let s1 = mgr.create_snapshot("t1", "initial").await.unwrap();

        let file_b = workspace.join("b.txt");
        std::fs::write(&file_b, "beta").unwrap();
        std::fs::remove_file(&file_a).unwrap();
        let _s2 = mgr.create_snapshot("t2", "added b, deleted a").await.unwrap();

        mgr.rollback(&s1.snapshot_id).await.unwrap();
        assert_eq!(std::fs::read_to_string(&file_a).unwrap(), "alpha");
        assert!(!file_b.exists(), "file added after S1 must be removed on rollback to S1");
    }

    #[tokio::test]
    async fn test_large_file_dedup_backup_and_rollback() {
        let tmp = TempDir::new().unwrap();
        // Use tiny 64-byte threshold so large-file path is exercised immediately.
        let (workspace, mgr) = make_manager(&tmp, 64);

        let big = workspace.join("dataset.bin");
        let original_bytes = vec![b'X'; 256];
        std::fs::write(&big, &original_bytes).unwrap();

        let s1 = mgr.create_snapshot("t-big-1", "with big file").await.unwrap();
        let listed = mgr.list_snapshots(10).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].large_files_count, 1);

        // Corrupt and delete the large file, then rollback.
        std::fs::write(&big, vec![b'Y'; 256]).unwrap();
        mgr.rollback(&s1.snapshot_id).await.unwrap();
        assert_eq!(std::fs::read(&big).unwrap(), original_bytes);
    }

    #[tokio::test]
    async fn test_empty_workspace_snapshot_list_and_rollback() {
        let tmp = TempDir::new().unwrap();
        let (workspace, mgr) = make_manager(&tmp, 20 * 1024 * 1024);

        assert!(mgr.list_snapshots(10).await.unwrap().is_empty());

        let s0 = mgr.create_snapshot("t0", "empty workspace").await.unwrap();
        let created = workspace.join("new.txt");
        std::fs::write(&created, "hello").unwrap();

        mgr.rollback(&s0.snapshot_id).await.unwrap();
        assert!(!created.exists());
    }
}
