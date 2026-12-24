//! Git-Shadow pre-write snapshot and one-click rollback engine.
//!
//! Uses a separate `--git-dir` pointing at the workspace via `--work-tree` so the
//! user's workspace `.git` directory is never created or polluted. Files larger
//! than `max_tracked_file_mb` (default 20 MB) are copied to `large_file_backup_dir`.

use std::path::{Path, PathBuf};
use std::process::Command;

use async_trait::async_trait;
use ferrun_core::{FerrunError, SnapshotInfo, SnapshotManager};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct GitShadowConfig {
    pub workspace_root: PathBuf,
    pub git_shadow_dir: PathBuf,
    pub large_file_backup_dir: PathBuf,
    pub max_tracked_file_bytes: u64,
}

pub struct GitShadowSnapshotManager {
    config: GitShadowConfig,
}

impl GitShadowSnapshotManager {
    pub fn new(config: GitShadowConfig) -> Result<Self, FerrunError> {
        std::fs::create_dir_all(&config.workspace_root).map_err(|e| {
            FerrunError::SnapshotFailed(format!("failed to ensure workspace_root: {e}"))
        })?;
        std::fs::create_dir_all(&config.large_file_backup_dir).map_err(|e| {
            FerrunError::SnapshotFailed(format!("failed to ensure large_file_backup_dir: {e}"))
        })?;

        let mgr = Self { config };
        mgr.ensure_shadow_repo()?;
        Ok(mgr)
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

    /// Scans workspace for files larger than `max_tracked_file_bytes`, copies them to
    /// `large_file_backup_dir/<snapshot_id>/`, and writes them into shadow repo exclude list.
    fn handle_large_files(&self, snapshot_id: &str) -> Result<Vec<PathBuf>, FerrunError> {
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

        if !large_rel_paths.is_empty() {
            let backup_root = self.config.large_file_backup_dir.join(snapshot_id);
            for rel in &large_rel_paths {
                let src = self.config.workspace_root.join(rel);
                let dst = backup_root.join(rel);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        FerrunError::SnapshotFailed(format!("large file backup dir failed: {e}"))
                    })?;
                }
                std::fs::copy(&src, &dst).map_err(|e| {
                    FerrunError::SnapshotFailed(format!("large file backup copy failed: {e}"))
                })?;
                exclude_lines.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }

        std::fs::write(&exclude_path, exclude_lines.join("\n") + "\n").map_err(|e| {
            FerrunError::SnapshotFailed(format!("failed to update shadow exclude file: {e}"))
        })?;

        Ok(large_rel_paths)
    }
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
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            collect_large_files(root, &path, threshold, out)?;
        } else if meta.is_file() && meta.len() > threshold {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_path_buf());
            }
        }
    }
    Ok(())
}

#[async_trait]
impl SnapshotManager for GitShadowSnapshotManager {
    async fn create_snapshot(
        &self,
        task_id: &str,
        message: &str,
    ) -> Result<SnapshotInfo, FerrunError> {
        let snapshot_tag = format!("snap-{}", Uuid::new_v4());
        self.handle_large_files(&snapshot_tag)?;

        self.run_git(&["add", "-A"])?;
        let commit_msg = format!("[{task_id}] {message} ({snapshot_tag})");
        self.run_git(&["commit", "--allow-empty", "-m", &commit_msg])?;

        let commit_hash = self.run_git(&["rev-parse", "HEAD"])?.trim().to_string();
        let diff_summary = self
            .run_git(&["show", "--stat", "--oneline", &commit_hash])
            .ok()
            .map(|s| s.trim().to_string());

        Ok(SnapshotInfo {
            snapshot_id: commit_hash,
            diff_summary,
        })
    }

    async fn diff_since(&self, snapshot_id: &str) -> Result<String, FerrunError> {
        self.run_git(&["diff", "--stat", snapshot_id])
    }

    async fn rollback(&self, snapshot_id: &str) -> Result<u64, FerrunError> {
        // Count changed + untracked files before reverting.
        let status = self.run_git(&["status", "--porcelain"])?;
        let changed_working = status.lines().filter(|l| !l.trim().is_empty()).count() as u64;

        let diff_names = self
            .run_git(&["diff", "--name-only", snapshot_id])
            .unwrap_or_default();
        let changed_since_snap = diff_names
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count() as u64;

        self.run_git(&["checkout", snapshot_id, "--", "."])?;
        self.run_git(&["clean", "-fd"])?;

        Ok(changed_working.max(changed_since_snap))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_git_shadow_snapshot_and_rollback_without_polluting_workspace() {
        let tmp = TempDir::new().unwrap();
        let workspace = tmp.path().join("workspace");
        let shadow = tmp.path().join("shadow.git");
        let backup = tmp.path().join("large_files");

        std::fs::create_dir_all(&workspace).unwrap();
        let file_a = workspace.join("notes.txt");
        std::fs::write(&file_a, "v1 content").unwrap();

        let mgr = GitShadowSnapshotManager::new(GitShadowConfig {
            workspace_root: workspace.clone(),
            git_shadow_dir: shadow,
            large_file_backup_dir: backup,
            max_tracked_file_bytes: 20 * 1024 * 1024,
        })
        .unwrap();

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
}
