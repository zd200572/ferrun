---
name: "[GFI-05] Git-Shadow Pre-Write Snapshots & One-Click Rollback"
about: Implement SnapshotManager trait using a hidden --git-dir repository outside the user workspace
title: "[Wave 1] Implement Git-Shadow pre-write snapshot and rollback manager"
labels: ["good first issue", "rust", "wave-1", "storage"]
assignees: ""
---

## Goal
Implement the `SnapshotManager` trait from `core-rust/src/lib.rs` in `core-rust/src/snapshot/git_shadow.rs`.

## Scope (Owned Paths)
- `core-rust/src/snapshot/git_shadow.rs`

## Requirements
- Maintain a hidden bare/separate Git directory (`--git-dir=~/.ferrun/snapshots/workspace.git --work-tree=<workspace_root>`) so user repositories' own `.git` directories are never touched.
- Implement `create_snapshot(task_id, message)` returning a deterministic `snapshot_id` (commit hash). If snapshotting fails, return `-32004 SNAPSHOT_FAILED`.
- Implement `diff_since(snapshot_id)` returning a clean unified text diff summary.
- Implement `rollback(snapshot_id)` restoring modified/deleted workspace files and returning the count of reverted files.
- Exclude files larger than `20 MB` from Git tracking and copy them to `large_file_backup_dir` before writes.

## Acceptance Criteria
- [ ] Test creates, modifies, and deletes files in a temp workspace, then rolls back 100% cleanly.
- [ ] Test verifies a pre-existing `.git` folder inside the workspace remains untouched.
- [ ] `cargo clippy -- -D warnings && cargo test` passes.
