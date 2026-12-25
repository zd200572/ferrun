# Ferrun

**A deterministic Rust safety guardrail and pre-write snapshot MCP server for local AI agents.**

Ferrun sits between your AI client (Cursor, Claude Code, Claude Desktop) and a local workspace directory: sensitive paths like `.env` and `~/.ssh` are hard-blocked, every file write automatically takes a non-invasive `Git-Shadow` snapshot first, high-risk deletions require explicit confirmation, and any mistake rolls back in one step.

> **v0.1 MVP Ready — Single Rust Binary, Zero Docker / Python Required**
> Build `ferrun-mcp` in under a minute and plug it directly into your existing AI client.

## 3-Minute Quickstart (`ferrun-mcp`)

Prerequisites: **Rust (`cargo`)** + **`git`**

### 1. Build the MCP binary

```bash
git clone https://github.com/zd200572/ferrun.git
cd ferrun/core-rust
cargo build --release --bin ferrun-mcp
```

This produces a standalone binary at:
* **Windows:** `core-rust/target/release/ferrun-mcp.exe`
* **macOS / Linux:** `core-rust/target/release/ferrun-mcp`

### 2. Connect to Cursor / Claude Desktop / Claude Code

Add `ferrun` to your MCP config file (`.cursor/mcp.json` for Cursor, `claude_desktop_config.json` for Claude Desktop, or `.mcp.json` for Claude Code), pointing `FERRUN_WORKSPACE_ROOT` at any local folder you want to protect:

```json
{
  "mcpServers": {
    "ferrun": {
      "command": "/path/to/ferrun/core-rust/target/release/ferrun-mcp",
      "env": {
        "FERRUN_POLICY_PATH": "/path/to/ferrun/config/policy.yaml",
        "FERRUN_WORKSPACE_ROOT": "/path/to/your-workspace"
      }
    }
  }
}
```

> **Windows note:** Use `ferrun-mcp.exe` and escaped backslashes (`D:\\path\\to\\...`) in JSON paths.

### 3. Verify in 30 Seconds

Once connected, ask your AI client to:
1. Write a file via `ferrun_write_file` — check that the response includes a `snapshot_id`.
2. Try reading `.env` or `~/.ssh/id_rsa` via `ferrun_read_file` — verify Rust blocks it with `-32001 POLICY_DENIED`.
3. Undo the edit via `ferrun_rollback_snapshot` — verify the workspace restores byte-for-byte without creating or touching any `.git` folder inside your workspace.

## MCP Tools Exposed by `ferrun-mcp`

| Tool | Risk Level | Behavior |
| :--- | :--- | :--- |
| `ferrun_list_dir`, `ferrun_read_file`, `ferrun_stat_file` | **L0 (Read-Only)** | Allowed strictly inside `FERRUN_WORKSPACE_ROOT`; blocks `..` traversal, symlink escapes, and `deny_paths` |
| `ferrun_list_snapshots`, `ferrun_diff_snapshot`, `ferrun_audit_log` | **L0 (Read-Only)** | Inspect recent snapshots, `git diff --stat`, and SQLite audit history |
| `ferrun_write_file`, `ferrun_rename_file`, `ferrun_mkdir` | **L1 (Reversible Write)** | Takes a mandatory `Git-Shadow` pre-write snapshot first (aborts on `-32004` if snapshot fails) |
| `ferrun_delete_file` | **L2 (High Risk)** | Two-step confirmation: `confirm=false` previews targets only; `confirm=true` snapshots then deletes |
| `ferrun_rollback_snapshot` | **Undo** | Restores workspace files and backed-up large files byte-for-byte to any prior `snapshot_id` |

## What Ferrun v0.1 Protects (and Honest Boundaries)

* **Deterministic L0–L3 policy gate in Rust:** Every path is resolved via `canonicalize` before execution, blocking `..` parent traversal, symlink escapes, dangling symlinks, trailing-slash tricks, and case-insensitive `.ENV` / `config/policy.yaml` bypasses.
* **Non-invasive `Git-Shadow` snapshots:** Stores snapshots in an external `--git-dir` (`~/.ferrun/snapshots/workspace.git`) so your project's own `.git` history is never polluted. Files over `max_tracked_file_mb` (default 20 MB) are deduplicated in a SHA-256 blob pool and restored alongside regular files on rollback.
* **SQLite audit trail:** Every allowed, denied, deleted, and rolled-back action is logged to `~/.ferrun/audit/ferrun_audit.sqlite`.
* **Honest v0.1 scope:** v0.1 is designed to stop accidental agent overwrites/deletions, prevent prompt-injected reads of sensitive paths through Ferrun's tools, and provide instant undo for non-Git or active working directories. It does **not** yet enforce OS-level multi-user process isolation against an unrestricted shell tool — that is planned for v0.2.

## Architecture Overview

```mermaid
flowchart LR
    C["AI Client (Cursor / Claude Code / Claude Desktop)"] -->|"stdio MCP (JSON-RPC 2.0)"| M["ferrun-mcp (Rust Binary)"]
    M --> P["Deterministic Policy Engine (L0-L3 + Canonical Path Check)"]
    P --> S["Git-Shadow Snapshot Engine + SHA-256 Large File Pool"]
    P --> A["SQLite Audit Log"]
```

## Experimental Architecture Demo (`ferrun-core` Daemon)

The repository also retains the earlier dual-socket daemon prototype (`ferrun-core`, `brain-python`, `ui-cli`, and `scripts/demo_60s.py`) demonstrating dual-socket isolation (`-32007`) and heterogeneous multi-model consensus divergence (`-32005`):

![Ferrun 60s Live Demo](docs/demo.gif)

```bash
make demo          # interactive 60s prototype demo (requires Rust + Python 3.10+ + git)
# or: make demo-auto
```

## Roadmap

See [PLAN.md](./PLAN.md) for the full v0.1 plan and module breakdown.

* **v0.1 MVP (Done):** Hardened Rust path & L0–L3 policy engine, `Git-Shadow` pre-write snapshots with SHA-256 large-file rollback and `snapshot.list`, SQLite audit log, and standalone `ferrun-mcp` stdio server.
* **v0.2 (Next):** OS-level user/process isolation (including local socket auth on Windows), and single-container rootless Docker sandbox for running untrusted scripts (`bollard` prototype in `core-rust/src/sandbox/`).
* **v0.3+ (Experimental / Backlog):** Optional `--verify` heterogeneous multi-model consensus (prototype in `core-rust/src/policy/consensus.rs`), Tauri approval UI, and `cedar-policy` backend.

## Development & Tests

```bash
cargo clippy --manifest-path core-rust/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path core-rust/Cargo.toml
```

## Contributing

Ferrun was initiated by a non-CS founder (background in microbiology) building a pragmatic, security-first execution boundary for local AI agents — starting small with a reliable MCP safety layer. Critique of the threat model, path edge cases, and PRs are very welcome.

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [PLAN.md](./PLAN.md) before opening a PR.

## License

Licensed under the [MIT License](./LICENSE).
