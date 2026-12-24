---
name: "[GFI-04] Rootless Docker Sandbox & Dual-Sandbox exec_diff"
about: Implement SandboxRunner trait using bollard with strict isolation and differential execution
title: "[Wave 1] Implement bollard Docker sandbox and dual-sandbox exec_diff"
labels: ["good first issue", "rust", "wave-1", "sandbox"]
assignees: ""
---

## Goal
Implement the `SandboxRunner` trait from `core-rust/src/lib.rs` in `core-rust/src/sandbox/docker.rs`.

## Scope (Owned Paths)
- `core-rust/src/sandbox/docker.rs`

## Requirements
- Connect via `Docker::connect_with_local_defaults()` so Linux rootless Docker, Docker Desktop, OrbStack, and Colima (`DOCKER_HOST`) work out of the box.
- Enforce strict isolation flags from `config/policy.yaml`: `--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--user 65534:65534`, `--cpus=1`, `--memory=512m`, `--pids-limit=64`, `/tmp` tmpfs (`noexec,nosuid`), auto-remove container.
- Enforce wall-clock timeout (default 30s): kill and remove container on timeout and return `-32003 SANDBOX_TIMEOUT`.
- Implement `exec_diff`: run 2–3 candidate scripts concurrently in separate offline read-only containers, compute `stdout` SHA-256 hashes, and return `outputs_match` + per-candidate results.

## Acceptance Criteria
- [ ] Test verifies outbound network calls fail inside the sandbox.
- [ ] Test verifies infinite-loop script is killed on timeout with `-32003`.
- [ ] Test verifies `exec_diff` returns `outputs_match: true` for equivalent scripts and `false` for divergent outputs.
- [ ] `cargo clippy -- -D warnings && cargo test` passes.
