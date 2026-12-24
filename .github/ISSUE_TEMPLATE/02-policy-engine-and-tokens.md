---
name: "[GFI-02] Deterministic L0-L3 Policy Engine & One-Shot Tokens"
about: Implement policy.yaml evaluation, symlink-safe path checks, and HMAC capability tokens
title: "[Wave 1] Implement L0-L3 policy engine and single-use SHA-256/HMAC capability tokens"
labels: ["good first issue", "rust", "wave-1", "security"]
assignees: ""
---

## Goal
Implement deterministic `L0`–`L3` tool classification and parameter-bound one-shot capability tokens in `core-rust/src/policy/`.

## Scope (Owned Paths)
- `core-rust/src/policy/engine.rs`
- `core-rust/src/policy/token.rs`

## Requirements
- Load and validate `config/policy.yaml` via `serde_yaml`.
- Before evaluating `allow_paths` / `deny_paths`, resolve real paths with `std::fs::canonicalize()` to block symlink escapes (and handle case-insensitive matching on macOS).
- Reject `L3` tools and denied paths (e.g., `~/.ssh`, `.env`, `policy.yaml`) with `-32001 POLICY_DENIED`.
- Implement one-shot capability tokens: HMAC-SHA256 signed, bound to the canonical `SHA-256` hash of approved `(tool, args)`, 30-second TTL, invalidated immediately after first use. Any mismatch, reuse, or expiry returns `-32002 TOKEN_INVALID`.

## Acceptance Criteria
- [ ] Unit tests cover L0–L3 classification, symlink escape into `~/.ssh`, and `.ENV` case bypass.
- [ ] Unit tests confirm token replay, expired token, and tampered parameter hash all return `-32002`.
- [ ] `cargo clippy -- -D warnings && cargo test` passes.
