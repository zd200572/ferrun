---
name: "[GFI-01] Dual Unix Socket NDJSON RPC Server"
about: Implement brain.sock and ui.sock listeners with strict method ACLs in core-rust/src/rpc/
title: "[Wave 1] Implement dual Unix socket NDJSON JSON-RPC 2.0 server"
labels: ["good first issue", "rust", "wave-1", "security"]
assignees: ""
---

## Goal
Implement the `tokio` Unix Domain Socket server in `core-rust/src/rpc/` strictly following `proto/rpc-schema.json`.

## Scope (Owned Paths)
- `core-rust/src/rpc/server.rs`
- `core-rust/src/rpc/types.rs`

## Requirements
- Bind two independent Unix sockets (`brain.sock` and `ui.sock`) with file mode `0600`.
- Support overriding socket paths via environment variables (and keep default paths under macOS's 104-byte Unix socket limit during tests).
- Parse NDJSON (`\n`-delimited JSON-RPC 2.0) requests up to `4 MB` max message size.
- Enforce socket-level method ACLs from `proto/rpc-schema.json`: calling `approval.submit` or `snapshot.rollback` on `brain.sock` must return `-32007 SOCKET_PERMISSION_DENIED`.
- Support server-push JSON-RPC notifications (`task.progress`, `approval.requested`).

## Acceptance Criteria
- [ ] `system.handshake` works on both sockets.
- [ ] Unauthorized method on `brain.sock` returns `-32007`.
- [ ] `cargo clippy -- -D warnings && cargo test` passes.
