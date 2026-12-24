# Contributing to Ferrun

Thank you for your interest in **Ferrun**. This project is built **contract-first** so security-critical Rust modules, Python orchestration, and UI tooling can evolve in parallel without breaking trust boundaries.

## Core Security Invariants (Non-Negotiable)

Every pull request must preserve these four invariants:

1. **Zero host privileges in `ferrun-brain`:** Python code in `brain-python/` must never read/write user workspace files directly or invoke `subprocess`. All side effects go through `ferrun-core` over `brain.sock`.
2. **Strict dual-socket separation:** `approval.submit` and `snapshot.rollback` must only be served on `ui.sock` (`0600`). Any call to those methods on `brain.sock` must return `-32007 SOCKET_PERMISSION_DENIED`.
3. **Deterministic policy & path resolution:** Risk classification (`L0`–`L3`), symlink-safe path canonicalization (`fs::canonicalize()`), and one-shot parameter-hash token checks live strictly in Rust — never delegated to an LLM.
4. **Fail-closed defaults:** If a pre-write snapshot fails (`-32004`) or consensus quorum fails (`-32006`), abort execution rather than proceeding unsafely.

## Contract-First Workflow

* `proto/rpc-schema.json`, `config/policy.yaml`, and `core-rust/src/lib.rs` are the shared contracts.
* If your feature requires a new RPC field, error code, or trait method, open a short **Contract RFC issue** first before changing implementation code.
* Keep each PR scoped to one module boundary (see `PLAN.md` for module ownership).

## Local Development & Verification

### Prerequisites
* Rust (stable toolchain)
* Python 3.11+ and `uv`
* Rootless Docker, OrbStack, or Colima (for sandbox tests)

### Running Checks Before Opening a PR

```bash
# Rust checks (must pass with zero warnings)
cd core-rust && cargo clippy -- -D warnings && cargo test

# Python brain checks
cd brain-python && uv run ruff check src && uv run pytest

# Textual approval CLI checks
cd ui-cli && uv run ruff check src && uv run pytest
```

## Picking a First Issue

Check `.github/ISSUE_TEMPLATE/` or the repository's **Issues** tab labeled `good first issue`. Each starter issue is scoped to a single isolated module with clear mocks and acceptance tests.

## Threat Model & Security Reports

If you spot a flaw in the dual-socket model, container isolation flags, symlink/case-sensitivity checks, or consensus arbitration logic, please open an issue labeled `security` (or contact the maintainer directly once a security email is listed). Blunt architectural critique is always welcome.
