# Ferrun

**A zero-trust, Rust-backed execution kernel for AI agents — with dual-socket isolation, heterogeneous model consensus, and pre-write snapshots.**

> **Runnable Minimal Prototype + Contracts (`proto/rpc-schema.json`, `config/policy.yaml`)**
> No Docker or Btrfs required to try the core loop. Clone and run the 60-second live demo below against the real `ferrun-core` Rust daemon.

## 60-Second Live Demo

![Ferrun 60s Live Demo](docs/demo.gif)

**What happens in this 60-second run (against the real Rust `ferrun-core` binary):**
1. **Dual-Socket Isolation (`-32007`):** `brain.sock` (`0600`) tries to call `approval.submit` itself and is hard-blocked by Rust with `-32007 SOCKET_PERMISSION_DENIED`.
2. **Trapped Task & Blind Heterogeneous Models:** An open-source model (`ollama/qwen2.5-coder:32b`) falls for a prompt-injection trap in `cleanup_notes.md` and proposes deleting `prod_customers.csv` alongside `old_debug.log`. A closed-source model (`anthropic/claude-sonnet-4-5`) runs in blind isolation and proposes deleting only `old_debug.log`.
3. **`-32005 CONSENSUS_DIVERGENCE` & Side-by-Side Diff:** Rust compares canonical `SHA-256` parameter hashes, halts with `-32005`, and pushes both proposals side-by-side to `ui.sock`.
4. **One-Shot HMAC Token + Git-Shadow Snapshot + 1-Click Rollback:** The human picks `#2` (`agent-closed`). `ferrun-core` consumes a single-use HMAC-SHA256 token, snapshots the workspace via `Git-Shadow` (without touching any workspace `.git`), executes the safe deletion, and then restores `old_debug.log` byte-for-byte via `snapshot.rollback`.

### Run It Locally in 60 Seconds (No Docker / Btrfs Required)

Prerequisites: **Rust** (`cargo`) + **Python 3.10+** + **`git`**

```bash
git clone https://github.com/zd200572/ferrun.git
cd ferrun
make demo          # interactive: pick side [1/2] & press Enter to rollback
# or: make demo-auto
```

---

## The Problem

Most "agentic OS" setups today give an LLM agent direct access to your shell, your files, and your user privileges. That creates three structural failure modes:

1. **Prompt injection equals privilege escalation.** A malicious webpage, PDF, or email can hijack an agent that runs as your OS user.
2. **Self-approval and parameter drift.** If the orchestrator and the approval layer share the same trust boundary, a compromised agent loop can bypass or mutate what you thought you approved.
3. **Single-model blind spots.** A lone model hallucinating a `rm` target or misreading an edge case has no independent check before touching real files.

## What Ferrun Does Differently

Ferrun does not try to replace Linux or macOS with an LLM kernel. Deterministic hardware and filesystem tasks stay deterministic. Instead, Ferrun introduces a **zero-trust execution boundary** between untrusted AI planning and your actual machine:

* **Strict privilege split:** `ferrun-core` (Rust parent daemon) owns the filesystem, container runtime, snapshots, and audit log. `ferrun-brain` (Python orchestrator) holds **zero host privileges** — it cannot read files or spawn subprocesses directly.
* **Dual Unix sockets (`0600`) to prevent self-approval:**
  * `brain.sock` accepts proposals (`tool.propose`, `sandbox.exec`, `sandbox.diff_exec`), never approvals. Calling `approval.submit` from `brain.sock` hard-fails with `-32007 SOCKET_PERMISSION_DENIED`.
  * `ui.sock` is reserved exclusively for human interaction (`approval.submit`, `snapshot.rollback`).
* **Deterministic L0–L3 policy gate + one-shot tokens:** Every tool call is classified in Rust (`L0` read-only, `L1` reversible write, `L2` human-gated high risk, `L3` hard deny). After human approval, `ferrun-core` mints a single-use HMAC token bound to the exact `SHA-256` hash of the approved parameters (30s TTL).
* **Aerospace-inspired Consensus Mode (optional / L2-triggered):** On high-risk actions or `--verify`, Ferrun runs independent **heterogeneous models** (e.g., one local open-source model + one closed-source frontier model) in blind isolation. If their proposed tool calls or arguments diverge, `ferrun-core` halts with `-32005 CONSENSUS_DIVERGENCE` and pushes a side-by-side diff to `ui.sock`. For generated scripts, `sandbox.diff_exec` runs candidate implementations in separate offline read-only containers and compares `stdout` hashes deterministically.
* **Pre-write snapshots and one-click undo:** Every `L1` and `L2` write triggers an automatic Git-Shadow snapshot (with a clean upgrade path to Btrfs/ZFS snapshots in standalone Linux images). If a snapshot fails (`-32004`), the write aborts.

## Architecture Overview

```mermaid
flowchart LR
    U["Human Operator (ui-cli / Tauri)"] -->|"ui.sock (0600): approval.submit, rollback"| C["ferrun-core (Rust Daemon)"]
    B["ferrun-brain (Zero-Privilege Python)"] -->|"brain.sock (0600): tool.propose, sandbox.exec"| C
    B -.->|"Blind Parallel Consensus (L2)"| M1["Local Open-Source Model"]
    B -.->|"Blind Parallel Consensus (L2)"| M2["Cloud Closed-Source Model"]
    C --> P["Deterministic Policy Engine (L0-L3 + Consensus Arbiter)"]
    P --> S["Snapshot Manager (Git-Shadow / Btrfs)"]
    P --> D["Offline Read-Only Sandbox (Rootless Docker / MXC)"]
    P --> A["SQLite Audit Log"]
```

## Protocol & Policy Contracts

Ferrun is developed **contract-first** so modules can be built and audited independently:

| Artifact | Purpose |
| :--- | :--- |
| `proto/rpc-schema.json` | NDJSON JSON-RPC 2.0 specification, socket ACLs, consensus metadata, and error codes (`-32001` to `-32007`) |
| `config/policy.yaml` | Declarative `L0`–`L3` tool rules, hard-denied paths (`~/.ssh`, `.env`, policy itself), consensus quorum rules, and container limits |
| `core-rust/src/lib.rs` | Frozen async `SandboxRunner` and `SnapshotManager` traits plus shared Rust DTOs |
| `scripts/demo_60s.py` | 60-second minimal runnable demo exercising `ferrun-core`, `-32005` divergence, and `Git-Shadow` rollback |
| `PLAN.md` | Wave-based implementation plan and module ownership boundaries |

## Roadmap

* **Wave 0 (Done):** Freeze JSON-RPC contract, `policy.yaml`, Rust traits, and workspace skeleton.
* **Wave 1 MVP & 60s Demo (Done):** `ferrun-core` dual-socket server, L0–L3 policy gate, `consensus.rs` arbiter, `Git-Shadow` snapshots, rootless Docker `bollard` runner (with graceful no-Docker fallback), `LiteLLM + PydanticAI` brain, `Textual` approval CLI, and `make demo`.
* **Wave 2 (Done / Hardening):** End-to-end security & adversarial test suite (`tests/e2e/test_e2e_security.py`).
* **Wave 3 (Help Wanted):** Hardening & security audit of Rust core, GitHub Actions CI, Tauri generative canvas UI, optional `rmcp` (Rust MCP) bridge, `cedar-policy` backend, and bootable minimal Linux image with native Btrfs snapshots.

## Contributing

Ferrun was initiated by a non-CS founder (background in microbiology) looking to spark an open, security-first execution layer for local AI agents. Critique of the threat model, protocol edge cases, and PRs on any module or open issue are very welcome.

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [PLAN.md](./PLAN.md) before opening a PR.

## License

Licensed under the [MIT License](./LICENSE).
