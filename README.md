# Ferrun

Zero-trust AI OS kernel and agentic workspace built with a deterministic **Rust security base (`ferrun-core`)**, a zero-privilege **Python orchestration brain (`ferrun-brain` with LiteLLM + PydanticAI)**, and an interactive **Textual approval CLI (`ui-cli`)**.

## Quick Start for Multi-Agent Development (Wave 0 -> Wave 1)

1. Initialize Git in this directory and make the Wave 0 baseline commit:
   ```bash
   git init
   git add .
   git commit -m "chore: freeze Ferrun Wave 0 contracts and skeleton"
   ```
2. Open `PLAN.md` and dispatch **Agent-1**, **Agent-2**, **Agent-3**, and **Agent-4** in separate Git worktrees (see `make worktrees` in `Makefile`).
3. Keep `proto/rpc-schema.json` and `config/policy.yaml` frozen as the single source of truth; only Agent-0 modifies shared contracts.

## Core Layout

- `PLAN.md`: Full multi-agent execution plan, ownership matrix, and copy-paste agent prompts.
- `proto/rpc-schema.json`: NDJSON JSON-RPC 2.0 contract (`brain.sock` vs `ui.sock`, Consensus Mode, `-32001`..-`32007`).
- `config/policy.yaml`: Deterministic L0-L3 security policy, heterogeneous consensus config, Docker sandbox, and Git-Shadow snapshot rules.
- `core-rust/`: Rust security daemon (`SandboxRunner` and `SnapshotManager` traits defined in `src/lib.rs`).
- `brain-python/`: Zero-privilege Python AI planner powered by `litellm` and `pydantic-ai`.
- `ui-cli/`: Interactive `textual` human-approval & side-by-side divergence review terminal.
- `tests/e2e/`: 8 end-to-end security & consensus test cases.
