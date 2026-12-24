---
name: "[GFI-03] Heterogeneous Blind Consensus Arbiter"
about: Implement multi-agent proposal aggregation, divergence detection (-32005), and quorum failure (-32006)
title: "[Wave 1] Implement heterogeneous blind consensus arbiter (consensus.rs)"
labels: ["good first issue", "rust", "wave-1", "consensus"]
assignees: ""
---

## Goal
Implement the aerospace-inspired Consensus Mode arbiter in `core-rust/src/policy/consensus.rs` per `proto/rpc-schema.json` and `config/policy.yaml`.

## Scope (Owned Paths)
- `core-rust/src/policy/consensus.rs`

## Requirements
- Aggregate independent `tool.propose` calls sharing the same `consensus.group_id`.
- Enforce heterogeneous diversity: verify at least one `open_source` and one `closed_source` model participated when `require_heterogeneous_families: true`.
- Compare canonical `params_hash` across submitted proposals:
  - **Agreement:** Mark `consensus_status: verified` and proceed to normal L2 human approval.
  - **Divergence:** Return `-32005 CONSENSUS_DIVERGENCE` and emit `approval.requested` on `ui.sock` containing the full `divergence_diff` list.
  - **Timeout / insufficient quorum / homogeneous models only:** Fail closed with `-32006 CONSENSUS_QUORUM_FAILED`.
- Support resolving divergence via `approval.submit` with `selected_agent_id`.

## Acceptance Criteria
- [ ] Tests cover verified agreement, divergence escalation (`-32005`), quorum timeout (`-32006`), and `selected_agent_id` resolution.
- [ ] `cargo clippy -- -D warnings && cargo test` passes.
