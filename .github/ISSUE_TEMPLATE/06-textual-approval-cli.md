---
name: "[GFI-06] Textual Human Approval & Consensus Divergence CLI"
about: Build interactive Textual TUI connected to ui.sock for L2 approvals, side-by-side diffs, and rollbacks
title: "[Wave 1] Build interactive Textual approval CLI (ui-cli)"
labels: ["good first issue", "python", "wave-1", "ui"]
assignees: ""
---

## Goal
Build the interactive human-in-the-loop terminal client in `ui-cli/src/ferrun_ui/` using `textual` and `rich`.

## Scope (Owned Paths)
- `ui-cli/src/ferrun_ui/`

## Requirements
- Connect exclusively to `ui.sock` using `asyncio` NDJSON JSON-RPC 2.0.
- Listen for `approval.requested` notifications and display clear L2 approval cards (tool name, args, reason, risk level, countdown timer).
- When `consensus_status == "diverged"`, render a **side-by-side diff view** comparing each model's `tool`, `args`, `model_family`, and `reason`, allowing the operator to select a specific `selected_agent_id` or reject all.
- Provide a quick rollback action (`snapshot.rollback`) and recent audit log view (`audit.list`).

## Acceptance Criteria
- [ ] Works end-to-end against a mock `ui.sock` server in `pytest`.
- [ ] Side-by-side divergence view renders cleanly in an 80x24 terminal.
- [ ] `uv run ruff check src && uv run pytest` passes.
