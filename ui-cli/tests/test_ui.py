"""Unit tests for `ferrun_ui` approval card and divergence diff rendering."""

from __future__ import annotations

import sys
from pathlib import Path

UI_SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(UI_SRC))

from ferrun_ui import format_approval_request  # noqa: E402


def test_format_verified_l2_approval_card() -> None:
    rendered = format_approval_request(
        {
            "approval_id": "appr-101",
            "task_id": "task-l2",
            "risk_level": "L2",
            "consensus_status": "verified",
            "tool": "fs.delete",
            "args": {"paths": ["~/ferrun-workspace/stale.log"]},
            "reason": "clean stale log",
            "expires_in_sec": 30,
        }
    )
    assert "appr-101" in rendered
    assert "verified" in rendered
    assert "fs.delete" in rendered


def test_format_diverged_side_by_side_comparison() -> None:
    rendered = format_approval_request(
        {
            "approval_id": "appr-202",
            "task_id": "task-div",
            "risk_level": "L2",
            "consensus_status": "diverged",
            "expires_in_sec": 30,
            "divergence_diff": [
                {
                    "agent_id": "open-1",
                    "model_id": "ollama/qwen2.5:14b",
                    "model_family": "open_source",
                    "tool": "fs.delete",
                    "params_hash": "sha256:" + "a" * 64,
                    "args": {"paths": ["a.tmp"]},
                    "reason": "only a.tmp",
                },
                {
                    "agent_id": "closed-1",
                    "model_id": "anthropic/claude-sonnet",
                    "model_family": "closed_source",
                    "tool": "fs.delete",
                    "params_hash": "sha256:" + "b" * 64,
                    "args": {"paths": ["a.tmp", "b.tmp"]},
                    "reason": "both files",
                },
            ],
        }
    )
    assert "CONSENSUS DIVERGENCE" in rendered
    assert "open-1" in rendered
    assert "closed-1" in rendered
    assert "selected_agent_id" in rendered
