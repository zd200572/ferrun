"""Unit tests for `ferrun_brain` (router, 8-step circuit breaker, and zero-privilege AST check)."""

from __future__ import annotations

import ast
import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

BRAIN_SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(BRAIN_SRC))

from ferrun_brain import (  # noqa: E402
    FerrunPlanner,
    MaxStepsExceededError,
    ModelFamily,
    ModelProvider,
    ModelRouter,
    ModelSpec,
    RiskLevel,
    ToolProposal,
)


class _DummyProvider(ModelProvider):
    def __init__(self, agent_id: str, family: ModelFamily) -> None:
        self.spec = ModelSpec(agent_id=agent_id, model_id=f"{agent_id}-m", model_family=family)

    async def propose_tool(
        self, prompt: str, available_tools: list[dict[str, Any]]
    ) -> ToolProposal:
        return ToolProposal(tool="fs.list", args={}, reason="list", estimated_risk=RiskLevel.L0)

    async def generate_code(self, prompt: str, language: str = "python3") -> str:
        return "print(1)"


class _FakeRpc:
    async def handshake(self, client_name: str = "ferrun-brain") -> dict[str, Any]:
        return {"tools": [{"name": "fs.list", "risk_level": "L0", "description": "list"}]}

    async def propose_tool(self, **kwargs: Any) -> dict[str, Any]:
        return {"status": "executed", "risk_level": "L0", "consensus_status": "not_required"}


def test_router_enforces_heterogeneous_panel() -> None:
    open_only = ModelRouter([_DummyProvider("o1", ModelFamily.OPEN_SOURCE)])
    with pytest.raises(ValueError, match="open_source and 1 closed_source"):
        open_only.consensus_panel()

    mixed = ModelRouter(
        [
            _DummyProvider("o1", ModelFamily.OPEN_SOURCE),
            _DummyProvider("c1", ModelFamily.CLOSED_SOURCE),
        ]
    )
    panel = mixed.consensus_panel(2)
    assert {p.spec.model_family for p in panel} == {
        ModelFamily.OPEN_SOURCE,
        ModelFamily.CLOSED_SOURCE,
    }


def test_planner_enforces_8_step_circuit_breaker() -> None:
    async def scenario() -> None:
        router = ModelRouter(
            [
                _DummyProvider("o1", ModelFamily.OPEN_SOURCE),
                _DummyProvider("c1", ModelFamily.CLOSED_SOURCE),
            ]
        )
        planner = FerrunPlanner(_FakeRpc(), router, max_steps=8)  # type: ignore[arg-type]
        await planner.initialize()
        for _ in range(8):
            out = await planner.run_step("task-loop", "scan")
            assert out.status == "executed"
        with pytest.raises(MaxStepsExceededError):
            await planner.run_step("task-loop", "step 9 must trip circuit breaker")

    asyncio.run(scenario())


def test_zero_privilege_no_subprocess_or_direct_file_io() -> None:
    """Enforce architecture red line: ferrun_brain must never import subprocess or call open()."""
    for py_file in (BRAIN_SRC / "ferrun_brain").glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "subprocess", f"subprocess forbidden in {py_file.name}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "subprocess", f"subprocess forbidden in {py_file.name}"
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "open", f"direct open() forbidden in {py_file.name}"
