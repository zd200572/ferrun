"""Zero-privilege task planner and blind-isolated parallel consensus scheduler.

Enforces:
- Hard 8-step circuit breaker (`max_steps = 8`)
- Single-model fast path for L0/L1
- Blind-isolated parallel consensus for L2 or `--verify` (`verify=True`)
- Dual-sandbox differential execution (`sandbox.diff_exec`) for code generation
- Immediate halt on `-32001 POLICY_DENIED` and human-review suspension on `-32005`
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import Any

from .models import (
    ConsensusMeta,
    ConsensusStatus,
    DiffCandidate,
    DivergenceEntry,
    RiskLevel,
    RpcError,
    ToolProposal,
)
from .router import ModelProvider, ModelRouter
from .rpc_client import FerrunRpcClient


class MaxStepsExceededError(RuntimeError):
    """Raised when a task hits the hard max_task_steps (8) circuit breaker."""


@dataclass
class PlannerOutcome:
    status: str  # executed | needs_approval | awaiting_human_selection | denied | quorum_failed
    risk_level: str | None = None
    consensus_status: str | None = None
    approval_id: str | None = None
    snapshot_id: str | None = None
    output: Any = None
    divergence_diff: list[DivergenceEntry] = field(default_factory=list)
    error_code: int | None = None
    error_message: str | None = None


class FerrunPlanner:
    """Orchestrates agent steps over `brain.sock` without local host privileges."""

    def __init__(
        self,
        rpc: FerrunRpcClient,
        router: ModelRouter,
        max_steps: int = 8,
    ) -> None:
        self._rpc = rpc
        self._router = router
        self._max_steps = max_steps
        self._available_tools: list[dict[str, Any]] = []
        self._step_counts: dict[str, int] = {}

    async def initialize(self) -> dict[str, Any]:
        info = await self._rpc.handshake("ferrun-brain")
        self._available_tools = list(info.get("tools", []))
        return info

    def _increment_step(self, task_id: str) -> int:
        count = self._step_counts.get(task_id, 0) + 1
        if count > self._max_steps:
            raise MaxStepsExceededError(
                f"Task '{task_id}' exceeded max_task_steps ({self._max_steps})"
            )
        self._step_counts[task_id] = count
        return count

    def _tool_risk_from_catalog(self, tool_name: str, fallback: RiskLevel) -> RiskLevel:
        for entry in self._available_tools:
            if entry.get("name") == tool_name:
                return RiskLevel(entry["risk_level"])
        return fallback

    async def run_step(
        self,
        task_id: str,
        prompt: str,
        verify: bool = False,
        quorum_size: int = 2,
    ) -> PlannerOutcome:
        """Executes one planning step with automatic L2 / `--verify` blind consensus."""
        self._increment_step(task_id)

        # Fast-path probe with primary model unless verify is forced up front.
        if not verify:
            fast = self._router.fast_provider()
            proposal = await fast.propose_tool(prompt, self._available_tools)
            risk = self._tool_risk_from_catalog(proposal.tool, proposal.estimated_risk)
            if risk in (RiskLevel.L0, RiskLevel.L1):
                return await self._submit_single(task_id, proposal)

        # L2 or --verify: launch blind-isolated parallel heterogeneous panel.
        return await self.run_blind_consensus(
            task_id=task_id,
            prompt=prompt,
            force_verify=verify,
            quorum_size=quorum_size,
        )

    async def _submit_single(self, task_id: str, proposal: ToolProposal) -> PlannerOutcome:
        try:
            res = await self._rpc.propose_tool(
                task_id=task_id,
                tool=proposal.tool,
                args=proposal.args,
                reason=proposal.reason,
            )
            return PlannerOutcome(
                status=res.get("status", "executed"),
                risk_level=res.get("risk_level"),
                consensus_status=res.get("consensus_status"),
                approval_id=res.get("approval_id"),
                snapshot_id=res.get("snapshot_id"),
                output=res.get("output"),
            )
        except RpcError as exc:
            return self._outcome_from_rpc_error(exc)

    async def run_blind_consensus(
        self,
        task_id: str,
        prompt: str,
        force_verify: bool = False,
        quorum_size: int = 2,
    ) -> PlannerOutcome:
        """Runs heterogeneous models concurrently with strict blind isolation.

        Each provider receives ONLY the raw `prompt` and `available_tools` — never
        seeing any peer model's output — then submits its own `tool.propose` carrying
        matching `group_id` and `blind_isolated=True`.
        """
        panel = self._router.consensus_panel(quorum_size=quorum_size)
        group_id = f"grp-{uuid.uuid4().hex[:12]}"

        # Blind concurrent inference: zero cross-agent context sharing.
        proposals: list[tuple[ModelProvider, ToolProposal]] = list(
            zip(
                panel,
                await asyncio.gather(
                    *(p.propose_tool(prompt, self._available_tools) for p in panel)
                ),
            )
        )

        last_result: dict[str, Any] | None = None
        for provider, proposal in proposals:
            meta = ConsensusMeta(
                group_id=group_id,
                agent_id=provider.spec.agent_id,
                model_id=provider.spec.model_id,
                model_family=provider.spec.model_family,
                quorum_size=len(panel),
                blind_isolated=True,
            )
            try:
                last_result = await self._rpc.propose_tool(
                    task_id=task_id,
                    tool=proposal.tool,
                    args=proposal.args,
                    reason=proposal.reason,
                    force_verify=force_verify,
                    consensus=meta,
                )
            except RpcError as exc:
                return self._outcome_from_rpc_error(exc)

        assert last_result is not None
        return PlannerOutcome(
            status=last_result.get("status", "needs_approval"),
            risk_level=last_result.get("risk_level"),
            consensus_status=last_result.get("consensus_status", ConsensusStatus.VERIFIED.value),
            approval_id=last_result.get("approval_id"),
            snapshot_id=last_result.get("snapshot_id"),
            output=last_result.get("output"),
        )

    async def run_diff_exec(
        self,
        task_id: str,
        prompt: str,
        language: str = "python3",
        quorum_size: int = 2,
        timeout_sec: int | None = None,
    ) -> dict[str, Any]:
        """Generates candidate scripts blindly from heterogeneous models and submits
        them to `sandbox.diff_exec` for deterministic stdout SHA-256 comparison.
        """
        self._increment_step(task_id)
        panel = self._router.consensus_panel(quorum_size=quorum_size)
        group_id = f"diff-{uuid.uuid4().hex[:12]}"

        scripts = await asyncio.gather(*(p.generate_code(prompt, language) for p in panel))
        candidates = [
            DiffCandidate(
                agent_id=p.spec.agent_id,
                model_id=p.spec.model_id,
                model_family=p.spec.model_family,
                code=code,
            )
            for p, code in zip(panel, scripts)
        ]
        return await self._rpc.sandbox_diff_exec(
            task_id=task_id,
            group_id=group_id,
            language=language,
            candidates=candidates,
            timeout_sec=timeout_sec,
        )

    @staticmethod
    def _outcome_from_rpc_error(exc: RpcError) -> PlannerOutcome:
        if exc.code == RpcError.POLICY_DENIED:
            return PlannerOutcome(
                status="denied",
                error_code=exc.code,
                error_message=exc.message,
            )
        if exc.code == RpcError.CONSENSUS_DIVERGENCE:
            raw_diff = exc.data.get("divergence_diff", [])
            entries = [DivergenceEntry.model_validate(d) for d in raw_diff]
            return PlannerOutcome(
                status="awaiting_human_selection",
                risk_level=exc.data.get("risk_level", RiskLevel.L2.value),
                consensus_status=ConsensusStatus.DIVERGED.value,
                approval_id=exc.data.get("approval_id"),
                divergence_diff=entries,
                error_code=exc.code,
                error_message=exc.message,
            )
        if exc.code == RpcError.CONSENSUS_QUORUM_FAILED:
            return PlannerOutcome(
                status="quorum_failed",
                consensus_status=ConsensusStatus.QUORUM_FAILED.value,
                error_code=exc.code,
                error_message=exc.message,
            )
        return PlannerOutcome(
            status="denied",
            error_code=exc.code,
            error_message=exc.message,
        )
