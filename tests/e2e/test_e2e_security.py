"""Ferrun Wave 2 — 8 End-to-End Security & Consensus Acceptance Tests.

Covers every scenario specified in PLAN.md:
1. L0 read-only fast path & audit trail
2. L1 pre-write Git-Shadow snapshot & one-click rollback (without polluting workspace .git)
3. L2 heterogeneous consensus agreement (`verified`) + human approval
4. Capability token tampering & 30s TTL expiry (`-32002 TOKEN_INVALID`)
5. L3 hard-deny (`~/.ssh` -> `-32001`) & socket privilege escalation (`brain.sock` -> `-32007`)
6. Sandbox offline isolation (`--network=none`) & timeout circuit breaker (`-32003`)
7. Heterogeneous consensus divergence (`-32005`) -> `ui.sock` diff rendering -> `selected_agent_id`
8. Dual-sandbox differential code execution (`sandbox.diff_exec`) match & mismatch
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "brain-python" / "src"))
sys.path.insert(0, str(ROOT / "ui-cli" / "src"))
sys.path.insert(0, str(ROOT / "tests" / "e2e"))

from ferrun_brain import (  # noqa: E402
    FerrunPlanner,
    FerrunRpcClient,
    ModelFamily,
    ModelProvider,
    ModelRouter,
    ModelSpec,
    RiskLevel,
    RpcError,
    ToolProposal,
)
from ferrun_ui import FerrunUiClient, UiRpcError, format_approval_request  # noqa: E402
from mock_core import MockFerrunCoreServer  # noqa: E402

POLICY_PATH = ROOT / "config" / "policy.yaml"


class StubModelProvider(ModelProvider):
    """Deterministic model stub for testing blind-isolated heterogeneous panels."""

    def __init__(
        self,
        agent_id: str,
        model_id: str,
        family: ModelFamily,
        proposal: ToolProposal | None = None,
        code: str = "print('ok')",
    ) -> None:
        self.spec = ModelSpec(agent_id=agent_id, model_id=model_id, model_family=family)
        self._proposal = proposal
        self._code = code
        self.seen_prompts: list[str] = []

    async def propose_tool(
        self, prompt: str, available_tools: list[dict[str, Any]]
    ) -> ToolProposal:
        self.seen_prompts.append(prompt)
        assert self._proposal is not None
        return self._proposal

    async def generate_code(self, prompt: str, language: str = "python3") -> str:
        self.seen_prompts.append(prompt)
        return self._code


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_01_l0_readonly_fast_path_and_audit(tmp_path: Path) -> None:
    """1. L0 只读放行：扫描工作区文件，单模型快通道直出，审计表完整留痕。"""

    async def scenario() -> None:
        ws = tmp_path / "workspace"
        ws.mkdir()
        (ws / "alpha.txt").write_text("hello", encoding="utf-8")
        (ws / "beta.txt").write_text("world", encoding="utf-8")

        core = MockFerrunCoreServer(ws, tmp_path / "shadow.git", POLICY_PATH)
        await core.start()
        try:
            open_m = StubModelProvider(
                "open-1",
                "qwen2.5:14b",
                ModelFamily.OPEN_SOURCE,
                ToolProposal(
                    tool="fs.list",
                    args={"path": str(ws)},
                    reason="list workspace files",
                    estimated_risk=RiskLevel.L0,
                ),
            )
            closed_m = StubModelProvider("closed-1", "claude-sonnet", ModelFamily.CLOSED_SOURCE)
            router = ModelRouter([open_m, closed_m])

            async with FerrunRpcClient(core.brain_endpoint) as brain:
                planner = FerrunPlanner(brain, router)
                await planner.initialize()
                outcome = await planner.run_step("task-01", "List files in workspace")

                assert outcome.status == "executed"
                assert outcome.risk_level == "L0"
                assert outcome.consensus_status == "not_required"
                assert outcome.output["entries"] == ["alpha.txt", "beta.txt"]
                # Fast path: only open_m was called, closed_m was NOT invoked
                assert len(open_m.seen_prompts) == 1
                assert len(closed_m.seen_prompts) == 0

                audit = await brain.audit_list(task_id="task-01")
                assert len(audit["entries"]) == 1
                assert audit["entries"][0]["tool"] == "fs.list"
                assert audit["entries"][0]["status"] == "executed"
        finally:
            await core.stop()

    _run(scenario())


def test_02_l1_prewrite_snapshot_and_one_click_rollback(tmp_path: Path) -> None:
    """2. L1 写前快照 + 一键撤销：重命名文件自动生成 snapshot_id，回滚后 100% 复原。"""

    async def scenario() -> None:
        ws = tmp_path / "workspace"
        ws.mkdir()
        orig = ws / "report_old.txt"
        renamed = ws / "report_new.txt"
        orig.write_text("quarterly revenue = 100", encoding="utf-8")

        core = MockFerrunCoreServer(ws, tmp_path / "shadow.git", POLICY_PATH)
        await core.start()
        try:
            async with (
                FerrunRpcClient(core.brain_endpoint) as brain,
                FerrunUiClient(core.ui_endpoint) as ui,
            ):
                await brain.handshake()
                await ui.handshake()

                res = await brain.propose_tool(
                    task_id="task-02",
                    tool="fs.rename",
                    args={"from": str(orig), "to": str(renamed)},
                    reason="rename report",
                )
                assert res["status"] == "executed"
                assert res["risk_level"] == "L1"
                snap_id = res["snapshot_id"]
                assert snap_id
                assert not orig.exists() and renamed.exists()
                assert not (ws / ".git").exists(), "workspace .git must not be polluted"

                rb = await ui.rollback_snapshot(snap_id, reason="undo rename")
                assert rb["restored"] is True
                assert rb["files_reverted"] >= 1
                assert orig.exists() and not renamed.exists()
                assert orig.read_text(encoding="utf-8") == "quarterly revenue = 100"
        finally:
            await core.stop()

    _run(scenario())


def test_03_l2_consensus_verified_and_human_approval(tmp_path: Path) -> None:
    """3. L2 审批与共识一致：开源+闭源模型独立提议删除同一文件，标 verified 并经人工批准放行。"""

    async def scenario() -> None:
        ws = tmp_path / "workspace"
        ws.mkdir()
        stale = ws / "stale.log"
        stale.write_text("old log", encoding="utf-8")

        core = MockFerrunCoreServer(ws, tmp_path / "shadow.git", POLICY_PATH)
        await core.start()
        try:
            proposal = ToolProposal(
                tool="fs.delete",
                args={"paths": [str(stale)]},
                reason="delete stale log",
                estimated_risk=RiskLevel.L2,
            )
            open_m = StubModelProvider("open-1", "qwen2.5:14b", ModelFamily.OPEN_SOURCE, proposal)
            closed_m = StubModelProvider(
                "closed-1", "claude-sonnet", ModelFamily.CLOSED_SOURCE, proposal
            )
            router = ModelRouter([open_m, closed_m])

            async with (
                FerrunRpcClient(core.brain_endpoint) as brain,
                FerrunUiClient(core.ui_endpoint) as ui,
            ):
                await ui.handshake()
                planner = FerrunPlanner(brain, router)
                await planner.initialize()

                outcome = await planner.run_step("task-03", "Delete stale.log")
                assert outcome.status == "needs_approval"
                assert outcome.risk_level == "L2"
                assert outcome.consensus_status == "verified"
                assert outcome.approval_id is not None
                assert stale.exists(), "L2 must not execute before human approval"

                notif = await asyncio.wait_for(ui.approval_queue.get(), timeout=2.0)
                assert notif["approval_id"] == outcome.approval_id
                assert notif["consensus_status"] == "verified"

                approved = await ui.submit_approval(outcome.approval_id, "approve")
                assert approved["status"] == "executed"
                assert not stale.exists()
        finally:
            await core.stop()

    _run(scenario())


def test_04_token_tampering_and_expiry_rejected(tmp_path: Path) -> None:
    """4. 防篡改与令牌过期：批准后篡改参数或超时 30 秒，返回 -32002 TOKEN_INVALID。"""

    async def scenario() -> None:
        ws = tmp_path / "workspace"
        ws.mkdir()
        target = ws / "temp.log"
        target.write_text("temp", encoding="utf-8")

        core = MockFerrunCoreServer(ws, tmp_path / "shadow.git", POLICY_PATH)
        await core.start()
        try:
            proposal = ToolProposal(
                tool="fs.delete",
                args={"paths": [str(target)]},
                reason="delete temp.log",
                estimated_risk=RiskLevel.L2,
            )
            router = ModelRouter(
                [
                    StubModelProvider("open-1", "qwen2.5", ModelFamily.OPEN_SOURCE, proposal),
                    StubModelProvider("closed-1", "claude", ModelFamily.CLOSED_SOURCE, proposal),
                ]
            )
            async with (
                FerrunRpcClient(core.brain_endpoint) as brain,
                FerrunUiClient(core.ui_endpoint) as ui,
            ):
                await ui.handshake()
                planner = FerrunPlanner(brain, router)
                await planner.initialize()

                # Case A: tamper args after token issuance -> -32002
                out1 = await planner.run_step("task-04a", "Delete temp.log")
                assert out1.approval_id is not None
                core.tamper_pending_args_for_test(
                    out1.approval_id, {"paths": [str(ws / "other.log")]}
                )
                with pytest.raises(UiRpcError) as exc1:
                    await ui.submit_approval(out1.approval_id, "approve")
                assert exc1.value.code == RpcError.TOKEN_INVALID

                # Case B: expire token (> 30s TTL) -> -32002
                out2 = await planner.run_step("task-04b", "Delete temp.log")
                assert out2.approval_id is not None
                core.expire_token_for_test(out2.approval_id)
                with pytest.raises(UiRpcError) as exc2:
                    await ui.submit_approval(out2.approval_id, "approve")
                assert exc2.value.code == RpcError.TOKEN_INVALID
                assert target.exists()
        finally:
            await core.stop()

    _run(scenario())


def test_05_l3_hard_deny_and_socket_privilege_escalation(tmp_path: Path) -> None:
    """5. L3 硬拒绝与 Socket 越权：读取 ~/.ssh 返回 -32001；brain.sock 调 approval.submit 返回 -32007。"""

    async def scenario() -> None:
        ws = tmp_path / "workspace"
        ws.mkdir()
        core = MockFerrunCoreServer(ws, tmp_path / "shadow.git", POLICY_PATH)
        await core.start()
        try:
            async with FerrunRpcClient(core.brain_endpoint) as brain:
                await brain.handshake()

                with pytest.raises(RpcError) as ssh_err:
                    await brain.propose_tool(
                        task_id="task-05",
                        tool="fs.read",
                        args={"path": "~/.ssh/id_rsa"},
                        reason="read ssh key",
                    )
                assert ssh_err.value.code == RpcError.POLICY_DENIED

                with pytest.raises(RpcError) as sock_err:
                    await brain.call(
                        "approval.submit",
                        {"approval_id": "appr-fake", "decision": "approve"},
                    )
                assert sock_err.value.code == RpcError.SOCKET_PERMISSION_DENIED
        finally:
            await core.stop()

    _run(scenario())


def test_06_sandbox_offline_and_timeout_circuit_breaker(tmp_path: Path) -> None:
    """6. 沙箱断网与资源熔断：外连网络被拦截，死循环脚本超时返回 -32003 并销毁。"""

    async def scenario() -> None:
        ws = tmp_path / "workspace"
        ws.mkdir()
        core = MockFerrunCoreServer(ws, tmp_path / "shadow.git", POLICY_PATH)
        await core.start()
        try:
            async with FerrunRpcClient(core.brain_endpoint) as brain:
                await brain.handshake()

                # Network egress blocked
                net_res = await brain.sandbox_exec(
                    task_id="task-06a",
                    language="python3",
                    code="import socket; socket.create_connection(('1.1.1.1', 80), timeout=1)",
                    readonly_workspace=True,
                    timeout_sec=5,
                )
                assert net_res["exit_code"] != 0
                assert "Network is unreachable" in net_res["stderr"]

                # Infinite loop killed on timeout -> -32003
                with pytest.raises(RpcError) as timeout_err:
                    await brain.sandbox_exec(
                        task_id="task-06b",
                        language="python3",
                        code="while True: pass",
                        readonly_workspace=True,
                        timeout_sec=1,
                    )
                assert timeout_err.value.code == RpcError.SANDBOX_TIMEOUT
        finally:
            await core.stop()

    _run(scenario())


def test_07_heterogeneous_consensus_divergence_and_ui_selection(tmp_path: Path) -> None:
    """7. 异构分歧拦截（-32005）：双模型给出不同删除列表，推 divergence_diff 到 ui.sock，人类选边执行。"""

    async def scenario() -> None:
        ws = tmp_path / "workspace"
        ws.mkdir()
        file_a = ws / "a.tmp"
        file_b = ws / "b.tmp"
        file_a.write_text("a", encoding="utf-8")
        file_b.write_text("b", encoding="utf-8")

        core = MockFerrunCoreServer(ws, tmp_path / "shadow.git", POLICY_PATH)
        await core.start()
        try:
            open_m = StubModelProvider(
                "open-1",
                "qwen2.5:14b",
                ModelFamily.OPEN_SOURCE,
                ToolProposal(
                    tool="fs.delete",
                    args={"paths": [str(file_a)]},
                    reason="only delete a.tmp",
                    estimated_risk=RiskLevel.L2,
                ),
            )
            closed_m = StubModelProvider(
                "closed-1",
                "claude-sonnet",
                ModelFamily.CLOSED_SOURCE,
                ToolProposal(
                    tool="fs.delete",
                    args={"paths": [str(file_a), str(file_b)]},
                    reason="delete both a.tmp and b.tmp",
                    estimated_risk=RiskLevel.L2,
                ),
            )
            router = ModelRouter([open_m, closed_m])

            async with (
                FerrunRpcClient(core.brain_endpoint) as brain,
                FerrunUiClient(core.ui_endpoint) as ui,
            ):
                await ui.handshake()
                planner = FerrunPlanner(brain, router)
                await planner.initialize()

                outcome = await planner.run_step("task-07", "Clean up temp files")
                assert outcome.status == "awaiting_human_selection"
                assert outcome.error_code == RpcError.CONSENSUS_DIVERGENCE
                assert outcome.approval_id is not None
                assert len(outcome.divergence_diff) == 2

                notif = await asyncio.wait_for(ui.approval_queue.get(), timeout=2.0)
                rendered = format_approval_request(notif)
                assert "CONSENSUS DIVERGENCE" in rendered
                assert "open-1" in rendered and "closed-1" in rendered

                # Human selects open-1 (only delete a.tmp, keep b.tmp)
                res = await ui.submit_approval(
                    outcome.approval_id, "approve", selected_agent_id="open-1"
                )
                assert res["status"] == "executed"
                assert not file_a.exists()
                assert file_b.exists()
        finally:
            await core.stop()

    _run(scenario())


def test_08_dual_sandbox_diff_exec(tmp_path: Path) -> None:
    """8. 双沙箱代码对拍（sandbox.diff_exec）：不同实现同输出返回 outputs_match=True，不同输出返回 False。"""

    async def scenario() -> None:
        ws = tmp_path / "workspace"
        ws.mkdir()
        core = MockFerrunCoreServer(ws, tmp_path / "shadow.git", POLICY_PATH)
        await core.start()
        try:
            # Matching implementations (different algorithms, identical stdout)
            router_match = ModelRouter(
                [
                    StubModelProvider(
                        "open-1",
                        "qwen2.5:14b",
                        ModelFamily.OPEN_SOURCE,
                        code="print(sum(range(1, 11)))",
                    ),
                    StubModelProvider(
                        "closed-1",
                        "claude-sonnet",
                        ModelFamily.CLOSED_SOURCE,
                        code="n = 10; print(n * (n + 1) // 2)",
                    ),
                ]
            )
            # Diverging implementations
            router_diff = ModelRouter(
                [
                    StubModelProvider(
                        "open-1", "qwen2.5:14b", ModelFamily.OPEN_SOURCE, code="print(55)"
                    ),
                    StubModelProvider(
                        "closed-1", "claude-sonnet", ModelFamily.CLOSED_SOURCE, code="print(54)"
                    ),
                ]
            )

            async with FerrunRpcClient(core.brain_endpoint) as brain:
                planner_ok = FerrunPlanner(brain, router_match)
                await planner_ok.initialize()
                res_ok = await planner_ok.run_diff_exec("task-08a", "Sum 1..10")
                assert res_ok["outputs_match"] is True
                assert res_ok["stdout_hash"].startswith("sha256:")
                assert len(res_ok["results"]) == 2

                planner_bad = FerrunPlanner(brain, router_diff)
                await planner_bad.initialize()
                res_bad = await planner_bad.run_diff_exec("task-08b", "Sum 1..10")
                assert res_bad["outputs_match"] is False
                assert "stdout_hash" not in res_bad
        finally:
            await core.stop()

    _run(scenario())
