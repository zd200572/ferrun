"""Interactive Textual approval terminal (`ferrun-ui`) for Ferrun `ui.sock`.

Features:
- Displays L2 approval cards with risk level, consensus status, and 30s TTL
- Renders side-by-side highlighted `divergence_diff` multi-model proposals
- Keyboard shortcuts: `a` approve verified L2, `1`/`2`/`3` select diverged agent,
  `r` reject, `u` one-click rollback of the most recent snapshot
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any

from .client import FerrunUiClient, format_approval_request


def build_textual_app(endpoint: str) -> Any:
    """Lazily constructs the Textual App so non-TUI environments/tests can still import."""
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical
    from textual.widgets import Footer, Header, Static

    class FerrunApprovalApp(App[None]):
        TITLE = "Ferrun Zero-Trust Approval Terminal (ui.sock)"
        CSS = """
        #status-bar { height: 3; padding: 0 1; background: $boost; }
        #approval-area { height: 1fr; padding: 1; }
        .proposal-card {
            border: solid $accent;
            padding: 1;
            margin: 0 1;
            width: 1fr;
        }
        .diverged-card {
            border: double $warning;
            padding: 1;
            margin: 0 1;
            width: 1fr;
        }
        """
        BINDINGS = [
            Binding("a", "approve_verified", "Approve L2"),
            Binding("1", "select_agent_1", "Pick Agent #1"),
            Binding("2", "select_agent_2", "Pick Agent #2"),
            Binding("3", "select_agent_3", "Pick Agent #3"),
            Binding("r", "reject_current", "Reject"),
            Binding("u", "rollback_last", "Undo Last Snapshot"),
            Binding("q", "quit", "Quit"),
        ]

        def __init__(self, ui_endpoint: str) -> None:
            super().__init__()
            self._ui = FerrunUiClient(ui_endpoint)
            self._current: dict[str, Any] | None = None
            self._last_snapshot_id: str | None = None
            self._listener_task: asyncio.Task[None] | None = None

        def compose(self) -> ComposeResult:
            yield Header()
            yield Static("Connecting to ferrun-core ui.sock...", id="status-bar")
            yield Vertical(Static("Waiting for approval.requested events..."), id="approval-area")
            yield Footer()

        async def on_mount(self) -> None:
            await self._ui.connect()
            info = await self._ui.handshake()
            self._set_status(
                f"Connected to {info['server_name']} v{info['protocol_version']} "
                f"| workspace={info['workspace_root']}"
            )
            self._listener_task = asyncio.create_task(self._poll_approvals())

        async def on_unmount(self) -> None:
            if self._listener_task is not None:
                self._listener_task.cancel()
            await self._ui.close()

        def _set_status(self, msg: str) -> None:
            self.query_one("#status-bar", Static).update(msg)

        async def _poll_approvals(self) -> None:
            while True:
                req = await self._ui.approval_queue.get()
                self._current = req
                await self._render_current()

        async def _render_current(self) -> None:
            container = self.query_one("#approval-area", Vertical)
            await container.remove_children()
            if self._current is None:
                await container.mount(Static("No pending approvals. Waiting on ui.sock..."))
                return

            req = self._current
            header = Static(
                f"[bold]Approval ID:[/bold] {req['approval_id']}  |  "
                f"[bold]Task:[/bold] {req['task_id']}  |  "
                f"[bold]Risk:[/bold] {req['risk_level']}  |  "
                f"[bold]Consensus:[/bold] {req['consensus_status']}  |  "
                f"[bold]TTL:[/bold] {req.get('expires_in_sec', 30)}s"
            )
            await container.mount(header)

            divergence = req.get("divergence_diff") or []
            if divergence:
                cards = []
                for idx, entry in enumerate(divergence, start=1):
                    body = (
                        f"[bold yellow]#{idx} {entry['agent_id']}[/bold yellow] "
                        f"({entry['model_family']})\n"
                        f"Model: {entry['model_id']}\n"
                        f"Tool:  {entry['tool']}\n"
                        f"Hash:  {entry['params_hash'][:24]}...\n"
                        f"Args:  {json.dumps(entry['args'], ensure_ascii=False, indent=2)}\n"
                        f"Why:   {entry['reason']}"
                    )
                    cards.append(Static(body, classes="diverged-card"))
                await container.mount(Horizontal(*cards))
            else:
                body = (
                    f"[bold green]VERIFIED L2 PROPOSAL[/bold green]\n"
                    f"Tool:   {req.get('tool')}\n"
                    f"Args:   {json.dumps(req.get('args', {}), ensure_ascii=False, indent=2)}\n"
                    f"Reason: {req.get('reason')}"
                )
                await container.mount(Static(body, classes="proposal-card"))

        async def _submit(self, decision: str, selected_agent_id: str | None = None) -> None:
            if self._current is None:
                self._set_status("No pending approval to resolve.")
                return
            res = await self._ui.submit_approval(
                self._current["approval_id"],
                decision=decision,
                selected_agent_id=selected_agent_id,
            )
            if res.get("snapshot_id"):
                self._last_snapshot_id = res["snapshot_id"]
            self._set_status(f"Submitted {decision}: {json.dumps(res, ensure_ascii=False)}")
            self._current = None
            await self._render_current()

        async def action_approve_verified(self) -> None:
            if self._current and self._current.get("divergence_diff"):
                self._set_status("Consensus diverged: press 1, 2, or 3 to select an agent.")
                return
            await self._submit("approve")

        async def _pick_diverged(self, index: int) -> None:
            if not self._current:
                return
            diff = self._current.get("divergence_diff") or []
            if 0 <= index < len(diff):
                await self._submit("approve", selected_agent_id=diff[index]["agent_id"])

        async def action_select_agent_1(self) -> None:
            await self._pick_diverged(0)

        async def action_select_agent_2(self) -> None:
            await self._pick_diverged(1)

        async def action_select_agent_3(self) -> None:
            await self._pick_diverged(2)

        async def action_reject_current(self) -> None:
            await self._submit("reject")

        async def action_rollback_last(self) -> None:
            if not self._last_snapshot_id:
                self._set_status("No snapshot_id recorded in this session.")
                return
            res = await self._ui.rollback_snapshot(self._last_snapshot_id)
            self._set_status(f"Rollback result: {json.dumps(res, ensure_ascii=False)}")

    return FerrunApprovalApp(endpoint)


async def _fallback_plain_loop(endpoint: str) -> None:
    async with FerrunUiClient(endpoint) as ui:
        info = await ui.handshake()
        print(
            f"Connected to {info['server_name']} v{info['protocol_version']} "
            f"(workspace={info['workspace_root']})"
        )
        while True:
            req = await ui.approval_queue.get()
            print(format_approval_request(req))
            approval_id = req["approval_id"]
            divergence = req.get("divergence_diff") or []
            if divergence:
                choice = input("Enter selected_agent_id to approve (or 'reject'): ").strip()
                if choice.lower() in ("r", "reject", ""):
                    res = await ui.submit_approval(approval_id, "reject")
                else:
                    res = await ui.submit_approval(
                        approval_id, "approve", selected_agent_id=choice
                    )
            else:
                choice = input("Approve? [a/r]: ").strip().lower()
                decision = "approve" if choice in ("a", "y", "yes", "approve") else "reject"
                res = await ui.submit_approval(approval_id, decision)
            print("Result:", json.dumps(res, ensure_ascii=False))


def main() -> None:
    parser = argparse.ArgumentParser(description="Ferrun Textual Human Approval CLI (ui.sock)")
    parser.add_argument(
        "--endpoint",
        default="~/.ferrun/run/ui.sock",
        help="Unix socket path or tcp://host:port endpoint",
    )
    parser.add_argument("--plain", action="store_true", help="Use plain text fallback instead of Textual")
    sub = parser.add_subparsers(dest="cmd")
    rb = sub.add_parser("rollback", help="One-click rollback to a snapshot_id")
    rb.add_argument("snapshot_id")
    rb.add_argument("--reason", default="manual rollback via ui-cli")
    aud = sub.add_parser("audit", help="List recent audit entries")
    aud.add_argument("--task-id", default=None)
    aud.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()

    async def _run_subcmd() -> None:
        async with FerrunUiClient(args.endpoint) as ui:
            await ui.handshake()
            if args.cmd == "rollback":
                res = await ui.rollback_snapshot(args.snapshot_id, reason=args.reason)
            else:
                res = await ui.list_audit(task_id=args.task_id, limit=args.limit)
            print(json.dumps(res, indent=2, ensure_ascii=False))

    if args.cmd in ("rollback", "audit"):
        asyncio.run(_run_subcmd())
        return

    if args.plain:
        asyncio.run(_fallback_plain_loop(args.endpoint))
        return

    try:
        app = build_textual_app(args.endpoint)
        app.run()
    except ImportError:
        asyncio.run(_fallback_plain_loop(args.endpoint))


if __name__ == "__main__":
    main()
