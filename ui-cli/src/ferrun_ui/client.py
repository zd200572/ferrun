"""Async NDJSON RPC client for `ui.sock` and side-by-side divergence formatter."""

from __future__ import annotations

import asyncio
import json
from typing import Any

MAX_MESSAGE_BYTES = 4_194_304
PROTOCOL_VERSION = "1.0.0"


class UiRpcError(Exception):
    def __init__(self, code: int, message: str, data: dict[str, Any] | None = None) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.data = data or {}


def format_approval_request(params: dict[str, Any]) -> str:
    """Formats an `approval.requested` notification for terminal display,
    including side-by-side comparison columns when `divergence_diff` is present.
    """
    approval_id = params.get("approval_id", "unknown")
    task_id = params.get("task_id", "unknown")
    risk_level = params.get("risk_level", "L2")
    consensus_status = params.get("consensus_status", "unknown")
    expires_in = params.get("expires_in_sec", 30)

    lines = [
        "=" * 76,
        f"[FERRUN APPROVAL REQUIRED]  id={approval_id}  task={task_id}",
        f"Risk: {risk_level}  |  Consensus: {consensus_status}  |  TTL: {expires_in}s",
        "-" * 76,
    ]

    divergence = params.get("divergence_diff") or []
    if divergence:
        lines.append("CONSENSUS DIVERGENCE — SIDE-BY-SIDE PROPOSAL COMPARISON:")
        col_w = 36
        headers = [f"{d['agent_id']} ({d['model_family']})"[:col_w].ljust(col_w) for d in divergence]
        models = [f"model: {d['model_id']}"[:col_w].ljust(col_w) for d in divergence]
        tools = [f"tool:  {d['tool']}"[:col_w].ljust(col_w) for d in divergence]
        hashes = [f"hash:  {d['params_hash'][:22]}..."[:col_w].ljust(col_w) for d in divergence]
        reasons = [f"why:   {d['reason']}"[:col_w].ljust(col_w) for d in divergence]
        args_rows = [
            f"args:  {json.dumps(d['args'], ensure_ascii=False)}"[:col_w].ljust(col_w)
            for d in divergence
        ]
        lines.append(" | ".join(headers))
        lines.append("-" * 76)
        lines.append(" | ".join(models))
        lines.append(" | ".join(tools))
        lines.append(" | ".join(hashes))
        lines.append(" | ".join(args_rows))
        lines.append(" | ".join(reasons))
        lines.append("-" * 76)
        agent_ids = ", ".join(d["agent_id"] for d in divergence)
        lines.append(f"Action: approve by specifying selected_agent_id ({agent_ids}) or reject.")
    else:
        lines.append(f"Tool:   {params.get('tool', 'N/A')}")
        lines.append(f"Args:   {json.dumps(params.get('args', {}), ensure_ascii=False)}")
        lines.append(f"Reason: {params.get('reason', 'N/A')}")
        lines.append("-" * 76)
        lines.append("Action: [a]pprove / [r]eject")

    lines.append("=" * 76)
    return "\n".join(lines)


class FerrunUiClient:
    """Async NDJSON RPC client connecting exclusively to `ui.sock`."""

    def __init__(self, endpoint: str | tuple[str, int]) -> None:
        self._endpoint = endpoint
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._next_id = 1
        self._write_lock = asyncio.Lock()
        self.approval_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.progress_events: list[dict[str, Any]] = []

    async def connect(self) -> None:
        if isinstance(self._endpoint, tuple):
            host, port = self._endpoint
            self._reader, self._writer = await asyncio.open_connection(
                host, port, limit=MAX_MESSAGE_BYTES
            )
        elif self._endpoint.startswith("tcp://"):
            host_port = self._endpoint.removeprefix("tcp://")
            host, port_s = host_port.rsplit(":", 1)
            self._reader, self._writer = await asyncio.open_connection(
                host, int(port_s), limit=MAX_MESSAGE_BYTES
            )
        else:
            if not hasattr(asyncio, "open_unix_connection"):
                raise RuntimeError(
                    "Unix domain sockets are unavailable on this OS; pass tcp://host:port"
                )
            self._reader, self._writer = await asyncio.open_unix_connection(
                self._endpoint, limit=MAX_MESSAGE_BYTES
            )
        self._reader_task = asyncio.create_task(self._read_loop())

    async def close(self) -> None:
        if self._reader_task is not None:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except asyncio.CancelledError:
                pass
            self._reader_task = None
        if self._writer is not None:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
            self._reader = None
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("UI RPC connection closed"))
        self._pending.clear()

    async def __aenter__(self) -> FerrunUiClient:
        await self.connect()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def _read_loop(self) -> None:
        assert self._reader is not None
        while True:
            raw = await self._reader.readline()
            if not raw:
                break
            line = raw.decode("utf-8").strip()
            if not line:
                continue
            msg = json.loads(line)
            if "id" not in msg and "method" in msg:
                method = msg["method"]
                params = msg.get("params", {})
                if method == "approval.requested":
                    await self.approval_queue.put(params)
                elif method == "task.progress":
                    self.progress_events.append(params)
                continue
            fut = self._pending.pop(msg.get("id"), None)
            if fut is not None and not fut.done():
                fut.set_result(msg)

    async def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if self._writer is None:
            raise RuntimeError("FerrunUiClient is not connected")
        req_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[req_id] = fut

        async with self._write_lock:
            self._writer.write(encoded)
            await self._writer.drain()

        resp = await fut
        if "error" in resp and resp["error"] is not None:
            err = resp["error"]
            raise UiRpcError(int(err["code"]), str(err.get("message", "")), err.get("data"))
        return resp.get("result", {})

    async def handshake(self) -> dict[str, Any]:
        return await self.call(
            "system.handshake",
            {"client_name": "ferrun-ui-cli", "protocol_version": PROTOCOL_VERSION},
        )

    async def submit_approval(
        self,
        approval_id: str,
        decision: str,
        selected_agent_id: str | None = None,
        reviewer_note: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "approval_id": approval_id,
            "decision": decision,
        }
        if selected_agent_id is not None:
            params["selected_agent_id"] = selected_agent_id
        if reviewer_note is not None:
            params["reviewer_note"] = reviewer_note
        return await self.call("approval.submit", params)

    async def rollback_snapshot(
        self, snapshot_id: str, reason: str = "user rollback via ui-cli"
    ) -> dict[str, Any]:
        return await self.call(
            "snapshot.rollback",
            {"snapshot_id": snapshot_id, "reason": reason},
        )

    async def list_audit(self, task_id: str | None = None, limit: int = 20) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if task_id is not None:
            params["task_id"] = task_id
        return await self.call("audit.list", params)
