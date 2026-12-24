"""Zero-privilege asyncio NDJSON JSON-RPC 2.0 client for Ferrun.

Supports Unix Domain Sockets (`~/.ferrun/run/brain.sock`) on POSIX systems and
loopback TCP (`tcp://127.0.0.1:7701`) for cross-platform Windows testing.
Never touches host files or spawns subprocesses.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

from .models import ConsensusMeta, DiffCandidate, RpcError, TaskProgressEvent

MAX_MESSAGE_BYTES = 4_194_304
PROTOCOL_VERSION = "1.0.0"

ProgressCallback = Callable[[TaskProgressEvent], Awaitable[None] | None]


class FerrunRpcClient:
    """Async NDJSON JSON-RPC 2.0 client connected to `ferrun-core`."""

    def __init__(
        self,
        endpoint: str | tuple[str, int],
        on_progress: ProgressCallback | None = None,
    ) -> None:
        self._endpoint = endpoint
        self._on_progress = on_progress
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._next_id = 1
        self._write_lock = asyncio.Lock()
        self.progress_events: list[TaskProgressEvent] = []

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
                fut.set_exception(ConnectionError("RPC connection closed"))
        self._pending.clear()

    async def __aenter__(self) -> FerrunRpcClient:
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
            # Server-pushed notification (no "id")
            if "id" not in msg and "method" in msg:
                await self._handle_notification(msg["method"], msg.get("params", {}))
                continue

            req_id = msg.get("id")
            fut = self._pending.pop(req_id, None)
            if fut is not None and not fut.done():
                fut.set_result(msg)

        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("RPC stream closed by peer"))
        self._pending.clear()

    async def _handle_notification(self, method: str, params: dict[str, Any]) -> None:
        if method == "task.progress":
            event = TaskProgressEvent(**params)
            self.progress_events.append(event)
            if self._on_progress is not None:
                res = self._on_progress(event)
                if asyncio.iscoroutine(res):
                    await res

    async def call(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if self._writer is None:
            raise RuntimeError("FerrunRpcClient is not connected")

        req_id = self._next_id
        self._next_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        }
        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        if len(encoded) > MAX_MESSAGE_BYTES:
            raise ValueError(f"RPC message exceeds {MAX_MESSAGE_BYTES} bytes")

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[req_id] = fut

        async with self._write_lock:
            self._writer.write(encoded)
            await self._writer.drain()

        resp = await fut
        if "error" in resp and resp["error"] is not None:
            err = resp["error"]
            raise RpcError(
                code=int(err["code"]),
                message=str(err.get("message", "RPC error")),
                data=err.get("data"),
            )
        return resp.get("result", {})

    async def handshake(self, client_name: str = "ferrun-brain") -> dict[str, Any]:
        return await self.call(
            "system.handshake",
            {"client_name": client_name, "protocol_version": PROTOCOL_VERSION},
        )

    async def propose_tool(
        self,
        task_id: str,
        tool: str,
        args: dict[str, Any],
        reason: str,
        force_verify: bool = False,
        consensus: ConsensusMeta | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "task_id": task_id,
            "tool": tool,
            "args": args,
            "reason": reason,
        }
        if force_verify:
            params["force_verify"] = True
        if consensus is not None:
            params["consensus"] = consensus.model_dump(mode="json")
        return await self.call("tool.propose", params)

    async def sandbox_exec(
        self,
        task_id: str,
        language: str,
        code: str,
        readonly_workspace: bool = True,
        timeout_sec: int | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "task_id": task_id,
            "language": language,
            "code": code,
            "readonly_workspace": readonly_workspace,
        }
        if timeout_sec is not None:
            params["timeout_sec"] = timeout_sec
        return await self.call("sandbox.exec", params)

    async def sandbox_diff_exec(
        self,
        task_id: str,
        group_id: str,
        language: str,
        candidates: list[DiffCandidate],
        timeout_sec: int | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "task_id": task_id,
            "group_id": group_id,
            "language": language,
            "candidates": [c.model_dump(mode="json") for c in candidates],
        }
        if timeout_sec is not None:
            params["timeout_sec"] = timeout_sec
        return await self.call("sandbox.diff_exec", params)

    async def audit_list(
        self, task_id: str | None = None, limit: int = 20
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if task_id is not None:
            params["task_id"] = task_id
        return await self.call("audit.list", params)
