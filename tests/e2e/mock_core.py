"""Protocol-faithful Reference/Mock `ferrun-core` dual-socket server for E2E testing.

Implements the exact Wave 0 contract (`proto/rpc-schema.json` + `config/policy.yaml`):
- Dual isolated endpoints (`brain` vs `ui`) with strict `-32007 SOCKET_PERMISSION_DENIED`
- Deterministic L0-L3 policy enforcement (`-32001 POLICY_DENIED`)
- HMAC-SHA256 + params SHA-256 + 30s TTL single-use capability tokens (`-32002 TOKEN_INVALID`)
- Real Git-Shadow snapshot & rollback in an isolated temporary directory (`-32004`)
- Heterogeneous consensus arbiter (`verified`, `-32005 CONSENSUS_DIVERGENCE`, `-32006`)
- Hardened sandbox execution & dual-sandbox `sandbox.diff_exec` (`-32003 SANDBOX_TIMEOUT`)
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

BRAIN_ALLOWED = {
    "system.handshake",
    "tool.propose",
    "sandbox.exec",
    "sandbox.diff_exec",
    "audit.list",
}
UI_ALLOWED = {
    "system.handshake",
    "approval.submit",
    "snapshot.rollback",
    "audit.list",
}


def canonical_params_hash(tool: str, args: dict[str, Any]) -> str:
    payload = json.dumps({"tool": tool, "args": args}, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _norm(p: str) -> str:
    return p.replace("\\", "/")


def _glob_match(pattern: str, text: str) -> bool:
    p = _norm(pattern)
    t = _norm(text)
    if p.endswith("/**"):
        prefix = p[:-3]
        return t == prefix or t.startswith(prefix + "/")
    if p.startswith("**/"):
        suffix = p[3:]
        if suffix.endswith(".*"):
            base = suffix[:-2]
            return t.rsplit("/", 1)[-1].startswith(base + ".")
        return t == suffix or t.endswith("/" + suffix)
    return p == t


@dataclass
class _CapToken:
    token_id: str
    approval_id: str
    tool: str
    params_hash: str
    signature: str
    issued_at: float
    ttl: float
    consumed: bool = False


@dataclass
class _PendingApproval:
    approval_id: str
    task_id: str
    risk_level: str
    consensus_status: str
    tool: str | None = None
    args: dict[str, Any] | None = None
    reason: str | None = None
    divergence_diff: list[dict[str, Any]] = field(default_factory=list)


class MockFerrunCoreServer:
    """Dual-endpoint NDJSON JSON-RPC 2.0 server backed by real Git-Shadow snapshots."""

    def __init__(self, workspace_root: Path, shadow_git_dir: Path, policy_path: Path) -> None:
        self.workspace_root = workspace_root.resolve()
        self.shadow_git_dir = shadow_git_dir.resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.shadow_git_dir.mkdir(parents=True, exist_ok=True)

        with open(policy_path, encoding="utf-8") as f:
            self.config = yaml.safe_load(f)

        self._hmac_secret = secrets.token_bytes(32)
        self._tokens: dict[str, _CapToken] = {}
        self._pending_approvals: dict[str, _PendingApproval] = {}
        self._consensus_groups: dict[str, list[dict[str, Any]]] = {}
        self.audit_entries: list[dict[str, Any]] = []
        self._ui_writers: set[asyncio.StreamWriter] = set()
        self._brain_writers: set[asyncio.StreamWriter] = set()
        self._brain_server: asyncio.AbstractServer | None = None
        self._ui_server: asyncio.AbstractServer | None = None
        self.brain_endpoint: tuple[str, int] | None = None
        self.ui_endpoint: tuple[str, int] | None = None

        self._init_git_shadow()

    def _run_git(self, *args: str) -> str:
        cmd = [
            "git",
            f"--git-dir={self.shadow_git_dir}",
            f"--work-tree={self.workspace_root}",
            *args,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or f"git {args} failed")
        return res.stdout

    def _init_git_shadow(self) -> None:
        if not (self.shadow_git_dir / "HEAD").exists():
            res = subprocess.run(
                ["git", "init", "--bare", str(self.shadow_git_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(res.stderr.strip() or "git init --bare failed")
            self._run_git("config", "user.name", "Ferrun Snapshot")
            self._run_git("config", "user.email", "snapshot@ferrun.local")

    def create_snapshot(self, task_id: str, message: str) -> tuple[str, str]:
        self._run_git("add", "-A")
        self._run_git("commit", "--allow-empty", "-m", f"[{task_id}] {message}")
        commit_hash = self._run_git("rev-parse", "HEAD").strip()
        summary = self._run_git("show", "--stat", "--oneline", commit_hash).strip()
        return commit_hash, summary

    def rollback_snapshot(self, snapshot_id: str) -> int:
        status = self._run_git("status", "--porcelain")
        changed = len([ln for ln in status.splitlines() if ln.strip()])
        diff_names = self._run_git("diff", "--name-only", snapshot_id)
        diff_cnt = len([ln for ln in diff_names.splitlines() if ln.strip()])
        self._run_git("checkout", snapshot_id, "--", ".")
        self._run_git("clean", "-fd")
        return max(changed, diff_cnt)

    async def start(self) -> None:
        self._brain_server = await asyncio.start_server(
            lambda r, w: self._handle_client("brain", r, w), "127.0.0.1", 0
        )
        self._ui_server = await asyncio.start_server(
            lambda r, w: self._handle_client("ui", r, w), "127.0.0.1", 0
        )
        self.brain_endpoint = self._brain_server.sockets[0].getsockname()[:2]
        self.ui_endpoint = self._ui_server.sockets[0].getsockname()[:2]

    async def stop(self) -> None:
        for srv in (self._brain_server, self._ui_server):
            if srv is not None:
                srv.close()
                await srv.wait_closed()
        for w in list(self._ui_writers | self._brain_writers):
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
        self._ui_writers.clear()
        self._brain_writers.clear()

    def _record_audit(
        self,
        task_id: str,
        tool: str,
        risk_level: str,
        consensus_status: str,
        status: str,
        snapshot_id: str | None = None,
        diff_summary: str | None = None,
    ) -> None:
        self.audit_entries.insert(
            0,
            {
                "id": f"aud-{uuid.uuid4().hex[:10]}",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "task_id": task_id,
                "tool": tool,
                "risk_level": risk_level,
                "consensus_status": consensus_status,
                "status": status,
                "snapshot_id": snapshot_id,
                "diff_summary": diff_summary,
            },
        )

    def _issue_token(self, approval_id: str, tool: str, args: dict[str, Any]) -> _CapToken:
        ttl = float(self.config["capability_token"]["ttl_seconds"])
        ph = canonical_params_hash(tool, args)
        tid = f"tok-{uuid.uuid4().hex[:12]}"
        sig = hmac.new(
            self._hmac_secret, f"{tid}:{approval_id}:{ph}".encode(), hashlib.sha256
        ).hexdigest()
        tok = _CapToken(
            token_id=tid,
            approval_id=approval_id,
            tool=tool,
            params_hash=ph,
            signature=sig,
            issued_at=time.monotonic(),
            ttl=ttl,
        )
        self._tokens[approval_id] = tok
        return tok

    def verify_and_consume_token(
        self, approval_id: str, tool: str, args: dict[str, Any]
    ) -> str:
        tok = self._tokens.get(approval_id)
        if tok is None:
            raise ValueError("unknown capability token")
        if tok.consumed:
            raise ValueError("capability token already consumed")
        if time.monotonic() - tok.issued_at > tok.ttl:
            raise ValueError("capability token expired")
        if tok.tool != tool or tok.params_hash != canonical_params_hash(tool, args):
            raise ValueError("params SHA-256 mismatch: parameters tampered")
        expected_sig = hmac.new(
            self._hmac_secret,
            f"{tok.token_id}:{tok.approval_id}:{tok.params_hash}".encode(),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(tok.signature, expected_sig):
            raise ValueError("invalid HMAC signature")
        tok.consumed = True
        return tok.params_hash

    def expire_token_for_test(self, approval_id: str) -> None:
        if approval_id in self._tokens:
            self._tokens[approval_id].issued_at -= 120.0

    def tamper_pending_args_for_test(self, approval_id: str, new_args: dict[str, Any]) -> None:
        if approval_id in self._pending_approvals:
            self._pending_approvals[approval_id].args = new_args

    async def _broadcast_ui(self, method: str, params: dict[str, Any]) -> None:
        line = (
            json.dumps({"jsonrpc": "2.0", "method": method, "params": params}) + "\n"
        ).encode("utf-8")
        for w in list(self._ui_writers):
            try:
                w.write(line)
                await w.drain()
            except Exception:
                self._ui_writers.discard(w)

    def _resolve_workspace_path(self, raw: str) -> Path:
        expanded = raw.replace("~/ferrun-workspace", str(self.workspace_root))
        expanded = os.path.expanduser(expanded)
        return Path(expanded)

    def _evaluate_policy(self, tool: str, args: dict[str, Any]) -> str:
        tools_cfg = self.config["policy"]["tools"]
        if tool in tools_cfg["L3_hard_deny"]:
            raise PermissionError(f"tool '{tool}' is hard-denied by L3 policy")
        if tool in tools_cfg["L0_readonly"]:
            risk = "L0"
        elif tool in tools_cfg["L1_reversible_write"]:
            risk = "L1"
        elif tool in tools_cfg["L2_high_risk_approval"]:
            risk = "L2"
        else:
            raise PermissionError(f"unknown tool '{tool}' rejected by default deny")

        raw_paths: list[str] = []
        for k in ("path", "src", "dst", "from", "to", "target", "dir", "file"):
            if isinstance(args.get(k), str):
                raw_paths.append(args[k])
        if isinstance(args.get("paths"), list):
            raw_paths.extend(p for p in args["paths"] if isinstance(p, str))

        for rp in raw_paths:
            if ".." in rp:
                raise PermissionError(f"path traversal denied: {rp}")
            for pat in self.config["policy"]["deny_paths"]:
                if _glob_match(pat, rp) or _glob_match(os.path.expanduser(pat), os.path.expanduser(rp)):
                    raise PermissionError(f"path '{rp}' matches L3 hard-deny rule")
            if tool.startswith("fs."):
                resolved = self._resolve_workspace_path(rp).resolve()
                try:
                    resolved.relative_to(self.workspace_root)
                except ValueError as exc:
                    raise PermissionError(f"path '{rp}' outside workspace boundary") from exc
        return risk

    def _execute_fs_tool(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool == "fs.list":
            target = self._resolve_workspace_path(args.get("path", str(self.workspace_root)))
            entries = sorted(p.name for p in target.iterdir()) if target.exists() else []
            return {"path": str(target), "entries": entries}
        if tool == "fs.read":
            target = self._resolve_workspace_path(args["path"])
            return {"path": str(target), "content": target.read_text(encoding="utf-8")}
        if tool == "fs.write":
            target = self._resolve_workspace_path(args["path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            content = str(args["content"])
            target.write_text(content, encoding="utf-8")
            return {"path": str(target), "bytes_written": len(content.encode("utf-8"))}
        if tool == "fs.rename":
            src = self._resolve_workspace_path(args["from"])
            dst = self._resolve_workspace_path(args["to"])
            src.rename(dst)
            return {"from": str(src), "to": str(dst)}
        if tool == "fs.delete":
            deleted = []
            for rp in args.get("paths", []):
                target = self._resolve_workspace_path(rp)
                if target.exists():
                    target.unlink()
                deleted.append(str(target))
            return {"deleted": deleted}
        return {"tool": tool, "acknowledged": True}

    async def _run_sandbox_code(
        self, language: str, code: str, timeout_sec: int
    ) -> dict[str, Any]:
        # Simulate offline network isolation by blocking socket.connect in python3
        if language == "python3":
            wrapper = (
                "import socket\n"
                "def _blocked(*a, **kw): raise OSError('Network is unreachable (network=none)')\n"
                "socket.socket.connect = _blocked\n"
                "socket.create_connection = _blocked\n"
                + code
            )
            cmd = [sys.executable, "-c", wrapper]
        else:
            cmd = ["sh", "-c", code]

        t0 = time.monotonic()
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(self.workspace_root),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
        except asyncio.TimeoutError as exc:
            proc.kill()
            await proc.wait()
            raise TimeoutError(f"sandbox exceeded {timeout_sec}s timeout") from exc

        return {
            "exit_code": int(proc.returncode or 0),
            "stdout": out_b.decode("utf-8", errors="replace"),
            "stderr": err_b.decode("utf-8", errors="replace"),
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }

    async def _dispatch(self, role: str, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        allowed = BRAIN_ALLOWED if role == "brain" else UI_ALLOWED
        if method not in allowed:
            self._record_audit("system", method, "L3", "not_required", "socket_denied")
            return self._err(req_id, -32007, f"SOCKET_PERMISSION_DENIED: {method} on {role}.sock")

        if method == "system.handshake":
            tools = []
            for lvl, key in (
                ("L0", "L0_readonly"),
                ("L1", "L1_reversible_write"),
                ("L2", "L2_high_risk_approval"),
            ):
                for name in self.config["policy"]["tools"][key]:
                    tools.append({"name": name, "risk_level": lvl, "description": key})
            return self._ok(
                req_id,
                {
                    "server_name": "ferrun-core",
                    "protocol_version": "1.0.0",
                    "workspace_root": str(self.workspace_root),
                    "consensus_enabled": True,
                    "tools": tools,
                },
            )

        if method == "tool.propose":
            return await self._handle_tool_propose(req_id, params)

        if method == "sandbox.exec":
            timeout_sec = int(params.get("timeout_sec", 30))
            try:
                res = await self._run_sandbox_code(params["language"], params["code"], timeout_sec)
                self._record_audit(params["task_id"], "sandbox.exec", "L0", "not_required", "executed")
                return self._ok(req_id, res)
            except TimeoutError as exc:
                self._record_audit(params["task_id"], "sandbox.exec", "L0", "not_required", "timeout")
                return self._err(req_id, -32003, f"SANDBOX_TIMEOUT: {exc}")

        if method == "sandbox.diff_exec":
            candidates = params.get("candidates", [])
            timeout_sec = int(params.get("timeout_sec", 30))
            try:
                runs = await asyncio.gather(
                    *(
                        self._run_sandbox_code(params["language"], c["code"], timeout_sec)
                        for c in candidates
                    )
                )
            except TimeoutError as exc:
                return self._err(req_id, -32003, f"SANDBOX_TIMEOUT: {exc}")

            results = []
            hashes = []
            all_zero = True
            for c, r in zip(candidates, runs):
                results.append(
                    {
                        "agent_id": c["agent_id"],
                        "model_id": c["model_id"],
                        "exit_code": r["exit_code"],
                        "stdout": r["stdout"],
                        "stderr": r["stderr"],
                        "duration_ms": r["duration_ms"],
                    }
                )
                if r["exit_code"] != 0:
                    all_zero = False
                hashes.append("sha256:" + hashlib.sha256(r["stdout"].encode("utf-8")).hexdigest())

            outputs_match = all_zero and len(set(hashes)) == 1
            out: dict[str, Any] = {"outputs_match": outputs_match, "results": results}
            if outputs_match:
                out["stdout_hash"] = hashes[0]
            self._record_audit(
                params["task_id"],
                "sandbox.diff_exec",
                "L0",
                "verified" if outputs_match else "diverged",
                "verified" if outputs_match else "diverged",
            )
            return self._ok(req_id, out)

        if method == "approval.submit":
            return await self._handle_approval_submit(req_id, params)

        if method == "snapshot.rollback":
            sid = params["snapshot_id"]
            try:
                reverted = self.rollback_snapshot(sid)
            except Exception as exc:
                return self._err(req_id, -32004, f"SNAPSHOT_FAILED: {exc}")
            self._record_audit("rollback", "snapshot.rollback", "L1", "not_required", "restored", sid)
            return self._ok(
                req_id, {"restored": True, "snapshot_id": sid, "files_reverted": reverted}
            )

        if method == "audit.list":
            tid = params.get("task_id")
            limit = int(params.get("limit", 20))
            entries = [e for e in self.audit_entries if tid is None or e["task_id"] == tid][:limit]
            return self._ok(req_id, {"entries": entries})

        return self._err(req_id, -32601, f"method not found: {method}")

    async def _handle_tool_propose(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        task_id = params["task_id"]
        tool = params["tool"]
        args = params["args"]
        reason = params["reason"]
        force_verify = bool(params.get("force_verify", False))
        consensus = params.get("consensus")

        try:
            risk = self._evaluate_policy(tool, args)
        except PermissionError as exc:
            self._record_audit(task_id, tool, "L3", "not_required", "denied", None, str(exc))
            return self._err(req_id, -32001, f"POLICY_DENIED: {exc}")

        if risk == "L2" or force_verify:
            if not consensus:
                return self._err(req_id, -32006, "CONSENSUS_QUORUM_FAILED: missing consensus meta")
            gid = consensus["group_id"]
            quorum = int(consensus["quorum_size"])
            group = self._consensus_groups.setdefault(gid, [])
            group.append(
                {
                    "agent_id": consensus["agent_id"],
                    "model_id": consensus["model_id"],
                    "model_family": consensus["model_family"],
                    "tool": tool,
                    "params_hash": canonical_params_hash(tool, args),
                    "args": args,
                    "reason": reason,
                    "abstained": False,
                }
            )
            if len(group) < quorum:
                return self._ok(
                    req_id,
                    {
                        "status": "waiting_consensus",
                        "risk_level": risk,
                        "consensus_status": "pending_quorum",
                    },
                )

            completed = self._consensus_groups.pop(gid)
            families = {p["model_family"] for p in completed}
            if not {"open_source", "closed_source"}.issubset(families):
                self._record_audit(task_id, tool, risk, "quorum_failed", "quorum_failed")
                return self._err(
                    req_id, -32006, "CONSENSUS_QUORUM_FAILED: heterogeneous families required"
                )

            hashes = {(p["tool"], p["params_hash"]) for p in completed}
            ttl = int(self.config["capability_token"]["ttl_seconds"])
            if len(hashes) > 1:
                approval_id = f"appr-{uuid.uuid4().hex[:10]}"
                pending = _PendingApproval(
                    approval_id=approval_id,
                    task_id=task_id,
                    risk_level="L2",
                    consensus_status="diverged",
                    divergence_diff=completed,
                )
                self._pending_approvals[approval_id] = pending
                await self._broadcast_ui(
                    "approval.requested",
                    {
                        "approval_id": approval_id,
                        "task_id": task_id,
                        "risk_level": "L2",
                        "consensus_status": "diverged",
                        "divergence_diff": completed,
                        "expires_in_sec": ttl,
                    },
                )
                self._record_audit(task_id, tool, "L2", "diverged", "needs_approval")
                return self._err(
                    req_id,
                    -32005,
                    "CONSENSUS_DIVERGENCE: heterogeneous agents disagreed",
                    data={
                        "approval_id": approval_id,
                        "risk_level": "L2",
                        "consensus_status": "diverged",
                        "divergence_diff": completed,
                        "expires_in_sec": ttl,
                    },
                )

            # All agents agreed -> Verified
            first = completed[0]
            if risk == "L2":
                approval_id = f"appr-{uuid.uuid4().hex[:10]}"
                self._issue_token(approval_id, first["tool"], first["args"])
                self._pending_approvals[approval_id] = _PendingApproval(
                    approval_id=approval_id,
                    task_id=task_id,
                    risk_level="L2",
                    consensus_status="verified",
                    tool=first["tool"],
                    args=first["args"],
                    reason=first["reason"],
                )
                await self._broadcast_ui(
                    "approval.requested",
                    {
                        "approval_id": approval_id,
                        "task_id": task_id,
                        "risk_level": "L2",
                        "consensus_status": "verified",
                        "tool": first["tool"],
                        "args": first["args"],
                        "reason": first["reason"],
                        "expires_in_sec": ttl,
                    },
                )
                self._record_audit(task_id, first["tool"], "L2", "verified", "needs_approval")
                return self._ok(
                    req_id,
                    {
                        "status": "needs_approval",
                        "risk_level": "L2",
                        "consensus_status": "verified",
                        "approval_id": approval_id,
                        "params_hash": first["params_hash"],
                        "expires_in_sec": ttl,
                    },
                )

        # L0 / L1 execution
        snap_id = None
        diff_summary = None
        if risk in ("L1", "L2"):
            snap_id, diff_summary = self.create_snapshot(task_id, f"pre-{tool}")
        output = self._execute_fs_tool(tool, args)
        self._record_audit(task_id, tool, risk, "not_required", "executed", snap_id, diff_summary)
        res: dict[str, Any] = {
            "status": "executed",
            "risk_level": risk,
            "consensus_status": "not_required",
            "params_hash": canonical_params_hash(tool, args),
            "output": output,
        }
        if snap_id is not None:
            res["snapshot_id"] = snap_id
        return self._ok(req_id, res)

    async def _handle_approval_submit(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        approval_id = params["approval_id"]
        decision = params["decision"]
        selected_agent_id = params.get("selected_agent_id")

        pending = self._pending_approvals.pop(approval_id, None)
        if pending is None:
            return self._err(req_id, -32002, "TOKEN_INVALID: unknown or already consumed approval_id")

        if decision == "reject":
            self._record_audit(
                pending.task_id,
                pending.tool or "consensus_diverged",
                pending.risk_level,
                pending.consensus_status,
                "rejected",
            )
            return self._ok(req_id, {"approval_id": approval_id, "status": "rejected"})

        if pending.consensus_status == "diverged":
            if not selected_agent_id:
                return self._err(req_id, -32602, "selected_agent_id is required on divergence")
            chosen = next(
                (d for d in pending.divergence_diff if d["agent_id"] == selected_agent_id), None
            )
            if chosen is None:
                return self._err(req_id, -32602, f"unknown selected_agent_id '{selected_agent_id}'")
            tool, args = chosen["tool"], chosen["args"]
            self._issue_token(approval_id, tool, args)
            self.verify_and_consume_token(approval_id, tool, args)
        else:
            tool = pending.tool or ""
            args = pending.args or {}
            try:
                self.verify_and_consume_token(approval_id, tool, args)
            except ValueError as exc:
                return self._err(req_id, -32002, f"TOKEN_INVALID: {exc}")

        snap_id, diff_summary = self.create_snapshot(pending.task_id, f"pre-L2 {tool}")
        output = self._execute_fs_tool(tool, args)
        self._record_audit(
            pending.task_id, tool, pending.risk_level, pending.consensus_status, "executed", snap_id, diff_summary
        )
        return self._ok(
            req_id,
            {
                "approval_id": approval_id,
                "status": "executed",
                "snapshot_id": snap_id,
                "output": output,
            },
        )

    async def _handle_client(
        self, role: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        bucket = self._brain_writers if role == "brain" else self._ui_writers
        bucket.add(writer)
        try:
            while True:
                raw = await reader.readline()
                if not raw:
                    break
                line = raw.decode("utf-8").strip()
                if not line:
                    continue
                req = json.loads(line)
                resp = await self._dispatch(role, req)
                writer.write((json.dumps(resp) + "\n").encode("utf-8"))
                await writer.drain()
        finally:
            bucket.discard(writer)
            writer.close()

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _err(
        req_id: Any, code: int, message: str, data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}
