"""Pydantic v2 DTOs strictly matching proto/rpc-schema.json (Wave 0 Contract)."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    L0 = "L0"
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"


class ModelFamily(str, Enum):
    OPEN_SOURCE = "open_source"
    CLOSED_SOURCE = "closed_source"


class ConsensusStatus(str, Enum):
    NOT_REQUIRED = "not_required"
    PENDING_QUORUM = "pending_quorum"
    VERIFIED = "verified"
    DIVERGED = "diverged"
    QUORUM_FAILED = "quorum_failed"


class ConsensusMeta(BaseModel):
    group_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    model_id: str = Field(min_length=1)
    model_family: ModelFamily
    quorum_size: int = Field(ge=2, le=5, default=2)
    blind_isolated: Literal[True] = True


class DivergenceEntry(BaseModel):
    agent_id: str
    model_id: str
    model_family: ModelFamily
    tool: str
    params_hash: str
    args: dict[str, Any]
    reason: str
    abstained: bool = False


class ToolProposal(BaseModel):
    tool: str = Field(min_length=1)
    args: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(min_length=1)
    estimated_risk: RiskLevel = RiskLevel.L0


class DiffCandidate(BaseModel):
    agent_id: str
    model_id: str
    model_family: ModelFamily
    code: str = Field(min_length=1)


class TaskProgressEvent(BaseModel):
    task_id: str
    stage: str
    message: str


class RpcError(Exception):
    """Structured JSON-RPC 2.0 error returned by ferrun-core."""

    POLICY_DENIED = -32001
    TOKEN_INVALID = -32002
    SANDBOX_TIMEOUT = -32003
    SNAPSHOT_FAILED = -32004
    CONSENSUS_DIVERGENCE = -32005
    CONSENSUS_QUORUM_FAILED = -32006
    SOCKET_PERMISSION_DENIED = -32007

    def __init__(self, code: int, message: str, data: dict[str, Any] | None = None) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.data = data or {}
