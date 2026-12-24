"""Ferrun zero-privilege AI orchestration brain (LiteLLM + PydanticAI)."""

from .models import (
    ConsensusMeta,
    ConsensusStatus,
    DiffCandidate,
    DivergenceEntry,
    ModelFamily,
    RiskLevel,
    RpcError,
    TaskProgressEvent,
    ToolProposal,
)
from .planner import FerrunPlanner, MaxStepsExceededError, PlannerOutcome
from .router import (
    LiteLLMProvider,
    ModelProvider,
    ModelRouter,
    ModelSpec,
    PydanticAIProvider,
)
from .rpc_client import FerrunRpcClient

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ConsensusMeta",
    "ConsensusStatus",
    "DiffCandidate",
    "DivergenceEntry",
    "FerrunPlanner",
    "FerrunRpcClient",
    "LiteLLMProvider",
    "MaxStepsExceededError",
    "ModelFamily",
    "ModelProvider",
    "ModelRouter",
    "ModelSpec",
    "PlannerOutcome",
    "PydanticAIProvider",
    "RiskLevel",
    "RpcError",
    "TaskProgressEvent",
    "ToolProposal",
]
