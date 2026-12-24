"""Heterogeneous multi-model router powered by LiteLLM (and optional PydanticAI).

Unifies local open-source models (e.g. `ollama/qwen2.5:14b`) and closed-source
cloud models (e.g. `anthropic/claude-sonnet-4-5`, `openai/gpt-4o`) through
LiteLLM without hand-writing per-vendor HTTP adapters.
"""

from __future__ import annotations

import abc
import json
from dataclasses import dataclass
from typing import Any

from .models import ModelFamily, ToolProposal


@dataclass(frozen=True)
class ModelSpec:
    agent_id: str
    model_id: str
    model_family: ModelFamily


class ModelProvider(abc.ABC):
    """Abstract provider invoked by ModelRouter in complete blind isolation."""

    spec: ModelSpec

    @abc.abstractmethod
    async def propose_tool(
        self, prompt: str, available_tools: list[dict[str, Any]]
    ) -> ToolProposal:
        """Independently produce a strongly-typed ToolProposal from raw prompt + tools."""

    @abc.abstractmethod
    async def generate_code(self, prompt: str, language: str = "python3") -> str:
        """Independently generate a candidate script for dual-sandbox diff_exec."""


class LiteLLMProvider(ModelProvider):
    """Unified open-source (Ollama) & closed-source (cloud) provider via LiteLLM."""

    def __init__(
        self,
        agent_id: str,
        model_id: str,
        model_family: ModelFamily,
        api_base: str | None = None,
        api_key: str | None = None,
        timeout_sec: float = 30.0,
    ) -> None:
        self.spec = ModelSpec(
            agent_id=agent_id,
            model_id=model_id,
            model_family=model_family,
        )
        self._api_base = api_base
        self._api_key = api_key
        self._timeout = timeout_sec

    async def _acompletion(self, system: str, user: str) -> str:
        import litellm  # Lazy import so offline unit tests work without litellm installed

        kwargs: dict[str, Any] = {
            "model": self.spec.model_id,
            "temperature": 0,
            "timeout": self._timeout,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        if self._api_base is not None:
            kwargs["api_base"] = self._api_base
        if self._api_key is not None:
            kwargs["api_key"] = self._api_key

        resp = await litellm.acompletion(**kwargs)
        return str(resp.choices[0].message.content)

    async def propose_tool(
        self, prompt: str, available_tools: list[dict[str, Any]]
    ) -> ToolProposal:
        system = (
            "Return ONLY a valid JSON object matching ToolProposal "
            "(keys: tool, args, reason, estimated_risk). "
            f"Available tools: {json.dumps(available_tools)}"
        )
        raw = await self._acompletion(system, prompt)
        return ToolProposal.model_validate_json(raw)

    async def generate_code(self, prompt: str, language: str = "python3") -> str:
        system = f"Return ONLY runnable {language} code with no markdown fences."
        return (await self._acompletion(system, prompt)).strip()


class PydanticAIProvider(ModelProvider):
    """Strongly-typed provider backed by `pydantic_ai.Agent` with `ToolProposal` output."""

    def __init__(
        self,
        agent_id: str,
        model_id: str,
        model_family: ModelFamily,
    ) -> None:
        self.spec = ModelSpec(
            agent_id=agent_id,
            model_id=model_id,
            model_family=model_family,
        )

    async def propose_tool(
        self, prompt: str, available_tools: list[dict[str, Any]]
    ) -> ToolProposal:
        from pydantic_ai import Agent  # Lazy import for offline testability

        system_prompt = (
            "You are a zero-privilege Ferrun planning agent. Select one tool and arguments "
            f"strictly from this catalog: {json.dumps(available_tools)}"
        )
        agent: Any = Agent(
            self.spec.model_id,
            output_type=ToolProposal,
            system_prompt=system_prompt,
        )
        result = await agent.run(prompt)
        return ToolProposal.model_validate(result.output)

    async def generate_code(self, prompt: str, language: str = "python3") -> str:
        from pydantic_ai import Agent

        agent: Any = Agent(
            self.spec.model_id,
            system_prompt=f"Return ONLY runnable {language} code with no markdown fences.",
        )
        result = await agent.run(prompt)
        return str(result.output).strip()


class ModelRouter:
    """Routes single-model fast path vs. heterogeneous open+closed consensus panels."""

    def __init__(self, providers: list[ModelProvider]) -> None:
        if not providers:
            raise ValueError("ModelRouter requires at least one ModelProvider")
        self._providers = providers

    def fast_provider(self) -> ModelProvider:
        """Selects the default single model (prefers local open-source for L0/L1)."""
        for p in self._providers:
            if p.spec.model_family == ModelFamily.OPEN_SOURCE:
                return p
        return self._providers[0]

    def consensus_panel(self, quorum_size: int = 2) -> list[ModelProvider]:
        """Selects a heterogeneous panel containing at least 1 open_source + 1 closed_source."""
        open_models = [
            p for p in self._providers if p.spec.model_family == ModelFamily.OPEN_SOURCE
        ]
        closed_models = [
            p for p in self._providers if p.spec.model_family == ModelFamily.CLOSED_SOURCE
        ]
        if not open_models or not closed_models:
            raise ValueError(
                "Heterogeneous consensus requires at least 1 open_source and 1 closed_source model"
            )

        panel: list[ModelProvider] = [open_models[0], closed_models[0]]
        extras = open_models[1:] + closed_models[1:]
        while len(panel) < quorum_size and extras:
            panel.append(extras.pop(0))

        if len(panel) < quorum_size:
            raise ValueError(
                f"Not enough providers ({len(panel)}) to satisfy quorum_size={quorum_size}"
            )
        return panel[: min(quorum_size, 3)]
