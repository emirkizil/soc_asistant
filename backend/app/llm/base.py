"""LLMProvider abstract interface (v3 Bölüm 7).

Orchestrator "Claude" bilmez, bu sözleşmeyi bilir. Böylece hem lokal model
(Ollama) desteği gelir hem de proje tek sağlayıcıya kilitlenmez.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass
class LLMResponse:
    text: str | None          # nihai metin (varsa)
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = ""     # "tool_use" | "end_turn" | ...


class LLMProvider(ABC):
    @abstractmethod
    async def chat(
        self,
        system: str,
        messages: list[dict],
        tools: list[dict] | None = None,
        tier: str = "smart",       # "fast" | "smart" — model routing (Bölüm 8.3)
    ) -> LLMResponse: ...
