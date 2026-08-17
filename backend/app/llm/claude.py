"""Claude API provider — tool use + prompt caching (v3 Bölüm 7.1 ve 8.3).

Prompt caching stratejisi (Bölüm 8.3): API, prompt'u `tools` → `system` →
`messages` sırasıyla render eder ve cache PREFIX eşleşmesidir. Sistem prompt
(schema bloğu dahil) + tool tanımları her iterasyonda birebir aynı gider;
iki `cache_control` breakpoint'i ile bu sabit blok cache'lenir:

1. Son tool tanımına breakpoint → tool listesi cache'lenir (en stabil kısım).
2. Sistem bloğuna breakpoint → tools + system birlikte cache'lenir. Schema
   nightly job ile değiştiğinde yalnızca bu ikinci katman yeniden yazılır.

8 iterasyonluk bir agentic koşuda tekrar eden kısmın maliyeti böylece
büyük oranda düşer (cache read ~0.1x). Doğrulama: yanıtın
`usage.cache_read_input_tokens` alanı.
"""
import anthropic

from app.config import settings
from app.llm.base import LLMProvider, LLMResponse, ToolCall

MAX_TOKENS = 4096


class ClaudeProvider(LLMProvider):
    """Anthropic Claude sağlayıcısı (tool use destekli).

    `client` parametresi test edilebilirlik içindir — testler sahte bir
    AsyncAnthropic ikamesi enjekte eder, gerçek API'ye çıkılmaz.
    """

    def __init__(
        self,
        client: anthropic.AsyncAnthropic | None = None,
        model: str | None = None,
    ):
        self.client = client or anthropic.AsyncAnthropic(
            api_key=settings.anthropic_api_key
        )
        self.model = model or settings.anthropic_model

    def _select_model(self, tier: str) -> str:
        """Router: fast vs smart. Boş config → default (`self.model`)."""
        if tier == "fast" and settings.anthropic_model_fast:
            return settings.anthropic_model_fast
        if tier == "smart" and settings.anthropic_model_smart:
            return settings.anthropic_model_smart
        return self.model

    async def chat(
        self,
        system: str,
        messages: list[dict],
        tools: list[dict] | None = None,
        tier: str = "smart",
    ) -> LLMResponse:
        resp = await self.client.messages.create(
            model=self._select_model(tier),
            max_tokens=MAX_TOKENS,
            system=self._system_blocks(system),
            messages=messages,
            tools=self._cached_tools(tools),
        )

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in resp.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                tool_calls.append(
                    ToolCall(id=block.id, name=block.name, arguments=block.input)
                )
        return LLMResponse(
            text="\n".join(text_parts) or None,
            tool_calls=tool_calls,
            stop_reason=resp.stop_reason,
        )

    # ------------------------------------------------------------------
    @staticmethod
    def _system_blocks(system: str) -> list[dict]:
        """Sistem prompt'unu cache breakpoint'li blok listesine çevirir.

        Breakpoint son system bloğundadır: tools + system birlikte cache'lenir.
        """
        return [
            {
                "type": "text",
                "text": system,
                "cache_control": {"type": "ephemeral"},
            }
        ]

    @staticmethod
    def _cached_tools(tools: list[dict] | None) -> list[dict]:
        """Tool tanımlarının SONUNCUSUNA cache breakpoint'i ekler.

        Tool listesi istekten isteğe hiç değişmez — en stabil prefix katmanı.
        Orijinal tanımlar mutate edilmez (SIEM_TOOLS paylaşılan sabittir).
        """
        if not tools:
            return []
        cached = [dict(t) for t in tools]
        cached[-1] = {**cached[-1], "cache_control": {"type": "ephemeral"}}
        return cached


# Rehberdeki adla da erişilebilsin (Bölüm 7.1: AnthropicProvider)
AnthropicProvider = ClaudeProvider
