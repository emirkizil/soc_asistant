"""Ollama sağlayıcısı — lokal model desteği (v3 Bölüm 7).

Orchestrator Anthropic message formatında konuşur. Ollama'nın (OpenAI-style)
API'si farklıdır, dolayısıyla dönüşüm bu sınıfın İÇİNDE yapılır — orchestrator
sağlayıcı farkını görmez.

Dönüşüm noktaları:
- Tool tanımı: `input_schema` → `{"type": "function", "function": {..., "parameters": ...}}`
- Assistant turn'de `tool_use` blokları → `tool_calls` alanı (id + function.name/arguments)
- User turn'de `tool_result` blokları → ayrı `{"role": "tool", "tool_call_id": ..., "content": ...}` mesajları
- Ollama `done_reason`/`tool_calls` → LLMResponse `stop_reason` ("tool_use" | "end_turn")

Tool use gerektirdiği için `llama3.1` gibi tool-yetenekli bir model şart
(kontrolü `/api/tags` çıktısındaki `capabilities` alanında).
"""
import json
import re
import uuid

import httpx

from app.config import settings
from app.llm.base import LLMProvider, LLMResponse, ToolCall

# llama3.1 8B klasik bug'ı: bazen structured `tool_calls` yerine tool call
# JSON'unu düz metin içinde döndürür — orchestrator yakalayamaz, kullanıcı
# "sorgu çalıştı" sanır ama çalışmamıştır. Bu regex bu bug'ı yakalar.
# Format: {"name": "run_siem_query", "parameters": {...}}  (ya da "input":)
_EMBEDDED_TOOLCALL_RE = re.compile(
    r'\{\s*"name"\s*:\s*"(?P<name>[\w_]+)"\s*,\s*'
    r'"(?:parameters|input|arguments)"\s*:\s*(?P<args>\{.*?\})\s*\}',
    re.DOTALL,
)

DEFAULT_TIMEOUT = 300.0        # lokal model — uzun sürebilir


class OllamaProvider(LLMProvider):
    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        client: httpx.AsyncClient | None = None,
    ):
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.model = model or settings.ollama_model
        self.client = client or httpx.AsyncClient(timeout=DEFAULT_TIMEOUT)

    async def aclose(self) -> None:
        await self.client.aclose()

    def _select_model(self, tier: str) -> str:
        if tier == "fast" and settings.ollama_model_fast:
            return settings.ollama_model_fast
        if tier == "smart" and settings.ollama_model_smart:
            return settings.ollama_model_smart
        return self.model

    async def chat(
        self,
        system: str,
        messages: list[dict],
        tools: list[dict] | None = None,
        tier: str = "smart",
    ) -> LLMResponse:
        payload = {
            "model": self._select_model(tier),
            "messages": [{"role": "system", "content": system}]
                        + _to_ollama_messages(messages),
            "stream": False,
            # Deterministik: küçük tool-use modellerinde 0 daha stabil
            "options": {"temperature": 0.0, "top_p": 0.9},
        }
        if tools:
            payload["tools"] = [_to_ollama_tool(t) for t in tools]

        r = await self.client.post(f"{self.base_url}/api/chat", json=payload)
        r.raise_for_status()
        data = r.json()
        msg = data.get("message", {}) or {}

        text = msg.get("content") or None
        tool_calls: list[ToolCall] = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {}) or {}
            args = fn.get("arguments", {})
            if isinstance(args, str):        # bazı sürümler string döner
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"_raw": args}
            tool_calls.append(ToolCall(
                id=tc.get("id") or f"tc-{uuid.uuid4().hex[:12]}",
                name=fn.get("name", ""),
                arguments=args or {},
            ))

        # Kurtarma: model structured tool_calls yerine text içine JSON gömdüyse
        # onu yakala ve gerçek ToolCall'a çevir (llama3.1 8B klasik bug'ı)
        if not tool_calls and text:
            recovered, cleaned = _recover_embedded_tool_calls(text)
            if recovered:
                tool_calls = recovered
                text = cleaned or None       # tool JSON'unu text'ten temizle

        stop_reason = "tool_use" if tool_calls else "end_turn"
        return LLMResponse(text=text, tool_calls=tool_calls, stop_reason=stop_reason)


def _recover_embedded_tool_calls(text: str) -> tuple[list[ToolCall], str]:
    """Text içine gömülü tool call JSON'unu yakala ve ToolCall'a çevir.
    Küçük modeller (llama3.1 8B) bazen bunu yapar — orchestrator'ın hakkı olan
    tool call'ı text'ten kurtarmak, sessiz "sorgu çalıştı sandı ama çalışmadı"
    hatasını önler.
    """
    recovered: list[ToolCall] = []
    cleaned = text
    for m in _EMBEDDED_TOOLCALL_RE.finditer(text):
        try:
            args = json.loads(m.group("args"))
        except json.JSONDecodeError:
            continue
        recovered.append(ToolCall(
            id=f"tc-recovered-{uuid.uuid4().hex[:8]}",
            name=m.group("name"),
            arguments=args or {},
        ))
        cleaned = cleaned.replace(m.group(0), "").strip()
    return recovered, cleaned


# ---------------------------------------------------------------------------
# Anthropic ↔ Ollama dönüşümleri
# ---------------------------------------------------------------------------

def _to_ollama_tool(tool: dict) -> dict:
    """Anthropic tool tanımını Ollama (OpenAI-style) formatına çevirir."""
    return {
        "type": "function",
        "function": {
            "name": tool["name"],
            "description": tool.get("description", ""),
            "parameters": tool.get("input_schema", {"type": "object", "properties": {}}),
        },
    }


def _stringify(content) -> str:
    """Content block listesindeki text parçalarını birleştirir."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for b in content:
            if b.get("type") == "text":
                parts.append(b.get("text", ""))
            else:                            # image vs. — Ollama text-only akışta atlanır
                parts.append(json.dumps(b, ensure_ascii=False))
        return "\n".join(parts)
    return str(content)


def _to_ollama_messages(messages: list[dict]) -> list[dict]:
    """Anthropic messages listesini Ollama formatına çevirir.

    - user text → aynı
    - user tool_result blokları → ayrı `role: "tool"` mesajları (tool_call_id ile)
    - assistant text + tool_use → `role: "assistant"` + `tool_calls` alanı
    """
    out: list[dict] = []
    for m in messages:
        role = m["role"]
        content = m.get("content", "")

        if role == "user":
            if isinstance(content, str):
                out.append({"role": "user", "content": content})
                continue
            # blok listesi: text ve tool_result karışık olabilir
            text_parts: list[str] = []
            tool_msgs: list[dict] = []
            for b in content:
                t = b.get("type")
                if t == "text":
                    text_parts.append(b.get("text", ""))
                elif t == "tool_result":
                    tool_msgs.append({
                        "role": "tool",
                        "tool_call_id": b.get("tool_use_id", ""),
                        "content": _stringify(b.get("content", "")),
                    })
            if text_parts:
                out.append({"role": "user", "content": "\n".join(text_parts)})
            out.extend(tool_msgs)

        elif role == "assistant":
            if isinstance(content, str):
                out.append({"role": "assistant", "content": content})
                continue
            text_parts: list[str] = []
            tool_calls: list[dict] = []
            for b in content:
                t = b.get("type")
                if t == "text":
                    text_parts.append(b.get("text", ""))
                elif t == "tool_use":
                    tool_calls.append({
                        "id": b.get("id", ""),
                        "type": "function",
                        "function": {
                            "name": b.get("name", ""),
                            "arguments": b.get("input", {}) or {},
                        },
                    })
            msg = {"role": "assistant", "content": "\n".join(text_parts)}
            if tool_calls:
                msg["tool_calls"] = tool_calls
            out.append(msg)

        else:
            out.append({"role": role, "content": _stringify(content)})
    return out
