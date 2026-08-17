"""Konuşma geçmişi response modelleri (/api/history)."""
from datetime import datetime

from pydantic import BaseModel


class MessageOut(BaseModel):
    role: str                  # "user" | "assistant"
    content: str
    ts: datetime | None = None


class ConversationSummary(BaseModel):
    id: str
    created_at: datetime
    title: str = ""            # ilk sorudan türetilir


class ConversationDetail(BaseModel):
    id: str
    created_at: datetime
    messages: list[MessageOut] = []
