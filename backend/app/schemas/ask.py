"""/api/ask ve /api/approve request/response modelleri (Bölüm 10)."""
from typing import Literal

from pydantic import BaseModel, Field


class AskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=4000)
    conversation_id: str
    mode: Literal["auto", "quick", "deep"] = "auto"  # dinamik iterasyon bütçesi (Bölüm 8.1)


class ApprovalRequest(BaseModel):
    conversation_id: str
    approved: bool


class ApprovalResponse(BaseModel):
    ok: bool = True


# --- SSE olay veri gövdeleri (event: <type>\ndata: <json> içindeki data) ---

class QueryPendingData(BaseModel):
    """Onay modalına giden sorgu önerisi."""
    query: str
    purpose: str = ""
    warnings: list[str] = []


class QueryProgressData(BaseModel):
    state: Literal["QUEUED", "RUNNING", "DONE", "FAILED"]
    message: str = ""
    scanned: int = 0


class AnswerData(BaseModel):
    text: str


class ErrorData(BaseModel):
    message: str
