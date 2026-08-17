"""Paylaşılan tipler: şiddet seviyesi, MITRE tekniği, SSE olay tipleri."""
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    LOW = "düşük"
    MEDIUM = "orta"
    HIGH = "yüksek"
    CRITICAL = "kritik"


class MitreTechnique(BaseModel):
    """MITRE ATT&CK teknik referansı (ör. lookup_mitre_technique çıktısı)."""
    technique_id: str = Field(..., pattern=r"^T\d{4}(\.\d{3})?$", examples=["T1558.003"])
    name: str = ""
    tactic: str = ""
    description: str = ""


class SSEEventType(str, Enum):
    """Orchestrator'ın SSE'ye yield ettiği olay tipleri (Bölüm 8, Event dataclass)."""
    STATUS = "status"
    QUERY_PENDING = "query_pending"
    QUERY_PROGRESS = "query_progress"
    ANSWER = "answer"
    ERROR = "error"
