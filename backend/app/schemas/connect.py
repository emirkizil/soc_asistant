"""SIEM bağlantı testi + kayıt modelleri (/api/connect)."""
from typing import Literal

from pydantic import BaseModel, Field


class ConnectRequest(BaseModel):
    adapter: Literal["splunk"] = "splunk"    # gelecekte: elastic, wazuh
    base_url: str = Field(..., examples=["https://splunk01.lab.local:8089"])
    token: str = Field(..., description="Salt-okunur servis hesabı tokeni; Fernet ile şifrelenip saklanır")
    verify_ssl: bool = True
    default_index: str = "main"


class ConnectResponse(BaseModel):
    ok: bool
    adapter: str
    message: str = ""
