from pydantic import BaseModel, Field, HttpUrl
from typing import Optional


class CortexConfig(BaseModel):
    url: HttpUrl
    api_key: str


class CronConfig(BaseModel):
    cortex: Optional[CortexConfig] = None
    temp_dir: str = Field(default="/tmp/emailAnalysis/")
    suspicious_path: Optional[str] = Field(default="/app/Suspicious/chromadb")
