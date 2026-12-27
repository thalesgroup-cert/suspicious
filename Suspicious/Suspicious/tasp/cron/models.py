from pydantic import BaseModel, Field, HttpUrl
from typing import Optional


class MinioConfig(BaseModel):
    endpoint: str
    access_key: Optional[str] = None  # none with platform sign-in
    secret_key: Optional[str] = None
    secure: bool = False


class CortexConfig(BaseModel):
    url: HttpUrl
    api_key: str


class CronConfig(BaseModel):
    s3: MinioConfig
    cortex: Optional[CortexConfig] = None
    temp_dir: str = Field(default="/tmp/emailAnalysis/")
    suspicious_path: Optional[str] = Field(default="/app/Suspicious/chromadb")
