from pydantic import AnyUrl, BaseModel, Field
from typing import Any, Dict, Optional


class MISPConfig(BaseModel):
    url:         AnyUrl
    key:         str
    ssl_verify:  bool = True


class MISPSettings(BaseModel):
    suspicious: MISPConfig
    security:   Optional[MISPConfig] = None  # no second server
    tags:       Optional[Dict[str, Any]] = Field(default_factory=dict)