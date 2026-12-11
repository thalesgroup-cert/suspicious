from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict


class AttachmentModel(BaseModel):
    filename: str
    content: bytes
    headers: Dict[str, str]
    parent: str


class EmailDataModel(BaseModel):
    reportedBy: str
    # A mail can have no usable From (a draft, an Exchange-style sender in a .msg): the sender is then empty, never a reason
    # to drop the submission.
    from_addr: str = Field("", alias="from")

    to: Optional[str] = None
    cc: Optional[str] = None
    bcc: Optional[str] = None

    reportedSubject: str
    reportedText: List[str]
    date: str
    headers: Dict[str, str]
    id: str
    attachments: List[AttachmentModel]

    @field_validator("from_addr", mode="before")
    @classmethod
    def missing_sender_is_empty(cls, v):
        return v or ""

    @field_validator("to", "cc", "bcc", mode="before")
    @classmethod
    def empty_to_none(cls, v):
        return v or None