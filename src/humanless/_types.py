"""Response shapes of the Humanless REST API (plain dicts, typed with TypedDict)."""

from __future__ import annotations

from typing import List, Literal, Optional, TypedDict

IdentityChannel = Literal["email", "sms", "totp"]
WaitChannel = Literal["any", "email", "sms"]


class Identity(TypedDict):
    identity_id: str
    channels: List[IdentityChannel]
    email: Optional[str]
    phone: Optional[str]
    totp_secret: Optional[str]
    status: Literal["active", "deleted", "expired"]
    expires_at: str
    created_at: str
    ended_at: Optional[str]


class Message(TypedDict):
    type: Literal["otp", "magic_link", "raw"]
    code: Optional[str]
    url: Optional[str]
    channel: Literal["email", "sms"]
    sender: str
    subject: Optional[str]
    received_at: str
    raw_snippet: str


class TotpCode(TypedDict):
    code: str
    seconds_remaining: int


class DeletedIdentity(TypedDict):
    identity_id: str
    status: Literal["deleted"]
