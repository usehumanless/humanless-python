"""Response shapes of the Humanless REST API (plain dicts, typed with TypedDict)."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, TypedDict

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


KeyPermission = Literal["create", "read", "delete", "totp"]
KeyScope = Literal["account", "identities"]
AuditSource = Literal["rest", "mcp", "dashboard", "system", "admin"]


class IdentityPage(TypedDict):
    identities: List[Identity]
    next_cursor: Optional[str]


class ApiKey(TypedDict):
    id: str
    name: str
    prefix: str
    scope: KeyScope
    permissions: List[KeyPermission]
    agent_name: Optional[str]
    identity_ids: Optional[List[str]]
    expires_at: Optional[str]
    created_at: str
    last_used_at: Optional[str]
    revoked_at: Optional[str]


class CreatedApiKey(ApiKey):
    #: The secret, shown once.
    key: str


class AuditActor(TypedDict):
    type: Literal["user", "api_key", "system", "admin"]
    id: Optional[str]
    label: Optional[str]


class AuditEvent(TypedDict):
    id: str
    at: str
    action: str
    actor: AuditActor
    source: AuditSource
    identity_id: Optional[str]
    delivery_id: Optional[str]
    ip_hash: Optional[str]
    user_agent_hash: Optional[str]
    mcp_client: Optional[str]
    meta: Dict[str, Any]


class AuditPage(TypedDict):
    events: List[AuditEvent]
    next_cursor: Optional[str]
