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


class Approval(TypedDict):
    """A human approval request for a code or link (identities with ``require_approval``)."""

    approval_id: str
    status: Literal["pending", "approved", "denied", "expired"]
    expires_at: str
    review_url: str


class ApprovalPending(TypedDict):
    """What ``GET /wait`` answers (HTTP 202) while a code is held for the owner's approval."""

    status: Literal["approval_pending"]
    type: Literal["otp", "magic_link", "raw"]
    code: None
    url: None
    channel: Literal["email", "sms"]
    sender: str
    subject: None
    received_at: str
    raw_snippet: str
    approval: Approval


class TotpCode(TypedDict):
    code: str
    seconds_remaining: int


class DeletedIdentity(TypedDict):
    identity_id: str
    status: Literal["deleted"]


#: "secrets" = read saved passwords and browser sessions back (default keys hold it; agent keys only when granted).
KeyPermission = Literal["create", "read", "delete", "totp", "secrets"]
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


class SavedLogin(TypedDict):
    """A saved login (``list_logins`` / ``save_login``). The password only comes from ``get_login`` / ``generate_password``."""

    identity_id: str
    #: Canonical site origin, e.g. ``"https://app.example.com"``.
    origin: str
    username: Optional[str]
    notes: Optional[str]
    has_password: bool
    password_generated: bool
    created_at: str
    updated_at: str
    last_read_at: Optional[str]
    #: Saved logins end with their identity.
    identity_expires_at: str


class SavedLoginWithPassword(SavedLogin):
    password: Optional[str]


class SavedSession(TypedDict):
    """A saved browser session (metadata). The storage state only comes from ``get_session`` / ``load_session``."""

    identity_id: str
    origin: str
    size_bytes: int
    cookie_count: int
    origin_count: int
    saved_at: str
    #: The expiry given when it was saved (None = none of its own).
    expires_at: Optional[str]
    #: When it stops being served: the earlier of expires_at and the identity's end.
    available_until: str
    last_read_at: Optional[str]
    identity_expires_at: str


class SavedSessionWithState(SavedSession):
    #: Playwright storage state: ``{"cookies": [...], "origins": [...]}``.
    storage_state: Dict[str, Any]


class DeletedSaved(TypedDict):
    identity_id: str
    origin: str
    deleted: bool
class Passkey(TypedDict):
    """A passkey held by an identity. Humanless is the authenticator: the private key never leaves the server."""

    passkey_id: str
    identity_id: str
    #: base64url credential id (``PublicKeyCredential.id``).
    credential_id: str
    rp_id: str
    rp_name: Optional[str]
    #: Origin it was registered on.
    origin: str
    user_name: Optional[str]
    user_display_name: Optional[str]
    user_handle: str
    algorithm: Literal["ES256", "EdDSA", "RS256"]
    cose_algorithm: int
    #: COSE_Key, base64url.
    public_key: str
    authenticator_attachment: Literal["platform", "cross-platform"]
    aaguid: str
    sign_count: int
    created_at: str
    last_used_at: Optional[str]
    revoked_at: Optional[str]
    revoked_reason: Optional[str]


class RegisteredPasskey(TypedDict):
    passkey_id: str
    identity_id: str
    credential_id: str
    rp_id: str
    origin: str
    user_name: Optional[str]
    algorithm: str
    sign_count: int
    identity_expires_at: str
    warning: str
    replaced_passkey_ids: List[str]
    #: RegistrationResponseJSON: the result of ``navigator.credentials.create()`` for the page.
    response: Dict[str, Any]


class PasskeyAssertion(TypedDict):
    passkey_id: str
    identity_id: str
    credential_id: str
    rp_id: str
    origin: str
    user_name: Optional[str]
    sign_count: int
    #: AuthenticationResponseJSON: the result of ``navigator.credentials.get()`` for the page.
    response: Dict[str, Any]


class DeletedPasskey(TypedDict):
    passkey_id: str
    status: Literal["revoked"]
