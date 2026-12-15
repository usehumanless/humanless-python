"""Humanless: 2FA and verification codes for AI agents and E2E tests, on accounts you own.

    from humanless import Humanless, now_ms

    hl = Humanless()  # reads HUMANLESS_API_KEY
    with hl.with_identity(channels=["email"]) as idn:
        since = now_ms()  # just before your app sends the code
        # ...make your app send a code to idn["email"]...
        code = hl.wait_for_code(idn["identity_id"], since=since)["code"]

Use Humanless only for accounts you own or are authorized to use.
"""

from ._client import (
    AsyncHumanless,
    AsyncIdentityHandle,
    AsyncIdentityPasskeys,
    Humanless,
    IdentityHandle,
    IdentityPasskeys,
    is_approval_pending,
    now_ms,
    with_identity,
)
from ._errors import HumanlessError, HumanlessTimeoutError
from ._types import (
    ApiKey,
    Approval,
    ApprovalPending,
    AuditEvent,
    AuditPage,
    CreatedApiKey,
    DeletedIdentity,
    DeletedPasskey,
    Identity,
    IdentityChannel,
    IdentityPage,
    KeyPermission,
    KeyScope,
    Message,
    SavedLogin,
    SavedLoginWithPassword,
    SavedSession,
    SavedSessionWithState,
    Passkey,
    PasskeyAssertion,
    RegisteredPasskey,
    TotpCode,
    WaitChannel,
)
from ._version import __version__
from ._webhook import (
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    WebhookVerificationError,
    verify_webhook,
)

__all__ = [
    "ApiKey",
    "Approval",
    "ApprovalPending",
    "DEFAULT_WEBHOOK_TOLERANCE_SECONDS",
    "WEBHOOK_SIGNATURE_HEADER",
    "WebhookVerificationError",
    "is_approval_pending",
    "verify_webhook",
    "AuditEvent",
    "AuditPage",
    "CreatedApiKey",
    "IdentityPage",
    "KeyPermission",
    "KeyScope",
    "AsyncHumanless",
    "AsyncIdentityHandle",
    "IdentityHandle",
    "SavedLogin",
    "SavedLoginWithPassword",
    "SavedSession",
    "SavedSessionWithState",
    "AsyncIdentityPasskeys",
    "DeletedPasskey",
    "IdentityPasskeys",
    "Passkey",
    "PasskeyAssertion",
    "RegisteredPasskey",
    "DeletedIdentity",
    "Humanless",
    "HumanlessError",
    "HumanlessTimeoutError",
    "Identity",
    "IdentityChannel",
    "Message",
    "TotpCode",
    "WaitChannel",
    "__version__",
    "now_ms",
    "with_identity",
]
