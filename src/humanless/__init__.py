"""Humanless: a verification inbox API for E2E tests and AI agents testing apps you own.

    from humanless import Humanless, now_ms

    hl = Humanless()  # reads HUMANLESS_API_KEY
    with hl.with_identity(channels=["email"]) as idn:
        since = now_ms()  # just before your app sends the code
        # ...make your app send a code to idn["email"]...
        code = hl.wait_for_code(idn["identity_id"], since=since)["code"]

Use Humanless only for apps you own or are authorized to test.
"""

from ._client import AsyncHumanless, Humanless, now_ms, with_identity
from ._errors import HumanlessError, HumanlessTimeoutError
from ._types import (
    ApiKey,
    AuditEvent,
    AuditPage,
    CreatedApiKey,
    DeletedIdentity,
    Identity,
    IdentityChannel,
    IdentityPage,
    KeyPermission,
    KeyScope,
    Message,
    TotpCode,
    WaitChannel,
)
from ._version import __version__

__all__ = [
    "ApiKey",
    "AuditEvent",
    "AuditPage",
    "CreatedApiKey",
    "IdentityPage",
    "KeyPermission",
    "KeyScope",
    "AsyncHumanless",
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
