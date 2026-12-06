from __future__ import annotations

from typing import Any, Dict, Optional, Union


class HumanlessError(Exception):
    """Any non-2xx API response. ``code`` is the API's machine-readable error code."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        retry_after_seconds: Optional[Union[int, float]] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.retry_after_seconds = retry_after_seconds
        #: The API's machine-readable ``error.details``, when present (e.g. quota numbers and ``billing_url``).
        self.details = details

    @property
    def is_sms_quota_exceeded(self) -> bool:
        """True for ``sms_quota_exceeded`` (402): the account's included SMS are used up and its credits
        can't pay for more, so NEW SMS identities are refused until the owner tops up credits or upgrades
        (``details["billing_url"]``). Existing SMS identities keep receiving. Fall back to email/TOTP."""
        return self.code == "sms_quota_exceeded"

    @property
    def is_credits_exhausted(self) -> bool:
        """True for ``credits_exhausted`` (402): no subscription, no unused included identities and no
        credits to pay for another identity. Nothing was created; retrying won't help until the owner tops
        up credits or subscribes (``details["billing_url"]``)."""
        return self.code == "credits_exhausted"

    @property
    def is_plan_limit(self) -> bool:
        """True for ``plan_limit`` (429): the plan's cap on identities active at the same time is reached.
        Delete identities you are done with, or upgrade (``details["upgrade_url"]``). Not a rate limit."""
        return self.code == "plan_limit"

    @property
    def is_email_quota_exceeded(self) -> bool:
        """True for ``email_quota_exceeded`` (402): the plan's included emails are used up and credits can't
        pay for more. Existing identities keep receiving mail; new identities are refused until a top-up."""
        return self.code == "email_quota_exceeded"

    @property
    def is_plan_upgrade_required(self) -> bool:
        """True for ``plan_upgrade_required`` (403): a Team / Scale feature (scoped keys, audit log)."""
        return self.code == "plan_upgrade_required"

    @property
    def is_forbidden(self) -> bool:
        """True for ``forbidden`` (403): this API key lacks a permission (``details["required_permission"]``)
        or the route needs an account-wide key (``details["required_scope"]``). Don't retry with the same key."""
        return self.code == "forbidden"

    def __repr__(self) -> str:
        return f"{type(self).__name__}(status={self.status!r}, code={self.code!r}, message={self.message!r})"


class HumanlessTimeoutError(HumanlessError):
    """Raised by wait_for_code / wait_for_link / wait_for_message when the overall deadline passes."""

    def __init__(self, seconds: Union[int, float]) -> None:
        super().__init__(408, "timeout", f"No matching message arrived within {_js_num(seconds)}s")


def _js_num(n: Union[int, float]) -> str:
    """Formats a number the way JavaScript's String(n) does for the values we use (60, 12.3, 0)."""
    if isinstance(n, float) and n.is_integer():
        return str(int(n))
    return str(n)
