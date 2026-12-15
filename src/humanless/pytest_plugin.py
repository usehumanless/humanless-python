"""pytest fixtures for Humanless (auto-registered when ``humanless`` is installed; ``pip install humanless[pytest]``).

Fixtures:

- ``humanless``: a configured :class:`humanless.Humanless` client (needs ``HUMANLESS_API_KEY``).
- ``humanless_identity``: a fresh identity for this test, deleted after it (pass or fail).
- ``new_humanless_identity``: a factory for extra identities (e.g. inviter + invitee); all are deleted after the test.
- ``humanless_identity_options``: override in a conftest to change what ``humanless_identity`` creates
  (default ``{"channels": ["email"]}``).

Use only for test accounts you own or are authorized to use.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence

import pytest

from ._client import Humanless, Since
from ._types import IdentityChannel, Message, TotpCode, WaitChannel

TOTP_MIN_SECONDS = 3


class BoundIdentity(dict):  # type: ignore[type-arg]
    """An identity dict (``identity_id``, ``email``, ``totp_secret``, ...) with helpers bound to its id."""

    def __init__(self, hl: Humanless, identity: Dict[str, Any]) -> None:
        super().__init__(identity)
        self._hl = hl

    @property
    def identity_id(self) -> str:
        return str(self["identity_id"])

    @property
    def email(self) -> Optional[str]:
        return self.get("email")

    def wait_for_code(
        self, *, channel: WaitChannel = "any", timeout: Optional[float] = None, since: Optional[Since] = None
    ) -> Message:
        """Next message with an OTP code. Pass ``since=now_ms()`` taken just before you trigger the send."""
        return self._hl.wait_for_code(self.identity_id, channel=channel, timeout=timeout, since=since)

    def wait_for_link(
        self, *, channel: WaitChannel = "any", timeout: Optional[float] = None, since: Optional[Since] = None
    ) -> Message:
        return self._hl.wait_for_link(self.identity_id, channel=channel, timeout=timeout, since=since)

    def wait_for_message(
        self, *, channel: WaitChannel = "any", timeout: Optional[float] = None, since: Optional[Since] = None
    ) -> Message:
        return self._hl.wait_for_message(self.identity_id, channel=channel, timeout=timeout, since=since)

    def totp(self, *, fresh: bool = True) -> TotpCode:
        """Current TOTP code (identity must include the "totp" channel). By default, when 3 s or less remain
        in the 30 s window, waits for the next code so it is still valid when the app checks it."""
        t = self._hl.get_totp(self.identity_id)
        if not fresh or t["seconds_remaining"] > TOTP_MIN_SECONDS:
            return t
        time.sleep(t["seconds_remaining"] + 0.25)
        return self._hl.get_totp(self.identity_id)

    def delete(self) -> None:
        """Deletes the identity now (idempotent; the fixture also deletes it after the test)."""
        self._hl.delete_identity(self.identity_id)


@pytest.fixture
def humanless_identity_options() -> Dict[str, Any]:
    """Keyword arguments for ``create_identity`` used by ``humanless_identity``. Override in a conftest."""
    return {"channels": ["email"]}


@pytest.fixture
def humanless() -> Iterator[Humanless]:
    """A configured client (``HUMANLESS_API_KEY``, optional ``HUMANLESS_BASE_URL``)."""
    try:
        client = Humanless()
    except ValueError:
        pytest.fail(
            "humanless: set HUMANLESS_API_KEY (or override the `humanless` fixture). "
            "Get a key at https://api.usehumanless.com/app",
            pytrace=False,
        )
    with client:
        yield client


@pytest.fixture
def new_humanless_identity(humanless: Humanless) -> Iterator[Callable[..., BoundIdentity]]:
    created: List[str] = []

    def make(
        channels: Optional[Sequence[IdentityChannel]] = ("email",),
        *,
        domain: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
    ) -> BoundIdentity:
        idn = humanless.create_identity(channels, domain=domain, ttl_seconds=ttl_seconds)
        created.append(idn["identity_id"])
        return BoundIdentity(humanless, dict(idn))

    try:
        yield make
    finally:
        for identity_id in created:
            try:
                humanless.delete_identity(identity_id)
            except Exception:
                pass


@pytest.fixture
def humanless_identity(humanless: Humanless, humanless_identity_options: Dict[str, Any]) -> Iterator[BoundIdentity]:
    """A fresh identity for this test, deleted after it (pass or fail)."""
    with humanless.with_identity(**humanless_identity_options) as idn:
        yield BoundIdentity(humanless, dict(idn))
