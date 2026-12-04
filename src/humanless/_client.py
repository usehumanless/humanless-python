"""Sync and async clients for the Humanless REST API. Semantics mirror the TypeScript SDK (npm "humanless")."""

from __future__ import annotations

import json
import os
import time
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from typing import (
    Any,
    AsyncIterator,
    Callable,
    ContextManager,
    Dict,
    Iterator,
    List,
    Optional,
    Sequence,
    Tuple,
    Union,
    cast,
)
from urllib.parse import quote, urlencode

import httpx

from ._errors import HumanlessError, HumanlessTimeoutError, _js_num
from ._types import (
    ApiKey,
    AuditPage,
    AuditSource,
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

DEFAULT_BASE_URL = "https://api.usehumanless.com"
#: Server-side cap on a single long-poll round.
MAX_ROUND_SECONDS = 60
DEFAULT_WAIT_SECONDS = 60
#: HTTP timeout for ordinary requests; a wait round gets its own long-poll length plus this.
DEFAULT_HTTP_TIMEOUT = 30.0

Since = Union[int, float, datetime]


def now_ms() -> int:
    """Current time as Unix milliseconds. Take it just BEFORE you trigger the send and pass it as ``since``."""
    return int(time.time() * 1000)


# ---------------------------------------------------------------------------------------------- shared helpers


def _resolve_api_key(api_key: Optional[str]) -> str:
    key = api_key if api_key is not None else os.environ.get("HUMANLESS_API_KEY")
    if not key:
        raise ValueError(
            "Humanless: api_key is required (pass api_key=... or set HUMANLESS_API_KEY). "
            "Get a key at https://api.usehumanless.com/app"
        )
    return key


def _resolve_base_url(base_url: Optional[str]) -> str:
    url = base_url if base_url is not None else (os.environ.get("HUMANLESS_BASE_URL") or DEFAULT_BASE_URL)
    return url.rstrip("/")


def _headers(api_key: str, has_body: bool) -> Dict[str, str]:
    h = {
        "authorization": f"Bearer {api_key}",
        "accept": "application/json",
        "user-agent": f"humanless-python/{__version__}",
    }
    if has_body:
        h["content-type"] = "application/json"
    return h


def _seg(identity_id: str) -> str:
    """encodeURIComponent equivalent for one path segment."""
    return quote(identity_id, safe="-_.!~*'()")


def _parse_retry_after(value: Optional[str]) -> Optional[Union[int, float]]:
    if not value:
        return None
    try:
        n = float(value)
    except ValueError:
        return None
    return int(n) if n.is_integer() else n


def _handle_response(res: httpx.Response) -> Any:
    text = res.text
    data: Any = None
    try:
        data = json.loads(text) if text else None
    except ValueError:
        pass  # non-JSON body (proxy error page etc.)
    if res.is_success:
        return data
    err = data.get("error") if isinstance(data, dict) else None
    if not isinstance(err, dict):
        err = {}
    code = err.get("code") if isinstance(err.get("code"), str) else None
    message = err.get("message") if isinstance(err.get("message"), str) else None
    details = err.get("details") if isinstance(err.get("details"), dict) else None
    raise HumanlessError(
        res.status_code,
        code or f"http_{res.status_code}",
        message or (text[:200] or res.reason_phrase),
        _parse_retry_after(res.headers.get("retry-after")),
        details,
    )


def _identity_body(
    channels: Optional[Sequence[IdentityChannel]], domain: Optional[str], ttl_seconds: Optional[int]
) -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    if channels is not None:
        body["channels"] = list(channels)
    if domain is not None:
        body["domain"] = domain
    if ttl_seconds is not None:
        body["ttl_seconds"] = ttl_seconds
    return body


def _qs(params: Dict[str, Any]) -> str:
    q = urlencode({k: v for k, v in params.items() if v is not None})
    return f"?{q}" if q else ""


def _iso(v: Union[str, datetime, None]) -> Optional[str]:
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).isoformat()
    return v


def _list_path(status: Optional[str], limit: Optional[int], cursor: Optional[str]) -> str:
    return "/v1/identities" + _qs({"status": status, "limit": limit, "cursor": cursor})


def _key_body(
    name: Optional[str],
    agent_name: Optional[str],
    scope: Optional[KeyScope],
    identity_ids: Optional[Sequence[str]],
    permissions: Optional[Sequence[KeyPermission]],
    expires_at: Union[str, datetime, None],
) -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    if name is not None:
        body["name"] = name
    if agent_name is not None:
        body["agent_name"] = agent_name
    if scope is not None:
        body["scope"] = scope
    if identity_ids is not None:
        body["identity_ids"] = list(identity_ids)
    if permissions is not None:
        body["permissions"] = list(permissions)
    if expires_at is not None:
        body["expires_at"] = _iso(expires_at)
    return body


def _audit_path(
    identity_id: Optional[str],
    action: Union[str, Sequence[str], None],
    actor_id: Optional[str],
    source: Optional[AuditSource],
    since: Union[str, datetime, None],
    until: Union[str, datetime, None],
    limit: Optional[int],
    cursor: Optional[str],
) -> str:
    act = action if (action is None or isinstance(action, str)) else ",".join(action)
    return "/v1/audit" + _qs(
        {
            "identity_id": identity_id,
            "action": act,
            "actor_id": actor_id,
            "source": source,
            "since": _iso(since),
            "until": _iso(until),
            "limit": limit,
            "cursor": cursor,
        }
    )


def _since_ms(since: Optional[Since]) -> Optional[float]:
    if since is None:
        return None
    if isinstance(since, datetime):
        if since.tzinfo is None:
            since = since.astimezone()  # naive -> local time, like JS Date
        return since.timestamp() * 1000
    return float(since)


def _iso_to_ms(s: str) -> int:
    """Date.parse equivalent for the API's ISO-8601 timestamps (e.g. 2026-01-02T03:04:05.678Z)."""
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = dt - epoch
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


class _WaitState:
    """One wait call's deadline / `since` bookkeeping, shared by the sync and async loops."""

    def __init__(self, identity_id: str, channel: WaitChannel, timeout: Optional[float], since: Optional[Since]):
        self.identity_id = identity_id
        self.channel = channel
        self.total = DEFAULT_WAIT_SECONDS if timeout is None else timeout
        self.deadline = time.monotonic() + self.total
        self.since = _since_ms(since)
        self.seen_until: Optional[str] = None  # with `since`, skip messages already rejected by `accept`

    def next_round(self) -> Tuple[str, float]:
        """Returns (path, round_seconds) or raises HumanlessTimeoutError when the deadline has passed."""
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise HumanlessTimeoutError(self.total)
        round_s = min(MAX_ROUND_SECONDS, max(0.0, round(remaining * 10) / 10))
        q: Dict[str, str] = {"channel": self.channel, "timeout": _js_num(round_s)}
        if self.since is not None:
            s = max(self.since, _iso_to_ms(self.seen_until) + 1) if self.seen_until else self.since
            q["since"] = str(int(s // 1))
        return f"/v1/identities/{_seg(self.identity_id)}/wait?{urlencode(q)}", float(round_s)


def _accept_any(m: Message) -> bool:
    return True


def _has_code(m: Message) -> bool:
    return m.get("code") is not None


def _has_url(m: Message) -> bool:
    return m.get("url") is not None


# ---------------------------------------------------------------------------------------------- sync client


class Humanless:
    """Client for the Humanless REST API.

    >>> hl = Humanless()  # reads HUMANLESS_API_KEY
    >>> idn = hl.create_identity(channels=["email"])
    >>> # ...make your app send a code to idn["email"]...
    >>> msg = hl.wait_for_code(idn["identity_id"])
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        base_url: Optional[str] = None,
        http_client: Optional[httpx.Client] = None,
        http_timeout: float = DEFAULT_HTTP_TIMEOUT,
    ) -> None:
        """
        :param api_key: Default: ``HUMANLESS_API_KEY`` from the environment.
        :param base_url: Default: ``HUMANLESS_BASE_URL`` from the environment or ``https://api.usehumanless.com``.
        :param http_client: Custom ``httpx.Client`` (tests, proxies). Not closed by :meth:`close`.
        :param http_timeout: HTTP timeout in seconds for ordinary requests (wait rounds get round length + this).
        """
        self._api_key = _resolve_api_key(api_key)
        self.base_url = _resolve_base_url(base_url)
        self._http_timeout = http_timeout
        self._owns_client = http_client is None
        self._client = http_client if http_client is not None else httpx.Client()

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "Humanless":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _request(self, method: str, path: str, body: Any = None, timeout: Optional[float] = None) -> Any:
        res = self._client.request(
            method,
            f"{self.base_url}{path}",
            headers=_headers(self._api_key, body is not None),
            content=json.dumps(body) if body is not None else None,
            timeout=timeout if timeout is not None else self._http_timeout,
        )
        return _handle_response(res)

    def create_identity(
        self,
        channels: Optional[Sequence[IdentityChannel]] = None,
        *,
        domain: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
    ) -> Identity:
        """``POST /v1/identities``.

        :param channels: Default ``["email"]``. ``"sms"`` (coming soon) needs a paid plan and leases one of the
            account's dedicated numbers. Add ``"totp"`` for 2FA.
        :param domain: Email domain to use (a platform domain or one of your verified domains).
        :param ttl_seconds: Lifetime in seconds (server default 1 hour).
        """
        return cast(Identity, self._request("POST", "/v1/identities", _identity_body(channels, domain, ttl_seconds)))

    def get_identity(self, identity_id: str) -> Identity:
        """``GET /v1/identities/:id``."""
        return cast(Identity, self._request("GET", f"/v1/identities/{_seg(identity_id)}"))

    def get_totp(self, identity_id: str) -> TotpCode:
        """``GET /v1/identities/:id/totp``: the current 6-digit code for the identity's TOTP secret."""
        return cast(TotpCode, self._request("GET", f"/v1/identities/{_seg(identity_id)}/totp"))

    def delete_identity(self, identity_id: str) -> DeletedIdentity:
        """``DELETE /v1/identities/:id``. Idempotent."""
        return cast(DeletedIdentity, self._request("DELETE", f"/v1/identities/{_seg(identity_id)}"))

    def list_identities(
        self, *, status: Optional[str] = None, limit: Optional[int] = None, cursor: Optional[str] = None
    ) -> IdentityPage:
        """``GET /v1/identities``: identities this key can use, newest first (a scoped agent key sees only its own).

        :param status: ``"active"`` (default) or ``"all"`` (also deleted/expired).
        :param cursor: ``next_cursor`` from the previous page.
        """
        return cast(IdentityPage, self._request("GET", _list_path(status, limit, cursor)))

    def list_keys(self) -> List[ApiKey]:
        """``GET /v1/keys``: the account's API keys (needs a full account key)."""
        return cast(List[ApiKey], self._request("GET", "/v1/keys")["keys"])

    def create_key(
        self,
        *,
        name: Optional[str] = None,
        agent_name: Optional[str] = None,
        scope: Optional[KeyScope] = None,
        identity_ids: Optional[Sequence[str]] = None,
        permissions: Optional[Sequence[KeyPermission]] = None,
        expires_at: Union[str, datetime, None] = None,
    ) -> CreatedApiKey:
        """``POST /v1/keys``: a (scoped) key for an agent. Needs a full account key. ``key`` is shown once.

        Identity-scoped keys (``scope="identities"``) hold at most ``read`` + ``totp``.
        """
        body = _key_body(name, agent_name, scope, identity_ids, permissions, expires_at)
        return cast(CreatedApiKey, self._request("POST", "/v1/keys", body))

    def revoke_key(self, key_id: str) -> None:
        """``DELETE /v1/keys/:id``: revoke a key immediately (needs a full account key)."""
        self._request("DELETE", f"/v1/keys/{_seg(key_id)}")

    def audit(
        self,
        *,
        identity_id: Optional[str] = None,
        action: Union[str, Sequence[str], None] = None,
        actor_id: Optional[str] = None,
        source: Optional[AuditSource] = None,
        since: Union[str, datetime, None] = None,
        until: Union[str, datetime, None] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> AuditPage:
        """``GET /v1/audit``: the account's audit log, newest first (needs an account-wide key with ``read``)."""
        path = _audit_path(identity_id, action, actor_id, source, since, until, limit, cursor)
        return cast(AuditPage, self._request("GET", path))

    def wait_for_message(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
    ) -> Message:
        """Waits for the next message (any type). Long-polls ``GET /wait``, re-polling on 408 until the
        overall deadline. Each returned message is consumed: the next call returns the next one.

        :param channel: Which inbox to watch. Default ``"any"``.
        :param timeout: Overall deadline in seconds across all long-poll rounds. Default 60.
        :param since: Unix ms (or a ``datetime``). Only messages received at/after this instant are eligible,
            consumed or not. Pass :func:`now_ms` taken just BEFORE you trigger the send to make the wait
            race-free and re-readable.
        """
        return self._wait_until(_WaitState(identity_id, channel, timeout, since), _accept_any)

    def wait_for_code(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
    ) -> Message:
        """Waits for a message that contains an OTP ``code``. Messages without a code are skipped."""
        return self._wait_until(_WaitState(identity_id, channel, timeout, since), _has_code)

    def wait_for_link(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
    ) -> Message:
        """Waits for a message that contains a magic-link ``url``. Messages without a link are skipped."""
        return self._wait_until(_WaitState(identity_id, channel, timeout, since), _has_url)

    def _wait_until(self, st: _WaitState, accept: Callable[[Message], bool]) -> Message:
        while True:
            path, round_s = st.next_round()
            try:
                msg = cast(Message, self._request("GET", path, timeout=round_s + self._http_timeout))
            except HumanlessError as e:
                if e.status == 408:
                    continue  # round timed out; deadline check above
                raise
            if accept(msg):
                return msg
            st.seen_until = msg["received_at"]

    @contextmanager
    def with_identity(
        self,
        channels: Optional[Sequence[IdentityChannel]] = None,
        *,
        domain: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
    ) -> Iterator[Identity]:
        """Creates an identity, yields it, and ALWAYS deletes it afterwards (even if the block raises).

        >>> with hl.with_identity(channels=["email"]) as idn:
        ...     ...
        """
        identity = self.create_identity(channels, domain=domain, ttl_seconds=ttl_seconds)
        try:
            yield identity
        finally:
            try:
                self.delete_identity(identity["identity_id"])
            except Exception:
                pass


# ---------------------------------------------------------------------------------------------- async client


class AsyncHumanless:
    """Async client for the Humanless REST API (same methods as :class:`Humanless`, awaitable)."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        base_url: Optional[str] = None,
        http_client: Optional[httpx.AsyncClient] = None,
        http_timeout: float = DEFAULT_HTTP_TIMEOUT,
    ) -> None:
        self._api_key = _resolve_api_key(api_key)
        self.base_url = _resolve_base_url(base_url)
        self._http_timeout = http_timeout
        self._owns_client = http_client is None
        self._client = http_client if http_client is not None else httpx.AsyncClient()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> "AsyncHumanless":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    async def _request(self, method: str, path: str, body: Any = None, timeout: Optional[float] = None) -> Any:
        res = await self._client.request(
            method,
            f"{self.base_url}{path}",
            headers=_headers(self._api_key, body is not None),
            content=json.dumps(body) if body is not None else None,
            timeout=timeout if timeout is not None else self._http_timeout,
        )
        return _handle_response(res)

    async def create_identity(
        self,
        channels: Optional[Sequence[IdentityChannel]] = None,
        *,
        domain: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
    ) -> Identity:
        """``POST /v1/identities``. See :meth:`Humanless.create_identity`."""
        body = _identity_body(channels, domain, ttl_seconds)
        return cast(Identity, await self._request("POST", "/v1/identities", body))

    async def get_identity(self, identity_id: str) -> Identity:
        return cast(Identity, await self._request("GET", f"/v1/identities/{_seg(identity_id)}"))

    async def get_totp(self, identity_id: str) -> TotpCode:
        return cast(TotpCode, await self._request("GET", f"/v1/identities/{_seg(identity_id)}/totp"))

    async def delete_identity(self, identity_id: str) -> DeletedIdentity:
        return cast(DeletedIdentity, await self._request("DELETE", f"/v1/identities/{_seg(identity_id)}"))

    async def list_identities(
        self, *, status: Optional[str] = None, limit: Optional[int] = None, cursor: Optional[str] = None
    ) -> IdentityPage:
        """See :meth:`Humanless.list_identities`."""
        return cast(IdentityPage, await self._request("GET", _list_path(status, limit, cursor)))

    async def list_keys(self) -> List[ApiKey]:
        return cast(List[ApiKey], (await self._request("GET", "/v1/keys"))["keys"])

    async def create_key(
        self,
        *,
        name: Optional[str] = None,
        agent_name: Optional[str] = None,
        scope: Optional[KeyScope] = None,
        identity_ids: Optional[Sequence[str]] = None,
        permissions: Optional[Sequence[KeyPermission]] = None,
        expires_at: Union[str, datetime, None] = None,
    ) -> CreatedApiKey:
        """See :meth:`Humanless.create_key`."""
        body = _key_body(name, agent_name, scope, identity_ids, permissions, expires_at)
        return cast(CreatedApiKey, await self._request("POST", "/v1/keys", body))

    async def revoke_key(self, key_id: str) -> None:
        await self._request("DELETE", f"/v1/keys/{_seg(key_id)}")

    async def audit(
        self,
        *,
        identity_id: Optional[str] = None,
        action: Union[str, Sequence[str], None] = None,
        actor_id: Optional[str] = None,
        source: Optional[AuditSource] = None,
        since: Union[str, datetime, None] = None,
        until: Union[str, datetime, None] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> AuditPage:
        """See :meth:`Humanless.audit`."""
        path = _audit_path(identity_id, action, actor_id, source, since, until, limit, cursor)
        return cast(AuditPage, await self._request("GET", path))

    async def wait_for_message(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
    ) -> Message:
        """See :meth:`Humanless.wait_for_message`."""
        return await self._wait_until(_WaitState(identity_id, channel, timeout, since), _accept_any)

    async def wait_for_code(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
    ) -> Message:
        return await self._wait_until(_WaitState(identity_id, channel, timeout, since), _has_code)

    async def wait_for_link(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
    ) -> Message:
        return await self._wait_until(_WaitState(identity_id, channel, timeout, since), _has_url)

    async def _wait_until(self, st: _WaitState, accept: Callable[[Message], bool]) -> Message:
        while True:
            path, round_s = st.next_round()
            try:
                msg = cast(Message, await self._request("GET", path, timeout=round_s + self._http_timeout))
            except HumanlessError as e:
                if e.status == 408:
                    continue
                raise
            if accept(msg):
                return msg
            st.seen_until = msg["received_at"]

    @asynccontextmanager
    async def with_identity(
        self,
        channels: Optional[Sequence[IdentityChannel]] = None,
        *,
        domain: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
    ) -> AsyncIterator[Identity]:
        """``async with hl.with_identity(channels=["email"]) as idn:`` deletes the identity afterwards, always."""
        identity = await self.create_identity(channels, domain=domain, ttl_seconds=ttl_seconds)
        try:
            yield identity
        finally:
            try:
                await self.delete_identity(identity["identity_id"])
            except Exception:
                pass


def with_identity(
    hl: Humanless,
    channels: Optional[Sequence[IdentityChannel]] = None,
    *,
    domain: Optional[str] = None,
    ttl_seconds: Optional[int] = None,
) -> ContextManager[Identity]:
    """Module-level form of :meth:`Humanless.with_identity` (mirrors the TS ``withIdentity(hl, opts, fn)``)."""
    return hl.with_identity(channels, domain=domain, ttl_seconds=ttl_seconds)
