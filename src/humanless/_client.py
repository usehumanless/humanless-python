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
    Set,
    Tuple,
    Union,
    cast,
)
from urllib.parse import quote, urlencode, urlsplit

import httpx

from ._errors import HumanlessError, HumanlessTimeoutError, _js_num
from ._types import (
    ApiKey,
    ApprovalPending,
    AuditPage,
    AuditSource,
    CreatedApiKey,
    DeletedIdentity,
    DeletedSaved,
    Identity,
    IdentityChannel,
    IdentityPage,
    KeyPermission,
    KeyScope,
    DeletedPasskey,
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

DEFAULT_BASE_URL = "https://api.usehumanless.com"
#: Server-side cap on a single long-poll round.
MAX_ROUND_SECONDS = 60
DEFAULT_WAIT_SECONDS = 60
#: HTTP timeout for ordinary requests; a wait round gets its own long-poll length plus this.
DEFAULT_HTTP_TIMEOUT = 30.0

Since = Union[int, float, datetime]
OnApprovalPending = Callable[[ApprovalPending], None]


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
    channels: Optional[Sequence[IdentityChannel]],
    domain: Optional[str],
    ttl_seconds: Optional[int],
    require_approval: Optional[bool] = None,
) -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    if require_approval is not None:
        body["require_approval"] = require_approval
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


_UNSET: Any = object()
_SESSION_GONE = ("session_not_found", "session_expired")


def _site(origin: str) -> str:
    """Origin for the URL path: a full http(s) URL keeps only scheme + host (the API normalizes the rest)."""
    s = str(origin).strip()
    if s.lower().startswith(("http://", "https://")):
        parts = urlsplit(s)
        if parts.netloc:
            return f"{parts.scheme.lower()}://{parts.netloc}"
    return s


def _site_path(identity_id: str, kind: str, origin: str) -> str:
    return f"/v1/identities/{_seg(identity_id)}/{kind}/{quote(_site(origin), safe='')}"


def _login_body(username: Any, password: Any, notes: Any) -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    for k, v in (("username", username), ("password", password), ("notes", notes)):
        if v is not _UNSET:
            body[k] = v
    return body


def _generate_body(username: Optional[str], length: Optional[int], symbols: Optional[bool]) -> Dict[str, Any]:
    return {k: v for k, v in (("username", username), ("length", length), ("symbols", symbols)) if v is not None}


def _session_body(state: Dict[str, Any], expires_at: Any) -> Dict[str, Any]:
    body: Dict[str, Any] = {"storage_state": state}
    if expires_at is not _UNSET:
        body["expires_at"] = _iso(expires_at)
    return body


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


def _passkeys_path(identity_id: str, rest: str = "") -> str:
    return f"/v1/identities/{_seg(identity_id)}/passkeys{rest}"


def _passkey_body(options: Dict[str, Any], origin: str, credential_id: Optional[str] = None) -> Dict[str, Any]:
    if not isinstance(options, dict):
        raise TypeError("options must be the WebAuthn options dict the site produced (its JSON form)")
    body: Dict[str, Any] = {"options": options, "origin": origin}
    if credential_id:
        body["credential_id"] = credential_id
    return body


def _passkeys_list_path(identity_id: str, rp_id: Optional[str], include_revoked: bool) -> str:
    params: Dict[str, Any] = {}
    if rp_id:
        params["rp_id"] = rp_id
    if include_revoked:
        params["include_revoked"] = "true"
    q = urlencode(params)
    return _passkeys_path(identity_id) + (f"?{q}" if q else "")


class IdentityPasskeys:
    """``hl.passkeys(identity_id)``: one identity's passkeys (``register``, ``assert_`` / ``sign_in``, ``list``, ``delete``)."""

    def __init__(self, hl: "Humanless", identity_id: str):
        self._hl = hl
        self.identity_id = identity_id

    def register(self, options: Dict[str, Any], origin: str) -> RegisteredPasskey:
        return self._hl.register_passkey(self.identity_id, options, origin)

    def assert_(self, options: Dict[str, Any], origin: str, *, credential_id: Optional[str] = None) -> PasskeyAssertion:
        return self._hl.assert_passkey(self.identity_id, options, origin, credential_id=credential_id)

    sign_in = assert_

    def list(self, *, rp_id: Optional[str] = None, include_revoked: bool = False) -> List[Passkey]:
        return self._hl.list_passkeys(self.identity_id, rp_id=rp_id, include_revoked=include_revoked)

    def delete(self, passkey_id: str) -> DeletedPasskey:
        return self._hl.delete_passkey(self.identity_id, passkey_id)


class AsyncIdentityPasskeys:
    """Async variant of :class:`IdentityPasskeys`."""

    def __init__(self, hl: "AsyncHumanless", identity_id: str):
        self._hl = hl
        self.identity_id = identity_id

    async def register(self, options: Dict[str, Any], origin: str) -> RegisteredPasskey:
        return await self._hl.register_passkey(self.identity_id, options, origin)

    async def assert_(self, options: Dict[str, Any], origin: str, *, credential_id: Optional[str] = None) -> PasskeyAssertion:
        return await self._hl.assert_passkey(self.identity_id, options, origin, credential_id=credential_id)

    sign_in = assert_

    async def list(self, *, rp_id: Optional[str] = None, include_revoked: bool = False) -> List[Passkey]:
        return await self._hl.list_passkeys(self.identity_id, rp_id=rp_id, include_revoked=include_revoked)

    async def delete(self, passkey_id: str) -> DeletedPasskey:
        return await self._hl.delete_passkey(self.identity_id, passkey_id)


class _WaitState:
    """One wait call's deadline / `since` bookkeeping, shared by the sync and async loops."""

    def __init__(
        self,
        identity_id: str,
        channel: WaitChannel,
        timeout: Optional[float],
        since: Optional[Since],
        on_approval_pending: Optional[OnApprovalPending] = None,
    ):
        self.identity_id = identity_id
        self.on_approval_pending = on_approval_pending
        self.notified: Set[str] = set()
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

    def held(self, msg: Any) -> bool:
        """True (after reporting it once) when GET /wait answered 202 approval_pending: keep waiting without
        advancing ``since`` past the held message. The server answers again when the owner decides."""
        if not is_approval_pending(msg):
            return False
        approval_id = msg["approval"]["approval_id"]
        if approval_id not in self.notified:
            self.notified.add(approval_id)
            if self.on_approval_pending is not None:
                self.on_approval_pending(cast(ApprovalPending, msg))
        return True


def is_approval_pending(m: Any) -> bool:
    """True for the 202 ``approval_pending`` answer of ``GET /wait`` (identity with ``require_approval``)."""
    return isinstance(m, dict) and m.get("status") == "approval_pending"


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
        require_approval: Optional[bool] = None,
    ) -> Identity:
        """``POST /v1/identities``.

        :param channels: Default ``["email"]``. ``"sms"`` is not available yet (a later add-on). Add ``"totp"`` for 2FA.
        :param domain: Email domain to use (a platform domain or one of your verified domains).
        :param ttl_seconds: Lifetime in seconds (server default 1 hour).
        :param require_approval: Hold every code/link until the account owner approves it (where the server has
            human approval turned on).
        """
        return cast(Identity, self._request("POST", "/v1/identities", _identity_body(channels, domain, ttl_seconds, require_approval)))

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

    # ---- saved logins and browser sessions (for your own apps, or apps you have permission to test)

    def identity(self, identity_id: str) -> "IdentityHandle":
        """Saved logins and sessions of one identity: ``hl.identity(id).logins.save(...)`` / ``.sessions.load(...)``."""
        return IdentityHandle(self, identity_id)

    def save_login(
        self, identity_id: str, origin: str, *, username: Any = _UNSET, password: Any = _UNSET, notes: Any = _UNSET
    ) -> SavedLogin:
        """``PUT /v1/identities/:id/logins/:origin``. Omitted fields keep their saved value; ``None`` clears. Never echoes the password."""
        return cast(SavedLogin, self._request("PUT", _site_path(identity_id, "logins", origin), _login_body(username, password, notes)))

    def generate_password(
        self, identity_id: str, origin: str, *, username: Optional[str] = None, length: Optional[int] = None, symbols: Optional[bool] = None
    ) -> SavedLoginWithPassword:
        """``POST .../logins/:origin/generate-password``: a strong password, stored and returned once."""
        path = _site_path(identity_id, "logins", origin) + "/generate-password"
        return cast(SavedLoginWithPassword, self._request("POST", path, _generate_body(username, length, symbols)))

    def get_login(self, identity_id: str, origin: str) -> SavedLoginWithPassword:
        """``GET .../logins/:origin``: the login with its password (needs the "secrets" permission; audited)."""
        return cast(SavedLoginWithPassword, self._request("GET", _site_path(identity_id, "logins", origin)))

    def list_logins(self, identity_id: str) -> List[SavedLogin]:
        """``GET .../logins``: metadata only."""
        return cast(List[SavedLogin], self._request("GET", f"/v1/identities/{_seg(identity_id)}/logins")["logins"])

    def delete_login(self, identity_id: str, origin: str) -> DeletedSaved:
        """``DELETE .../logins/:origin``. Idempotent."""
        return cast(DeletedSaved, self._request("DELETE", _site_path(identity_id, "logins", origin)))

    def save_session(self, identity_id: str, origin: str, storage_state: Dict[str, Any], *, expires_at: Any = _UNSET) -> SavedSession:
        """``PUT .../sessions/:origin``: a Playwright storage state (``context.storage_state()``), at most 512 KB."""
        path = _site_path(identity_id, "sessions", origin)
        return cast(SavedSession, self._request("PUT", path, _session_body(storage_state, expires_at)))

    def get_session(self, identity_id: str, origin: str) -> SavedSessionWithState:
        """``GET .../sessions/:origin`` (needs the "secrets" permission; audited)."""
        return cast(SavedSessionWithState, self._request("GET", _site_path(identity_id, "sessions", origin)))

    def load_session(self, identity_id: str, origin: str) -> Optional[Dict[str, Any]]:
        """The saved storage state, or None when none is saved or it expired."""
        try:
            return self.get_session(identity_id, origin)["storage_state"]
        except HumanlessError as e:
            if e.code in _SESSION_GONE:
                return None
            raise

    def list_sessions(self, identity_id: str) -> List[SavedSession]:
        """``GET .../sessions``: metadata only."""
        return cast(List[SavedSession], self._request("GET", f"/v1/identities/{_seg(identity_id)}/sessions")["sessions"])

    def delete_session(self, identity_id: str, origin: str) -> DeletedSaved:
        """``DELETE .../sessions/:origin``. Idempotent."""
        return cast(DeletedSaved, self._request("DELETE", _site_path(identity_id, "sessions", origin)))

    # ---- passkeys (WebAuthn): Humanless acts as the authenticator; private keys never leave the server ----

    def register_passkey(self, identity_id: str, options: Dict[str, Any], origin: str) -> RegisteredPasskey:
        """``POST /v1/identities/:id/passkeys/register``: ``navigator.credentials.create()`` on behalf of the page.

        For your own apps, or apps you have permission to test.

        :param options: What the page passed as ``publicKey`` (PublicKeyCredentialCreationOptionsJSON: base64url strings).
        :param origin: The page's origin (or URL), e.g. ``https://app.example.com``; it must match the site's RP ID.
        :returns: ``response`` is the registration response JSON to hand to the page / the site's verify endpoint.
        """
        return cast(RegisteredPasskey, self._request("POST", _passkeys_path(identity_id, "/register"), _passkey_body(options, origin)))

    def assert_passkey(
        self, identity_id: str, options: Dict[str, Any], origin: str, *, credential_id: Optional[str] = None
    ) -> PasskeyAssertion:
        """``POST /v1/identities/:id/passkeys/assert``: sign in (``navigator.credentials.get()``); the sign count goes up by one.

        :param credential_id: Picks one of several passkeys for the site when it lists no ``allowCredentials``.
        """
        body = _passkey_body(options, origin, credential_id)
        return cast(PasskeyAssertion, self._request("POST", _passkeys_path(identity_id, "/assert"), body))

    def list_passkeys(self, identity_id: str, *, rp_id: Optional[str] = None, include_revoked: bool = False) -> List[Passkey]:
        """``GET /v1/identities/:id/passkeys``: never includes private keys."""
        return cast(List[Passkey], self._request("GET", _passkeys_list_path(identity_id, rp_id, include_revoked))["passkeys"])

    def delete_passkey(self, identity_id: str, passkey_id: str) -> DeletedPasskey:
        """``DELETE /v1/identities/:id/passkeys/:pid``: destroys the private key. Idempotent."""
        return cast(DeletedPasskey, self._request("DELETE", _passkeys_path(identity_id, f"/{_seg(passkey_id)}")))

    def passkeys(self, identity_id: str) -> IdentityPasskeys:
        """One identity's passkeys: ``hl.passkeys(id).register(options, origin)``, ``.assert_(...)``, ``.list()``, ``.delete(pid)``."""
        return IdentityPasskeys(self, identity_id)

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
        on_approval_pending: Optional[OnApprovalPending] = None,
    ) -> Message:
        """Waits for the next message (any type). Long-polls ``GET /wait``, re-polling on 408 until the
        overall deadline. Each returned message is consumed: the next call returns the next one.

        :param channel: Which inbox to watch. Default ``"any"``.
        :param timeout: Overall deadline in seconds across all long-poll rounds. Default 60.
        :param since: Unix ms (or a ``datetime``). Only messages received at/after this instant are eligible,
            consumed or not. Pass :func:`now_ms` taken just BEFORE you trigger the send to make the wait
            race-free and re-readable.
        :param on_approval_pending: Called once per approval request when the identity requires approval and the
            message is waiting for the account owner (e.g. print ``p["approval"]["review_url"]``). The wait keeps
            going: approved returns the message, denied raises HumanlessError ``approval_denied`` (403), expired
            (10 minutes) raises ``approval_expired`` (409).
        """
        return self._wait_until(_WaitState(identity_id, channel, timeout, since, on_approval_pending), _accept_any)

    def wait_for_code(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
        on_approval_pending: Optional[OnApprovalPending] = None,
    ) -> Message:
        """Waits for a message that contains an OTP ``code``. Messages without a code are skipped."""
        return self._wait_until(_WaitState(identity_id, channel, timeout, since, on_approval_pending), _has_code)

    def wait_for_link(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
        on_approval_pending: Optional[OnApprovalPending] = None,
    ) -> Message:
        """Waits for a message that contains a magic-link ``url``. Messages without a link are skipped."""
        return self._wait_until(_WaitState(identity_id, channel, timeout, since, on_approval_pending), _has_url)

    def _wait_until(self, st: _WaitState, accept: Callable[[Message], bool]) -> Message:
        while True:
            path, round_s = st.next_round()
            try:
                msg = cast(Message, self._request("GET", path, timeout=round_s + self._http_timeout))
            except HumanlessError as e:
                if e.status == 408:
                    continue  # round timed out; deadline check above
                raise
            if st.held(msg):
                continue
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
        require_approval: Optional[bool] = None,
    ) -> Identity:
        """``POST /v1/identities``. See :meth:`Humanless.create_identity`."""
        body = _identity_body(channels, domain, ttl_seconds, require_approval)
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

    # ---- saved logins and browser sessions (see the sync client)

    def identity(self, identity_id: str) -> "AsyncIdentityHandle":
        return AsyncIdentityHandle(self, identity_id)

    async def save_login(
        self, identity_id: str, origin: str, *, username: Any = _UNSET, password: Any = _UNSET, notes: Any = _UNSET
    ) -> SavedLogin:
        body = _login_body(username, password, notes)
        return cast(SavedLogin, await self._request("PUT", _site_path(identity_id, "logins", origin), body))

    async def generate_password(
        self, identity_id: str, origin: str, *, username: Optional[str] = None, length: Optional[int] = None, symbols: Optional[bool] = None
    ) -> SavedLoginWithPassword:
        path = _site_path(identity_id, "logins", origin) + "/generate-password"
        return cast(SavedLoginWithPassword, await self._request("POST", path, _generate_body(username, length, symbols)))

    async def get_login(self, identity_id: str, origin: str) -> SavedLoginWithPassword:
        return cast(SavedLoginWithPassword, await self._request("GET", _site_path(identity_id, "logins", origin)))

    async def list_logins(self, identity_id: str) -> List[SavedLogin]:
        return cast(List[SavedLogin], (await self._request("GET", f"/v1/identities/{_seg(identity_id)}/logins"))["logins"])

    async def delete_login(self, identity_id: str, origin: str) -> DeletedSaved:
        return cast(DeletedSaved, await self._request("DELETE", _site_path(identity_id, "logins", origin)))

    async def save_session(
        self, identity_id: str, origin: str, storage_state: Dict[str, Any], *, expires_at: Any = _UNSET
    ) -> SavedSession:
        path = _site_path(identity_id, "sessions", origin)
        return cast(SavedSession, await self._request("PUT", path, _session_body(storage_state, expires_at)))

    async def get_session(self, identity_id: str, origin: str) -> SavedSessionWithState:
        return cast(SavedSessionWithState, await self._request("GET", _site_path(identity_id, "sessions", origin)))

    async def load_session(self, identity_id: str, origin: str) -> Optional[Dict[str, Any]]:
        try:
            return (await self.get_session(identity_id, origin))["storage_state"]
        except HumanlessError as e:
            if e.code in _SESSION_GONE:
                return None
            raise

    async def list_sessions(self, identity_id: str) -> List[SavedSession]:
        return cast(List[SavedSession], (await self._request("GET", f"/v1/identities/{_seg(identity_id)}/sessions"))["sessions"])

    async def delete_session(self, identity_id: str, origin: str) -> DeletedSaved:
        return cast(DeletedSaved, await self._request("DELETE", _site_path(identity_id, "sessions", origin)))

    # ---- passkeys: see Humanless.register_passkey -------------------------------------------------------

    async def register_passkey(self, identity_id: str, options: Dict[str, Any], origin: str) -> RegisteredPasskey:
        body = _passkey_body(options, origin)
        return cast(RegisteredPasskey, await self._request("POST", _passkeys_path(identity_id, "/register"), body))

    async def assert_passkey(
        self, identity_id: str, options: Dict[str, Any], origin: str, *, credential_id: Optional[str] = None
    ) -> PasskeyAssertion:
        body = _passkey_body(options, origin, credential_id)
        return cast(PasskeyAssertion, await self._request("POST", _passkeys_path(identity_id, "/assert"), body))

    async def list_passkeys(self, identity_id: str, *, rp_id: Optional[str] = None, include_revoked: bool = False) -> List[Passkey]:
        r = await self._request("GET", _passkeys_list_path(identity_id, rp_id, include_revoked))
        return cast(List[Passkey], r["passkeys"])

    async def delete_passkey(self, identity_id: str, passkey_id: str) -> DeletedPasskey:
        return cast(DeletedPasskey, await self._request("DELETE", _passkeys_path(identity_id, f"/{_seg(passkey_id)}")))

    def passkeys(self, identity_id: str) -> AsyncIdentityPasskeys:
        return AsyncIdentityPasskeys(self, identity_id)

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
        on_approval_pending: Optional[OnApprovalPending] = None,
    ) -> Message:
        """See :meth:`Humanless.wait_for_message`."""
        return await self._wait_until(_WaitState(identity_id, channel, timeout, since, on_approval_pending), _accept_any)

    async def wait_for_code(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
        on_approval_pending: Optional[OnApprovalPending] = None,
    ) -> Message:
        return await self._wait_until(_WaitState(identity_id, channel, timeout, since, on_approval_pending), _has_code)

    async def wait_for_link(
        self,
        identity_id: str,
        *,
        channel: WaitChannel = "any",
        timeout: Optional[float] = None,
        since: Optional[Since] = None,
        on_approval_pending: Optional[OnApprovalPending] = None,
    ) -> Message:
        return await self._wait_until(_WaitState(identity_id, channel, timeout, since, on_approval_pending), _has_url)

    async def _wait_until(self, st: _WaitState, accept: Callable[[Message], bool]) -> Message:
        while True:
            path, round_s = st.next_round()
            try:
                msg = cast(Message, await self._request("GET", path, timeout=round_s + self._http_timeout))
            except HumanlessError as e:
                if e.status == 408:
                    continue
                raise
            if st.held(msg):
                continue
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


# ---------------------------------------------------------------------------------------------- identity handles

#: localStorage marker written by restore_context so the saved values are applied once per context.
_RESTORE_SCRIPT = """
(() => {
  const saved = %s;
  const mine = saved.find((o) => o.origin === location.origin);
  if (!mine) return;
  try {
    if (localStorage.getItem("__humanless_session_restored")) return;
    for (const { name, value } of mine.localStorage || []) localStorage.setItem(name, value);
    localStorage.setItem("__humanless_session_restored", "1");
  } catch (e) {}
})();
"""


def _restore_script(state: Dict[str, Any]) -> Optional[str]:
    origins = [o for o in state.get("origins", []) if o.get("localStorage")]
    return _RESTORE_SCRIPT % json.dumps(origins) if origins else None


class _Logins:
    def __init__(self, hl: Humanless, identity_id: str) -> None:
        self._hl, self._id = hl, identity_id

    def save(self, origin: str, *, username: Any = _UNSET, password: Any = _UNSET, notes: Any = _UNSET) -> SavedLogin:
        return self._hl.save_login(self._id, origin, username=username, password=password, notes=notes)

    def generate_password(
        self, origin: str, *, username: Optional[str] = None, length: Optional[int] = None, symbols: Optional[bool] = None
    ) -> SavedLoginWithPassword:
        return self._hl.generate_password(self._id, origin, username=username, length=length, symbols=symbols)

    def get(self, origin: str) -> SavedLoginWithPassword:
        return self._hl.get_login(self._id, origin)

    def list(self) -> List[SavedLogin]:
        return self._hl.list_logins(self._id)

    def delete(self, origin: str) -> DeletedSaved:
        return self._hl.delete_login(self._id, origin)


class _Sessions:
    def __init__(self, hl: Humanless, identity_id: str) -> None:
        self._hl, self._id = hl, identity_id

    def save(self, origin: str, storage_state: Dict[str, Any], *, expires_at: Any = _UNSET) -> SavedSession:
        """``identity.sessions.save(origin, context.storage_state())``."""
        return self._hl.save_session(self._id, origin, storage_state, expires_at=expires_at)

    def load(self, origin: str) -> Optional[Dict[str, Any]]:
        """The saved storage state (pass to ``browser.new_context(storage_state=...)``), or None."""
        return self._hl.load_session(self._id, origin)

    def get(self, origin: str) -> SavedSessionWithState:
        return self._hl.get_session(self._id, origin)

    def list(self) -> List[SavedSession]:
        return self._hl.list_sessions(self._id)

    def delete(self, origin: str) -> DeletedSaved:
        return self._hl.delete_session(self._id, origin)

    def save_context(self, origin: str, context: Any, *, expires_at: Any = _UNSET) -> SavedSession:
        """Saves a Playwright (sync API) BrowserContext's session: cookies + localStorage."""
        return self.save(origin, context.storage_state(), expires_at=expires_at)

    def restore_context(self, origin: str, context: Any) -> bool:
        """Loads the saved session into an existing Playwright (sync API) BrowserContext. False if none is saved."""
        state = self.load(origin)
        if state is None:
            return False
        if state.get("cookies"):
            context.add_cookies(state["cookies"])
        script = _restore_script(state)
        if script:
            context.add_init_script(script=script)
        return True


class IdentityHandle:
    """``hl.identity(identity_id)``: ``.logins`` and ``.sessions`` of one identity."""

    def __init__(self, hl: Humanless, identity_id: str) -> None:
        self.id = identity_id
        self.logins = _Logins(hl, identity_id)
        self.sessions = _Sessions(hl, identity_id)


class _AsyncLogins:
    def __init__(self, hl: AsyncHumanless, identity_id: str) -> None:
        self._hl, self._id = hl, identity_id

    async def save(self, origin: str, *, username: Any = _UNSET, password: Any = _UNSET, notes: Any = _UNSET) -> SavedLogin:
        return await self._hl.save_login(self._id, origin, username=username, password=password, notes=notes)

    async def generate_password(
        self, origin: str, *, username: Optional[str] = None, length: Optional[int] = None, symbols: Optional[bool] = None
    ) -> SavedLoginWithPassword:
        return await self._hl.generate_password(self._id, origin, username=username, length=length, symbols=symbols)

    async def get(self, origin: str) -> SavedLoginWithPassword:
        return await self._hl.get_login(self._id, origin)

    async def list(self) -> List[SavedLogin]:
        return await self._hl.list_logins(self._id)

    async def delete(self, origin: str) -> DeletedSaved:
        return await self._hl.delete_login(self._id, origin)


class _AsyncSessions:
    def __init__(self, hl: AsyncHumanless, identity_id: str) -> None:
        self._hl, self._id = hl, identity_id

    async def save(self, origin: str, storage_state: Dict[str, Any], *, expires_at: Any = _UNSET) -> SavedSession:
        return await self._hl.save_session(self._id, origin, storage_state, expires_at=expires_at)

    async def load(self, origin: str) -> Optional[Dict[str, Any]]:
        return await self._hl.load_session(self._id, origin)

    async def get(self, origin: str) -> SavedSessionWithState:
        return await self._hl.get_session(self._id, origin)

    async def list(self) -> List[SavedSession]:
        return await self._hl.list_sessions(self._id)

    async def delete(self, origin: str) -> DeletedSaved:
        return await self._hl.delete_session(self._id, origin)

    async def save_context(self, origin: str, context: Any, *, expires_at: Any = _UNSET) -> SavedSession:
        """Saves a Playwright (async API) BrowserContext's session."""
        return await self.save(origin, await context.storage_state(), expires_at=expires_at)

    async def restore_context(self, origin: str, context: Any) -> bool:
        """Loads the saved session into an existing Playwright (async API) BrowserContext. False if none is saved."""
        state = await self.load(origin)
        if state is None:
            return False
        if state.get("cookies"):
            await context.add_cookies(state["cookies"])
        script = _restore_script(state)
        if script:
            await context.add_init_script(script=script)
        return True


class AsyncIdentityHandle:
    """``AsyncHumanless.identity(identity_id)``: awaitable ``.logins`` and ``.sessions``."""

    def __init__(self, hl: AsyncHumanless, identity_id: str) -> None:
        self.id = identity_id
        self.logins = _AsyncLogins(hl, identity_id)
        self.sessions = _AsyncSessions(hl, identity_id)
