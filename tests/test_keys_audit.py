from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from humanless import AsyncHumanless, Humanless, HumanlessError

BASE = "https://api.test"
KEY = "hl_live_" + "a" * 32

Handler = Callable[[httpx.Request], httpx.Response]


class Recorder:
    def __init__(self, responder: Callable[[httpx.Request], Tuple[int, Any]]):
        self.requests: List[httpx.Request] = []
        self._responder = responder

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        status, body = self._responder(req)
        if body is None:
            return httpx.Response(status)
        return httpx.Response(status, json=body)

    @property
    def last(self) -> httpx.Request:
        return self.requests[-1]


def query(req: httpx.Request) -> Dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(str(req.url)).query).items()}


def client(rec: Recorder) -> Humanless:
    return Humanless(KEY, base_url=BASE, http_client=httpx.Client(transport=httpx.MockTransport(rec)))


IDENTITY = {
    "identity_id": "11111111-1111-1111-1111-111111111111",
    "channels": ["email"],
    "email": "hl-x@mail.test",
    "phone": None,
    "totp_secret": None,
    "status": "active",
    "expires_at": "2026-12-04T12:00:00.000Z",
    "created_at": "2026-12-04T11:00:00.000Z",
    "ended_at": None,
}
KEY_VIEW = {
    "id": "22222222-2222-2222-2222-222222222222",
    "name": "bot",
    "prefix": "hl_live_abcdefgh",
    "scope": "identities",
    "permissions": ["read", "totp"],
    "agent_name": "booking-bot",
    "identity_ids": [IDENTITY["identity_id"]],
    "expires_at": "2026-12-05T00:00:00.000Z",
    "created_at": "2026-12-04T11:00:00.000Z",
    "last_used_at": None,
    "revoked_at": None,
}


def test_list_identities_query_and_parse() -> None:
    rec = Recorder(lambda r: (200, {"identities": [IDENTITY], "next_cursor": IDENTITY["identity_id"]}))
    hl = client(rec)
    page = hl.list_identities(status="all", limit=1, cursor="abc")
    assert rec.last.method == "GET"
    assert rec.last.url.path == "/v1/identities"
    assert query(rec.last) == {"status": "all", "limit": "1", "cursor": "abc"}
    assert page["identities"][0]["identity_id"] == IDENTITY["identity_id"]
    assert page["next_cursor"] == IDENTITY["identity_id"]
    hl.list_identities()
    assert str(rec.last.url) == f"{BASE}/v1/identities"


def test_create_list_revoke_keys() -> None:
    def respond(r: httpx.Request) -> Tuple[int, Any]:
        if r.method == "POST":
            return 201, {**KEY_VIEW, "key": "hl_live_" + "b" * 32}
        if r.method == "DELETE":
            return 204, None
        return 200, {"keys": [KEY_VIEW]}

    rec = Recorder(respond)
    hl = client(rec)
    created = hl.create_key(
        name="bot",
        agent_name="booking-bot",
        scope="identities",
        identity_ids=[IDENTITY["identity_id"]],
        permissions=["read", "totp"],
        expires_at=datetime(2026, 12, 5, tzinfo=timezone.utc),
    )
    assert rec.last.url.path == "/v1/keys"
    assert json.loads(rec.last.content) == {
        "name": "bot",
        "agent_name": "booking-bot",
        "scope": "identities",
        "identity_ids": [IDENTITY["identity_id"]],
        "permissions": ["read", "totp"],
        "expires_at": "2026-12-05T00:00:00+00:00",
    }
    assert created["key"].startswith("hl_live_")
    assert [k["id"] for k in hl.list_keys()] == [KEY_VIEW["id"]]
    assert hl.revoke_key(KEY_VIEW["id"]) is None
    assert rec.last.method == "DELETE" and rec.last.url.path == f"/v1/keys/{KEY_VIEW['id']}"


def test_create_key_sends_only_given_fields() -> None:
    rec = Recorder(lambda r: (201, {**KEY_VIEW, "key": "k"}))
    client(rec).create_key(agent_name="a")
    assert json.loads(rec.last.content) == {"agent_name": "a"}


def test_audit_query() -> None:
    rec = Recorder(lambda r: (200, {"events": [], "next_cursor": None}))
    hl = client(rec)
    page = hl.audit(
        identity_id=IDENTITY["identity_id"],
        action=["message.read", "totp.read"],
        actor_id="k1",
        source="mcp",
        since=datetime(2026, 12, 1, tzinfo=timezone.utc),
        until="2026-12-04T00:00:00Z",
        limit=10,
        cursor="99",
    )
    assert page == {"events": [], "next_cursor": None}
    assert rec.last.url.path == "/v1/audit"
    assert query(rec.last) == {
        "identity_id": IDENTITY["identity_id"],
        "action": "message.read,totp.read",
        "actor_id": "k1",
        "source": "mcp",
        "since": "2026-12-01T00:00:00+00:00",
        "until": "2026-12-04T00:00:00Z",
        "limit": "10",
        "cursor": "99",
    }


def test_forbidden_error() -> None:
    body = {
        "error": {
            "code": "forbidden",
            "message": 'This API key is not allowed to create identities (missing the "create" permission)',
            "details": {"required_permission": "create", "key_scope": "identities"},
        }
    }
    hl = client(Recorder(lambda r: (403, body)))
    with pytest.raises(HumanlessError) as ei:
        hl.create_identity()
    err = ei.value
    assert err.status == 403
    assert err.is_forbidden
    assert not err.is_credits_exhausted
    assert err.details == {"required_permission": "create", "key_scope": "identities"}


def test_async_variants() -> None:
    def respond(r: httpx.Request) -> Tuple[int, Any]:
        if r.url.path == "/v1/identities":
            return 200, {"identities": [IDENTITY], "next_cursor": None}
        if r.url.path == "/v1/audit":
            return 200, {"events": [], "next_cursor": None}
        if r.method == "POST":
            return 201, {**KEY_VIEW, "key": "k"}
        if r.method == "DELETE":
            return 204, None
        return 200, {"keys": [KEY_VIEW]}

    rec = Recorder(respond)

    async def run() -> None:
        ahl = AsyncHumanless(KEY, base_url=BASE, http_client=httpx.AsyncClient(transport=httpx.MockTransport(rec)))
        assert (await ahl.list_identities(limit=5))["identities"][0]["identity_id"] == IDENTITY["identity_id"]
        assert query(rec.last) == {"limit": "5"}
        assert (await ahl.create_key(scope="identities", identity_ids=["x"]))["key"] == "k"
        assert [k["name"] for k in await ahl.list_keys()] == ["bot"]
        assert await ahl.revoke_key("abc") is None
        assert (await ahl.audit(action="key.created"))["events"] == []
        assert query(rec.last) == {"action": "key.created"}
        await ahl.aclose()

    asyncio.run(run())
