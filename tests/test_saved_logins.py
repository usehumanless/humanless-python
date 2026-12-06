from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Dict, List

import pytest
from fake_api import FakeApi

from humanless import AsyncHumanless, Humanless, HumanlessError

SITE = "https://app.example.test"
STATE: Dict[str, Any] = {
    "cookies": [{"name": "sid", "value": "abc", "domain": "app.example.test", "path": "/", "expires": -1, "httpOnly": True, "secure": True, "sameSite": "Lax"}],
    "origins": [{"origin": SITE, "localStorage": [{"name": "token", "value": "t"}]}],
}


def test_origin_is_encoded_and_reduced_to_scheme_and_host(hl: Humanless, api: FakeApi) -> None:
    idn = hl.create_identity()
    me = hl.identity(idn["identity_id"])
    me.logins.save(SITE, username="u@example.test", password="fake-password")
    me.logins.save(f"{SITE}/login?next=/x", notes="n")
    me.logins.save("app.example.test", notes="bare host")
    puts = [c for c in api.calls if c["method"] == "PUT"]
    enc = f"/v1/identities/{idn['identity_id']}/logins/https%3A%2F%2Fapp.example.test"
    assert [c["raw_path"] for c in puts] == [enc, enc, f"/v1/identities/{idn['identity_id']}/logins/app.example.test"]
    assert puts[0]["body"] == {"username": "u@example.test", "password": "fake-password"}
    # Omitted fields are not sent (they keep their value); None is sent (it clears).
    assert puts[1]["body"] == {"notes": "n"}
    me.logins.save(SITE, notes=None)
    assert api.calls[-1]["body"] == {"notes": None}


def test_logins_round_trip_and_generate(hl: Humanless) -> None:
    me = hl.identity(hl.create_identity()["identity_id"])
    saved = me.logins.save(SITE, username="u@example.test", password="fake-password")
    assert saved["has_password"] is True and "password" not in saved
    assert me.logins.get(SITE)["password"] == "fake-password"
    gen = me.logins.generate_password(SITE, username="u@example.test", length=24)
    assert gen["password_generated"] is True and len(gen["password"]) == 24
    assert me.logins.get(SITE)["password"] == gen["password"]
    assert [l["origin"] for l in me.logins.list()] == [SITE]
    assert me.logins.delete(SITE)["deleted"] is True
    with pytest.raises(HumanlessError) as e:
        me.logins.get(SITE)
    assert e.value.code == "login_not_found"


def test_sessions_round_trip_and_load_none(hl: Humanless, api: FakeApi) -> None:
    me = hl.identity(hl.create_identity()["identity_id"])
    assert me.sessions.load(SITE) is None
    when = datetime(2030, 1, 1, tzinfo=timezone.utc)
    s = me.sessions.save(SITE, STATE, expires_at=when)
    assert s["cookie_count"] == 1
    assert api.calls[-1]["body"] == {"storage_state": STATE, "expires_at": "2030-01-01T00:00:00+00:00"}
    me.sessions.save(SITE, STATE)
    assert "expires_at" not in api.calls[-1]["body"]
    assert me.sessions.load(SITE) == STATE
    assert me.sessions.get(SITE)["storage_state"] == STATE
    assert len(me.sessions.list()) == 1
    api.sessions[(me.id, SITE)]["expires_at"] = "expired"
    assert me.sessions.load(SITE) is None
    assert me.sessions.delete(SITE)["deleted"] is False


def test_missing_secrets_permission_is_forbidden(hl: Humanless, api: FakeApi) -> None:
    me = hl.identity(hl.create_identity()["identity_id"])
    me.sessions.save(SITE, STATE)
    api.secrets = False
    with pytest.raises(HumanlessError) as e:
        me.sessions.load(SITE)
    assert e.value.code == "forbidden" and e.value.details == {"required_permission": "secrets"}


class FakeContext:
    """Duck-typed Playwright (sync API) BrowserContext."""

    def __init__(self) -> None:
        self.cookies: List[Dict[str, Any]] = []
        self.scripts: List[str] = []

    def storage_state(self) -> Dict[str, Any]:
        return STATE

    def add_cookies(self, cookies: List[Dict[str, Any]]) -> None:
        self.cookies.extend(cookies)

    def add_init_script(self, script: str) -> None:
        self.scripts.append(script)


def test_save_and_restore_context(hl: Humanless) -> None:
    me = hl.identity(hl.create_identity()["identity_id"])
    ctx = FakeContext()
    assert me.sessions.restore_context(SITE, ctx) is False
    me.sessions.save_context(SITE, ctx)
    fresh = FakeContext()
    assert me.sessions.restore_context(SITE, fresh) is True
    assert fresh.cookies == STATE["cookies"]
    assert len(fresh.scripts) == 1 and '"token"' in fresh.scripts[0] and "__humanless_session_restored" in fresh.scripts[0]


class AsyncFakeContext(FakeContext):
    async def storage_state(self) -> Dict[str, Any]:  # type: ignore[override]
        return STATE

    async def add_cookies(self, cookies: List[Dict[str, Any]]) -> None:  # type: ignore[override]
        self.cookies.extend(cookies)

    async def add_init_script(self, script: str) -> None:  # type: ignore[override]
        self.scripts.append(script)


def test_async_client(ahl: AsyncHumanless) -> None:
    async def run() -> None:
        me = ahl.identity((await ahl.create_identity())["identity_id"])
        gen = await me.logins.generate_password(SITE)
        assert (await me.logins.get(SITE))["password"] == gen["password"]
        assert len(await me.logins.list()) == 1
        ctx = AsyncFakeContext()
        await me.sessions.save_context(SITE, ctx)
        fresh = AsyncFakeContext()
        assert await me.sessions.restore_context(SITE, fresh) is True
        assert fresh.cookies == STATE["cookies"]
        assert await me.sessions.load("https://other.example.test") is None
        await me.sessions.delete(SITE)
        await me.logins.delete(SITE)
        await ahl.aclose()

    asyncio.run(run())
