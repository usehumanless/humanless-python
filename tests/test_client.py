from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any, Dict

import httpx
import pytest
from fake_api import BASE, KEY, FakeApi, iso, msg

import humanless
from humanless import AsyncHumanless, Humanless, HumanlessError, HumanlessTimeoutError, now_ms, with_identity

# Every error code the API can return (src/api/errors.ts and the places that raise them), with its status.
ERROR_CODES = [
    (400, "invalid_request"),
    (400, "invalid_json"),
    (401, "unauthorized"),
    (401, "invalid_credentials"),
    (402, "payment_required"),
    (402, "sms_quota_exceeded"),
    (402, "credits_exhausted"),
    (403, "forbidden"),
    (404, "not_found"),
    (404, "route_not_found"),
    (408, "timeout"),
    (409, "conflict"),
    (409, "all_numbers_busy"),
    (409, "channel_not_enabled"),
    (409, "email_taken"),
    (409, "number_in_use"),
    (410, "identity_ended"),
    (429, "rate_limited"),
    (429, "sms_limit_reached"),
    (500, "internal_error"),
    (503, "numbers_provisioning"),
    (503, "numbers_unavailable"),
    (503, "phone_pool_exhausted"),
    (503, "email_domain_not_configured"),
]


def run(coro: Any) -> Any:
    return asyncio.run(coro)


# ------------------------------------------------------------------------------------------------ construction


def test_api_key_from_env_and_default_base_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUMANLESS_API_KEY", KEY)
    monkeypatch.delenv("HUMANLESS_BASE_URL", raising=False)
    c = Humanless()
    assert c._api_key == KEY
    assert c.base_url == "https://api.usehumanless.com"
    assert AsyncHumanless().base_url == "https://api.usehumanless.com"


def test_base_url_from_env_and_trailing_slashes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUMANLESS_BASE_URL", "http://env.test//")
    assert Humanless("k").base_url == "http://env.test"
    assert Humanless("k", base_url="http://x.test/").base_url == "http://x.test"


def test_missing_api_key_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HUMANLESS_API_KEY", raising=False)
    with pytest.raises(ValueError, match="api_key is required"):
        Humanless()
    with pytest.raises(ValueError, match="HUMANLESS_API_KEY"):
        AsyncHumanless(api_key="")


def test_public_exports() -> None:
    assert humanless.__version__ == "0.1.1"
    for name in humanless.__all__:
        assert hasattr(humanless, name)


# ------------------------------------------------------------------------------------------------ identities


def test_create_identity_body_and_headers(hl: Humanless, api: FakeApi) -> None:
    idn = hl.create_identity()
    assert idn["identity_id"] == "idn_1" and idn["email"].endswith("@inbox.usehumanless.com")
    c = api.calls[0]
    assert (c["method"], c["path"], c["body"]) == ("POST", "/v1/identities", {})
    assert c["headers"]["authorization"] == f"Bearer {KEY}"
    assert c["headers"]["accept"] == "application/json"
    assert c["headers"]["content-type"] == "application/json"
    assert c["headers"]["user-agent"].startswith("humanless-python/")

    idn2 = hl.create_identity(["email", "totp"], domain="mail.example.com", ttl_seconds=600)
    assert api.calls[1]["body"] == {"channels": ["email", "totp"], "domain": "mail.example.com", "ttl_seconds": 600}
    assert idn2["totp_secret"] and idn2["email"].endswith("@mail.example.com")


def test_get_totp_delete_and_path_encoding(hl: Humanless, api: FakeApi) -> None:
    idn = hl.create_identity(["totp"])
    iid = idn["identity_id"]
    assert hl.get_identity(iid)["status"] == "active"
    assert hl.get_totp(iid) == {"code": "123456", "seconds_remaining": 17}
    assert hl.delete_identity(iid) == {"identity_id": iid, "status": "deleted"}
    assert hl.delete_identity(iid)["status"] == "deleted"  # idempotent
    get = api.calls[1]
    assert "content-type" not in get["headers"] and get["body"] is None
    with pytest.raises(HumanlessError) as e:
        hl.get_identity("a/b c?")
    assert api.calls[-1]["raw_path"] == "/v1/identities/a%2Fb%20c%3F"
    assert e.value.code == "not_found"


def test_async_identities(ahl: AsyncHumanless, api: FakeApi) -> None:
    async def go() -> None:
        async with ahl:
            idn = await ahl.create_identity(["email", "totp"], ttl_seconds=60)
            iid = idn["identity_id"]
            assert (await ahl.get_identity(iid))["identity_id"] == iid
            assert (await ahl.get_totp(iid))["code"] == "123456"
            assert (await ahl.delete_identity(iid))["status"] == "deleted"
            with pytest.raises(HumanlessError) as e:
                await ahl.get_totp(iid)
            assert (e.value.status, e.value.code) == (410, "identity_ended")

    run(go())
    assert api.calls[0]["body"] == {"channels": ["email", "totp"], "ttl_seconds": 60}


# ------------------------------------------------------------------------------------------------ errors


@pytest.mark.parametrize("status,code", ERROR_CODES)
def test_error_code_mapping(hl: Humanless, api: FakeApi, status: int, code: str) -> None:
    details = {"billing_url": "https://api.usehumanless.com/app/billing"} if status == 402 else None
    headers = {"retry-after": "60"} if status in (429, 503) else {}
    err: Dict[str, Any] = {"code": code, "message": f"msg for {code}"}
    if details:
        err["details"] = details
    api.queued.append((status, {"error": err}, headers))
    with pytest.raises(HumanlessError) as e:
        hl.get_identity("idn_x")
    x = e.value
    assert (x.status, x.code, x.message) == (status, code, f"msg for {code}")
    assert str(x) == f"{code}: msg for {code}"
    assert x.details == details
    assert x.retry_after_seconds == (60 if headers else None)
    assert x.is_credits_exhausted is (code == "credits_exhausted")
    assert x.is_sms_quota_exceeded is (code == "sms_quota_exceeded")
    assert not isinstance(x, HumanlessTimeoutError)


@pytest.mark.parametrize("status,code", ERROR_CODES)
def test_async_error_code_mapping(ahl: AsyncHumanless, api: FakeApi, status: int, code: str) -> None:
    api.queued.append((status, {"error": {"code": code, "message": "m"}}, {}))
    with pytest.raises(HumanlessError) as e:
        run(ahl.create_identity())
    assert (e.value.status, e.value.code) == (status, code)


def test_unauthorized_from_bad_key(api: FakeApi) -> None:
    c = Humanless("hl_live_wrong", base_url=BASE, http_client=httpx.Client(transport=api.transport()))
    with pytest.raises(HumanlessError) as e:
        c.create_identity()
    assert (e.value.status, e.value.code) == (401, "unauthorized")


def test_non_json_and_empty_error_bodies(hl: Humanless, api: FakeApi) -> None:
    api.queued.append((502, "<html>Bad gateway</html>" + "x" * 500, {}))
    with pytest.raises(HumanlessError) as e:
        hl.get_identity("i")
    assert e.value.code == "http_502" and e.value.message == ("<html>Bad gateway</html>" + "x" * 500)[:200]
    api.queued.append((503, "", {"retry-after": "1.5"}))
    with pytest.raises(HumanlessError) as e:
        hl.get_identity("i")
    assert (e.value.code, e.value.message, e.value.retry_after_seconds) == (
        "http_503",
        "Service Unavailable",
        1.5,
    )
    api.queued.append((500, {"error": {"message": "no code", "details": "not-a-dict"}}, {"retry-after": "soon"}))
    with pytest.raises(HumanlessError) as e:
        hl.get_identity("i")
    assert (e.value.code, e.value.message, e.value.details, e.value.retry_after_seconds) == (
        "http_500",
        "no code",
        None,
        None,
    )


def test_timeout_error_shape() -> None:
    e = HumanlessTimeoutError(60)
    assert isinstance(e, HumanlessError)
    assert (e.status, e.code, str(e)) == (408, "timeout", "timeout: No matching message arrived within 60s")
    assert str(HumanlessTimeoutError(0.5)).endswith("within 0.5s")


# ------------------------------------------------------------------------------------------------ waits


def test_wait_for_message_retries_408_until_message(hl: Humanless, api: FakeApi) -> None:
    iid = hl.create_identity()["identity_id"]
    api.wait_408s = 3
    api.deliver(iid, msg(1_800_000_000_500, code="424242"))
    m = hl.wait_for_message(iid)
    assert m["code"] == "424242"
    waits = [c for c in api.calls if c["path"].endswith("/wait")]
    assert len(waits) == 4
    assert waits[0]["query"] == {"channel": "any", "timeout": "60"}
    assert "since" not in waits[0]["query"]
    # the HTTP read timeout outlasts the long-poll round
    assert waits[0]["timeout"]["read"] >= 60


def test_wait_round_timeout_capped_and_channel(hl: Humanless, api: FakeApi) -> None:
    iid = hl.create_identity()["identity_id"]
    api.deliver(iid, msg(1, code="1"))
    hl.wait_for_code(iid, channel="email", timeout=300)
    assert api.calls[-1]["query"]["timeout"] == "60"
    assert api.calls[-1]["query"]["channel"] == "email"
    api.deliver(iid, msg(2, code="2"))
    hl.wait_for_code(iid, timeout=5)
    assert api.calls[-1]["query"]["timeout"] in ("5", "4.9")


def test_wait_deadline_raises_timeout_error(hl: Humanless, api: FakeApi) -> None:
    iid = hl.create_identity()["identity_id"]
    t0 = time.monotonic()
    with pytest.raises(HumanlessTimeoutError) as e:
        hl.wait_for_code(iid, timeout=0.3)
    assert time.monotonic() - t0 < 5
    assert (e.value.status, e.value.code) == (408, "timeout")
    assert "0.3s" in str(e.value)
    assert sum(1 for c in api.calls if c["path"].endswith("/wait")) >= 1


def test_wait_non_408_error_propagates(hl: Humanless, api: FakeApi) -> None:
    iid = hl.create_identity()["identity_id"]
    hl.delete_identity(iid)
    with pytest.raises(HumanlessError) as e:
        hl.wait_for_message(iid)
    assert e.value.code == "identity_ended"


def test_wait_for_code_and_link_skip_and_advance_since(hl: Humanless, api: FakeApi) -> None:
    iid = hl.create_identity()["identity_id"]
    since = 1_800_000_000_000
    api.deliver(iid, msg(since - 5000, code="old"))  # before `since`: never eligible
    api.deliver(iid, msg(since + 100, url="https://app.test/magic"))  # no code: skipped
    api.deliver(iid, msg(since + 200, code="777000"))
    m = hl.wait_for_code(iid, since=since + 0.9)
    assert m["code"] == "777000"
    waits = [c["query"]["since"] for c in api.calls if c["path"].endswith("/wait")]
    assert waits == [str(since), str(since + 101)]  # floor(since), then received_at + 1


def test_wait_for_link(hl: Humanless, api: FakeApi) -> None:
    iid = hl.create_identity()["identity_id"]
    api.deliver(iid, msg(10, code="111111"))
    api.deliver(iid, msg(20, url="https://app.test/login?t=1"))
    assert hl.wait_for_link(iid)["url"] == "https://app.test/login?t=1"


def test_since_accepts_datetime(hl: Humanless, api: FakeApi) -> None:
    iid = hl.create_identity()["identity_id"]
    api.deliver(iid, msg(1_800_000_000_250, code="9"))
    hl.wait_for_message(iid, since=datetime(2027, 1, 15, 8, 0, 0, 250000, tzinfo=timezone.utc))
    assert api.calls[-1]["query"]["since"] == str(1_800_000_000_250)
    assert iso(1_800_000_000_250) == "2027-01-15T08:00:00.250Z"


def test_now_ms() -> None:
    a = now_ms()
    assert abs(a - time.time() * 1000) < 1000 and isinstance(a, int)


def test_async_waits(ahl: AsyncHumanless, api: FakeApi) -> None:
    async def go() -> None:
        iid = (await ahl.create_identity())["identity_id"]
        api.wait_408s = 2
        api.deliver(iid, msg(1_800_000_000_100, url="https://app.test/l"))
        api.deliver(iid, msg(1_800_000_000_200, code="55"))
        assert (await ahl.wait_for_code(iid, since=1_800_000_000_000))["code"] == "55"
        api.deliver(iid, msg(1_800_000_000_300, url="https://app.test/2"))
        assert (await ahl.wait_for_link(iid))["url"] == "https://app.test/2"
        api.deliver(iid, msg(1_800_000_000_400))
        assert (await ahl.wait_for_message(iid))["type"] == "raw"
        with pytest.raises(HumanlessTimeoutError):
            await ahl.wait_for_message(iid, timeout=0.2)
        await ahl.delete_identity(iid)
        with pytest.raises(HumanlessError) as e:
            await ahl.wait_for_message(iid)
        assert e.value.code == "identity_ended"

    run(go())
    since_q = [c["query"].get("since") for c in api.calls if c["path"].endswith("/wait")][:4]
    assert since_q == ["1800000000000"] * 3 + ["1800000000101"]


# ------------------------------------------------------------------------------------------------ with_identity


def test_with_identity_deletes_on_success_and_error(hl: Humanless, api: FakeApi) -> None:
    with hl.with_identity(["email"], ttl_seconds=120) as idn:
        assert idn["status"] == "active"
    assert api.identities[idn["identity_id"]]["status"] == "deleted"
    assert api.calls[0]["body"] == {"channels": ["email"], "ttl_seconds": 120}

    with pytest.raises(RuntimeError):
        with with_identity(hl, ["email"]) as idn2:
            raise RuntimeError("test failed")
    assert api.identities[idn2["identity_id"]]["status"] == "deleted"


def test_with_identity_swallows_delete_failure(hl: Humanless, api: FakeApi) -> None:
    api.fail_delete = True
    with hl.with_identity() as idn:
        pass
    assert api.calls[-1]["method"] == "DELETE" and idn["identity_id"] == "idn_1"


def test_async_with_identity(ahl: AsyncHumanless, api: FakeApi) -> None:
    async def go() -> str:
        try:
            async with ahl.with_identity(["email"], domain="d.test") as idn:
                raise KeyError("boom")
        except KeyError:
            pass
        api.fail_delete = True
        async with ahl.with_identity() as idn2:
            pass
        return idn["identity_id"] + "," + idn2["identity_id"]

    a, b = run(go()).split(",")
    assert api.identities[a]["status"] == "deleted"
    assert api.calls[0]["body"] == {"channels": ["email"], "domain": "d.test"}
    assert api.calls[-1]["method"] == "DELETE"
