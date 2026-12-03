from __future__ import annotations

from pathlib import Path

import pytest

from humanless.pytest_plugin import BoundIdentity

HERE = Path(__file__).parent

CONFTEST = f"""
import sys
sys.path.insert(0, {str(HERE)!r})
import httpx, pytest
from fake_api import FakeApi, KEY, BASE, msg
from humanless import Humanless

API = FakeApi()

@pytest.fixture
def fake():
    return API

@pytest.fixture
def humanless():
    with Humanless(KEY, base_url=BASE, http_client=httpx.Client(transport=API.transport())) as c:
        yield c
"""


def test_fixtures_create_and_always_delete(pytester: pytest.Pytester) -> None:
    pytester.makeconftest(CONFTEST)
    pytester.makepyfile(
        """
        import pytest
        from fake_api import msg

        def test_identity(humanless_identity, fake):
            assert humanless_identity["email"].startswith("t1@")
            assert humanless_identity.email == humanless_identity["email"]
            fake.deliver(humanless_identity.identity_id, msg(1_800_000_000_000, code="246810"))
            assert humanless_identity.wait_for_code(since=1_800_000_000_000)["code"] == "246810"
            fake.deliver(humanless_identity.identity_id, msg(1_800_000_000_001, url="https://a.test/x"))
            assert humanless_identity.wait_for_link()["url"] == "https://a.test/x"
            fake.deliver(humanless_identity.identity_id, msg(1_800_000_000_002))
            assert humanless_identity.wait_for_message(timeout=5)["type"] == "raw"

        def test_failing_test_still_deletes(new_humanless_identity, fake):
            a = new_humanless_identity()
            b = new_humanless_identity(["email", "totp"])
            assert b.totp()["code"] == "123456"
            assert b.totp(fresh=False)["seconds_remaining"] == 17
            assert 0, "deliberate failure"

        def test_zz_all_deleted(fake):
            assert len(fake.identities) == 3
            assert all(i["status"] == "deleted" for i in fake.identities.values())
        """
    )
    res = pytester.runpytest_inprocess("-p", "no:cacheprovider")
    res.assert_outcomes(passed=2, failed=1)
    res.stdout.fnmatch_lines(["*deliberate failure*"])


def test_identity_options_override(pytester: pytest.Pytester) -> None:
    pytester.makeconftest(
        CONFTEST
        + """
@pytest.fixture
def humanless_identity_options():
    return {"channels": ["email", "totp"], "ttl_seconds": 300}
"""
    )
    pytester.makepyfile(
        """
        def test_opts(humanless_identity, fake):
            assert humanless_identity["totp_secret"]
            assert fake.calls[0]["body"] == {"channels": ["email", "totp"], "ttl_seconds": 300}
            humanless_identity.delete()
            assert fake.identities[humanless_identity.identity_id]["status"] == "deleted"
        """
    )
    pytester.runpytest_inprocess("-p", "no:cacheprovider").assert_outcomes(passed=1)


def test_missing_key_fails_clearly(pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HUMANLESS_API_KEY", raising=False)
    pytester.makepyfile("def test_x(humanless_identity):\n    pass\n")
    res = pytester.runpytest_inprocess("-p", "no:cacheprovider")
    res.assert_outcomes(errors=1)
    res.stdout.fnmatch_lines(["*set HUMANLESS_API_KEY*"])


def test_bound_identity_totp_waits_for_fresh_code(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    class FakeHl:
        def get_totp(self, iid: str):  # type: ignore[no-untyped-def]
            calls.append(iid)
            return {"code": str(len(calls)), "seconds_remaining": 2 if len(calls) == 1 else 30}

    slept = []
    monkeypatch.setattr("humanless.pytest_plugin.time.sleep", lambda s: slept.append(s))
    b = BoundIdentity(FakeHl(), {"identity_id": "idn_9"})  # type: ignore[arg-type]
    assert b.totp() == {"code": "2", "seconds_remaining": 30}
    assert slept == [2.25]
    assert b.totp(fresh=False)["code"] == "3"
