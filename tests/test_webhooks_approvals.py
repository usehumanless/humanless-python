from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from typing import Any, Dict, List

import httpx
import pytest

from humanless import (
    AsyncHumanless,
    Humanless,
    HumanlessError,
    WebhookVerificationError,
    is_approval_pending,
    verify_webhook,
)

SECRET = "whsec_test_" + "a" * 32
NOW = 1_800_000_000
BODY = json.dumps(
    {"id": "evt_1", "type": "message.received", "created_at": "2027-01-15T08:00:00.000Z", "data": {"code": "123456", "subject": "Ünïcode ✓"}},
    ensure_ascii=False,
)


def sign(secret: str, t: int, body: str) -> str:
    return hmac.new(secret.encode(), f"{t}.{body}".encode(), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------------------------- verify_webhook


def test_verify_webhook_valid_str_and_bytes() -> None:
    header = f"t={NOW},v1={sign(SECRET, NOW, BODY)}"
    ev = verify_webhook(BODY, header, SECRET, now=NOW)
    assert ev["id"] == "evt_1" and ev["data"]["code"] == "123456"
    assert verify_webhook(BODY.encode("utf-8"), header, SECRET, now=NOW)["type"] == "message.received"


def test_verify_webhook_accepts_either_secret_during_rotation() -> None:
    header = f"t={NOW},v1={sign('whsec_new', NOW, BODY)},v1={sign(SECRET, NOW, BODY)}"
    assert verify_webhook(BODY, header, SECRET, now=NOW)["id"] == "evt_1"
    assert verify_webhook(BODY, header, "whsec_new", now=NOW)["id"] == "evt_1"


@pytest.mark.parametrize(
    "body,header,secret,now,reason",
    [
        (BODY.replace("123456", "654321"), f"t={NOW},v1={sign(SECRET, NOW, BODY)}", SECRET, NOW, "signature_mismatch"),
        (BODY, f"t={NOW},v1={sign(SECRET, NOW, BODY)}", "whsec_other", NOW, "signature_mismatch"),
        (BODY, f"t={NOW},v1={sign(SECRET, NOW, BODY)}", SECRET, NOW + 301, "timestamp_out_of_tolerance"),
        (BODY, f"t={NOW},v1={sign(SECRET, NOW, BODY)}", SECRET, NOW - 301, "timestamp_out_of_tolerance"),
        (BODY, None, SECRET, NOW, "missing_header"),
        (BODY, f"t={NOW}", SECRET, NOW, "no_signature"),
        (BODY, f"v1={sign(SECRET, NOW, BODY)}", SECRET, NOW, "no_signature"),
        (BODY, f"t={NOW + 1},v1={sign(SECRET, NOW, BODY)}", SECRET, NOW, "signature_mismatch"),
    ],
)
def test_verify_webhook_rejects(body: str, header: Any, secret: str, now: int, reason: str) -> None:
    with pytest.raises(WebhookVerificationError) as e:
        verify_webhook(body, header, secret, now=now)
    assert e.value.reason == reason


def test_verify_webhook_tolerance_and_secret_required() -> None:
    header = f"t={NOW},v1={sign(SECRET, NOW, BODY)}"
    assert verify_webhook(BODY, header, SECRET, now=NOW + 3000, tolerance_seconds=3600)["id"] == "evt_1"
    with pytest.raises(ValueError):
        verify_webhook(BODY, header, "")


# ---------------------------------------------------------------------------------------------- approval waits

PENDING: Dict[str, Any] = {
    "status": "approval_pending",
    "type": "otp",
    "code": None,
    "url": None,
    "channel": "email",
    "sender": "security@example.com",
    "subject": None,
    "received_at": "2027-01-15T08:00:00.000Z",
    "raw_snippet": "",
    "approval": {"approval_id": "ap_1", "status": "pending", "expires_at": "2027-01-15T08:10:00.000Z", "review_url": "https://app.test/approvals/ap_1"},
}
APPROVED: Dict[str, Any] = {
    **{k: v for k, v in PENDING.items() if k != "status"},
    "code": "424242",
    "subject": "Your code",
    "raw_snippet": "424242",
    "approval": {**PENDING["approval"], "status": "approved"},
}
DENIED = (403, {"error": {"code": "approval_denied", "message": "The account owner denied this code.", "details": {"approval_id": "ap_1"}}})


def scripted(responses: List[Any]) -> "tuple[httpx.MockTransport, List[httpx.Request]]":
    seen: List[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        status, body = responses.pop(0)
        return httpx.Response(status, json=body)

    return httpx.MockTransport(handler), seen


def test_wait_for_code_through_approval() -> None:
    transport, seen = scripted([(202, PENDING), (202, PENDING), (200, APPROVED)])
    reported: List[Dict[str, Any]] = []
    with Humanless("k", base_url="http://api.test", http_client=httpx.Client(transport=transport)) as hl:
        m = hl.wait_for_code("id_1", since=1_799_999_999_000, timeout=30, on_approval_pending=reported.append)
    assert m["code"] == "424242"
    assert [p["approval"]["review_url"] for p in reported] == ["https://app.test/approvals/ap_1"]
    assert is_approval_pending(PENDING) and not is_approval_pending(APPROVED)
    # a held message never advances `since`
    assert {r.url.params["since"] for r in seen} == {"1799999999000"}


def test_wait_denied_raises() -> None:
    transport, _ = scripted([(202, PENDING), DENIED])
    with Humanless("k", base_url="http://api.test", http_client=httpx.Client(transport=transport)) as hl:
        with pytest.raises(HumanlessError) as e:
            hl.wait_for_code("id_1", timeout=30)
    assert e.value.status == 403 and e.value.code == "approval_denied"


def test_async_wait_through_approval() -> None:
    responses = [(202, PENDING), (200, APPROVED)]

    async def handler(request: httpx.Request) -> httpx.Response:
        status, body = responses.pop(0)
        return httpx.Response(status, json=body)

    async def run() -> Any:
        reported: List[Any] = []
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            hl = AsyncHumanless("k", base_url="http://api.test", http_client=client)
            m = await hl.wait_for_code("id_1", timeout=30, on_approval_pending=reported.append)
        return m, reported

    m, reported = asyncio.run(run())
    assert m["code"] == "424242" and len(reported) == 1


def test_create_identity_sends_require_approval() -> None:
    bodies: List[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(201, json={"identity_id": "id_1", "require_approval": True})

    with Humanless("k", base_url="http://api.test", http_client=httpx.Client(transport=httpx.MockTransport(handler))) as hl:
        hl.create_identity(["email"], require_approval=True)
        hl.create_identity(["email"])
    assert bodies == [{"channels": ["email"], "require_approval": True}, {"channels": ["email"]}]
