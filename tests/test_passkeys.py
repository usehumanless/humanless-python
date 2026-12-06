from __future__ import annotations

import asyncio
import json
from typing import Any, Tuple

import httpx
import pytest

from humanless import AsyncHumanless, Humanless, HumanlessError

BASE = "https://api.test"
KEY = "hl_live_" + "a" * 32
IID = "11111111-1111-1111-1111-111111111111"
OPTIONS = {"rp": {"id": "example.com", "name": "Example"}, "user": {"id": "dQ", "name": "u", "displayName": "U"}, "challenge": "AAAA"}
RESPONSE = {"id": "cred", "rawId": "cred", "type": "public-key", "response": {}, "clientExtensionResults": {}}


def responder(r: httpx.Request) -> Tuple[int, Any]:
    if r.url.path.endswith("/register"):
        return 201, {"passkey_id": "p1", "identity_id": IID, "credential_id": "cred", "rp_id": "example.com", "response": RESPONSE}
    if r.url.path.endswith("/assert"):
        body = json.loads(r.content)
        if body["origin"] == "https://evil.example":
            return 400, {"error": {"code": "passkey_rp_id_mismatch", "message": "no", "details": {"dom_exception": "SecurityError"}}}
        return 200, {"passkey_id": "p1", "credential_id": "cred", "sign_count": 1, "response": RESPONSE}
    if r.method == "DELETE":
        return 200, {"passkey_id": "p1", "status": "revoked"}
    return 200, {"passkeys": [{"passkey_id": "p1", "rp_id": "example.com"}]}


class Rec:
    def __init__(self) -> None:
        self.requests: list = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        status, body = responder(req)
        return httpx.Response(status, json=body)


def test_passkey_methods_send_the_documented_requests() -> None:
    rec = Rec()
    hl = Humanless(KEY, base_url=BASE, http_client=httpx.Client(transport=httpx.MockTransport(rec)))
    pk = hl.passkeys(IID)
    reg = pk.register(OPTIONS, "https://app.example.com")
    assert reg["response"] == RESPONSE
    r = rec.requests[-1]
    assert (r.method, r.url.path) == ("POST", f"/v1/identities/{IID}/passkeys/register")
    assert json.loads(r.content) == {"options": OPTIONS, "origin": "https://app.example.com"}

    a = pk.assert_({"challenge": "AAAA"}, "https://app.example.com", credential_id="cred")
    assert a["sign_count"] == 1
    assert json.loads(rec.requests[-1].content)["credential_id"] == "cred"
    assert pk.sign_in({"challenge": "AAAA"}, "https://app.example.com")["passkey_id"] == "p1"

    assert hl.list_passkeys(IID, rp_id="example.com", include_revoked=True)[0]["rp_id"] == "example.com"
    assert str(rec.requests[-1].url) == f"{BASE}/v1/identities/{IID}/passkeys?rp_id=example.com&include_revoked=true"
    assert pk.delete("p1") == {"passkey_id": "p1", "status": "revoked"}
    assert (rec.requests[-1].method, rec.requests[-1].url.path) == ("DELETE", f"/v1/identities/{IID}/passkeys/p1")

    with pytest.raises(HumanlessError) as e:
        hl.assert_passkey(IID, {"challenge": "AAAA"}, "https://evil.example")
    assert e.value.code == "passkey_rp_id_mismatch"
    with pytest.raises(TypeError):
        hl.register_passkey(IID, "not a dict", "https://app.example.com")  # type: ignore[arg-type]


def test_async_passkeys() -> None:
    rec = Rec()

    async def run() -> None:
        hl = AsyncHumanless(KEY, base_url=BASE, http_client=httpx.AsyncClient(transport=httpx.MockTransport(rec)))
        reg = await hl.passkeys(IID).register(OPTIONS, "https://app.example.com")
        assert reg["passkey_id"] == "p1"
        a = await hl.assert_passkey(IID, {"challenge": "AAAA"}, "https://app.example.com")
        assert a["sign_count"] == 1
        assert (await hl.passkeys(IID).list())[0]["passkey_id"] == "p1"
        await hl.aclose()

    asyncio.run(run())
