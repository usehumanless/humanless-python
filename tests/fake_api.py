"""An in-memory fake of the Humanless REST API, served through httpx.MockTransport."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

import httpx

KEY = "hl_live_" + "a" * 32
BASE = "http://api.test"


def iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


def msg(received_ms: int, code: Optional[str] = None, url: Optional[str] = None) -> Dict[str, Any]:
    return {
        "type": "otp" if code else ("magic_link" if url else "raw"),
        "code": code,
        "url": url,
        "channel": "email",
        "sender": "noreply@app.test",
        "subject": "Your code",
        "received_at": iso(received_ms),
        "raw_snippet": "hello",
    }


class FakeApi:
    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.identities: Dict[str, Dict[str, Any]] = {}
        self.inbox: Dict[str, List[Dict[str, Any]]] = {}
        #: Queued canned responses, served (in order) before normal routing: (status, body, headers).
        self.queued: List[Tuple[int, Any, Dict[str, str]]] = []
        #: Number of 408 rounds to serve on /wait before delivering.
        self.wait_408s = 0
        self.fail_delete = False
        self._n = 0

    # ---- transport
    def handler(self, request: httpx.Request) -> httpx.Response:
        parts = urlsplit(str(request.url))
        body = json.loads(request.content) if request.content else None
        call = {
            "method": request.method,
            "path": parts.path,
            "raw_path": request.url.raw_path.decode().split("?")[0],
            "query": {k: v[0] for k, v in parse_qs(parts.query).items()},
            "headers": dict(request.headers),
            "body": body,
            "timeout": request.extensions.get("timeout"),
        }
        self.calls.append(call)
        if self.queued:
            status, payload, headers = self.queued.pop(0)
            content = payload if isinstance(payload, (str, bytes)) else json.dumps(payload)
            return httpx.Response(status, content=content, headers=headers)
        if request.headers.get("authorization") != f"Bearer {KEY}":
            return self._err(401, "unauthorized", "Invalid or revoked API key")
        return self._route(request.method, parts.path, call)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def async_transport(self) -> httpx.MockTransport:
        async def h(request: httpx.Request) -> httpx.Response:
            await request.aread()
            return self.handler(request)

        return httpx.MockTransport(h)

    # ---- helpers
    @staticmethod
    def _err(status: int, code: str, message: str, headers: Optional[Dict[str, str]] = None) -> httpx.Response:
        return httpx.Response(status, json={"error": {"code": code, "message": message}}, headers=headers or {})

    def deliver(self, identity_id: str, m: Dict[str, Any]) -> None:
        self.inbox.setdefault(identity_id, []).append(m)

    def _route(self, method: str, path: str, call: Dict[str, Any]) -> httpx.Response:
        segs = [unquote(s) for s in path.strip("/").split("/")]
        if segs[:2] != ["v1", "identities"]:
            return self._err(404, "route_not_found", "No such API route")
        if method == "POST" and len(segs) == 2:
            b = call["body"] or {}
            channels = b.get("channels", ["email"])
            self._n += 1
            iid = f"idn_{self._n}"
            idn = {
                "identity_id": iid,
                "channels": channels,
                "email": f"t{self._n}@{b.get('domain', 'inbox.usehumanless.com')}" if "email" in channels else None,
                "phone": None,
                "totp_secret": "JBSWY3DPEHPK3PXP" if "totp" in channels else None,
                "status": "active",
                "expires_at": iso(1_900_000_000_000),
                "created_at": iso(1_800_000_000_000),
                "ended_at": None,
            }
            self.identities[iid] = idn
            return httpx.Response(201, json=idn)
        iid = segs[2] if len(segs) > 2 else ""
        idn = self.identities.get(iid)
        if len(segs) == 3 and method == "DELETE":
            if self.fail_delete:
                return self._err(500, "internal_error", "Internal server error")
            if idn:
                idn["status"] = "deleted"
            return httpx.Response(200, json={"identity_id": iid, "status": "deleted"})
        if idn is None:
            return self._err(404, "not_found", "Identity not found")
        if len(segs) == 3 and method == "GET":
            return httpx.Response(200, json=idn)
        if idn["status"] != "active":
            return self._err(410, "identity_ended", "Identity has been deleted")
        if segs[3:] == ["totp"] and method == "GET":
            if "totp" not in idn["channels"]:
                return self._err(409, "channel_not_enabled", "This identity was not created with the totp channel")
            return httpx.Response(200, json={"code": "123456", "seconds_remaining": 17})
        if segs[3:] == ["wait"] and method == "GET":
            if self.wait_408s > 0:
                self.wait_408s -= 1
                return self._err(408, "timeout", "No matching message arrived before the timeout")
            since = call["query"].get("since")
            box = self.inbox.get(iid, [])
            for i, m in enumerate(box):
                if since is not None and _ms(m["received_at"]) < int(since):
                    continue
                return httpx.Response(200, json=box.pop(i))
            return self._err(408, "timeout", "No matching message arrived before the timeout")
        return self._err(404, "route_not_found", "No such API route")


def _ms(s: str) -> int:
    dt = datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return int(round(dt.timestamp() * 1000))
