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
        #: Saved logins / sessions by (identity_id, origin); ``secrets = False`` simulates a key without "secrets".
        self.logins: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.sessions: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.secrets = True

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
        if len(segs) >= 4 and segs[3] in ("logins", "sessions"):
            return self._vault(method, iid, idn, segs[3], segs[4] if len(segs) > 4 else None, len(segs) > 5, call["body"])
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


    def _vault(self, method: str, iid: str, idn: Dict[str, Any], kind: str, origin: Optional[str], gen: bool, body: Any) -> httpx.Response:
        base = {"identity_id": iid, "origin": origin, "identity_expires_at": idn["expires_at"]}
        if kind == "logins":
            def view(o: str, l: Dict[str, Any]) -> Dict[str, Any]:
                return {**base, "origin": o, "username": l["username"], "notes": l["notes"], "has_password": l["password"] is not None, "password_generated": l["generated"]}

            if origin is None:
                return httpx.Response(200, json={"logins": [view(o, l) for (i, o), l in self.logins.items() if i == iid]})
            k = (iid, origin)
            if gen and method == "POST":
                l = {"username": (body or {}).get("username"), "notes": None, "password": "fake-generated-passw0rd!", "generated": True}
                self.logins[k] = l
                return httpx.Response(201, json={**view(origin, l), "password": l["password"]})
            if method == "PUT":
                prev = self.logins.get(k, {"username": None, "notes": None, "password": None, "generated": False})
                l = {**prev, **{f: body[f] for f in ("username", "notes", "password") if f in body}}
                if "password" in body:
                    l["generated"] = False
                self.logins[k] = l
                return httpx.Response(200, json=view(origin, l))
            if method == "DELETE":
                return httpx.Response(200, json={"identity_id": iid, "origin": origin, "deleted": self.logins.pop(k, None) is not None})
            if not self.secrets:
                return httpx.Response(403, json={"error": {"code": "forbidden", "message": "missing secrets", "details": {"required_permission": "secrets"}}})
            if k not in self.logins:
                return self._err(404, "login_not_found", "No saved login")
            return httpx.Response(200, json={**view(origin, self.logins[k]), "password": self.logins[k]["password"]})

        def sview(o: str, s: Dict[str, Any]) -> Dict[str, Any]:
            st = s["state"]
            return {**base, "origin": o, "size_bytes": len(json.dumps(st)), "cookie_count": len(st["cookies"]), "origin_count": len(st["origins"]),
                    "saved_at": idn["created_at"], "expires_at": s["expires_at"], "available_until": s["expires_at"] or idn["expires_at"], "last_read_at": None}

        if origin is None:
            return httpx.Response(200, json={"sessions": [sview(o, x) for (i, o), x in self.sessions.items() if i == iid]})
        k = (iid, origin)
        if method == "PUT":
            self.sessions[k] = {"state": body["storage_state"], "expires_at": body.get("expires_at")}
            return httpx.Response(200, json=sview(origin, self.sessions[k]))
        if method == "DELETE":
            return httpx.Response(200, json={"identity_id": iid, "origin": origin, "deleted": self.sessions.pop(k, None) is not None})
        if not self.secrets:
            return httpx.Response(403, json={"error": {"code": "forbidden", "message": "missing secrets", "details": {"required_permission": "secrets"}}})
        if k not in self.sessions:
            return self._err(404, "session_not_found", "No saved session")
        if self.sessions[k]["expires_at"] == "expired":
            del self.sessions[k]
            return self._err(410, "session_expired", "Session expired")
        return httpx.Response(200, json={**sview(origin, self.sessions[k]), "storage_state": self.sessions[k]["state"]})

def _ms(s: str) -> int:
    dt = datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return int(round(dt.timestamp() * 1000))
