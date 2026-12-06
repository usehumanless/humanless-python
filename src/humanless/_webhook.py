"""Webhook signature verification (https://usehumanless.com/docs/webhooks#verifying-signatures).

    Humanless-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>[,v1=<...>]

The HMAC key is the whole secret string (``whsec_...``). Right after a secret rotation the header carries two ``v1``
entries (new and previous secret) for 24 hours; a request is valid if ANY ``v1`` matches.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple, Union

WEBHOOK_SIGNATURE_HEADER = "Humanless-Signature"
DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300

_T = re.compile(r"^\d{1,12}$")
_V1 = re.compile(r"^[0-9a-fA-F]{64}$")


class WebhookVerificationError(Exception):
    """Raised by :func:`verify_webhook`. ``reason`` is one of ``missing_header``, ``no_signature``,
    ``timestamp_out_of_tolerance``, ``signature_mismatch``, ``invalid_body``."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _parse_header(header: str) -> Tuple[Optional[int], List[str]]:
    timestamp: Optional[int] = None
    signatures: List[str] = []
    for part in header.split(","):
        k, sep, v = part.partition("=")
        if not sep:
            continue
        k, v = k.strip(), v.strip()
        if k == "t" and _T.match(v):
            timestamp = int(v)
        elif k == "v1" and _V1.match(v):
            signatures.append(v.lower())
    return timestamp, signatures


def verify_webhook(
    body: Union[str, bytes],
    header: Optional[str],
    secret: str,
    *,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Verifies a webhook request and returns the parsed event (``{"id", "type", "created_at", "data"}``).

    Pass the RAW request body (the exact bytes received), not a re-serialized dict::

        @app.post("/humanless")
        async def hook(request: Request):
            event = verify_webhook(await request.body(), request.headers.get("Humanless-Signature"),
                                   os.environ["HUMANLESS_WEBHOOK_SECRET"])

    :raises WebhookVerificationError: when the header is missing, stale, or no signature matches.
    """
    if not secret:
        raise ValueError("verify_webhook: secret is required (the whsec_... value shown when you added the endpoint)")
    if not header:
        raise WebhookVerificationError("missing_header", f"Missing {WEBHOOK_SIGNATURE_HEADER} header")
    timestamp, signatures = _parse_header(header)
    if timestamp is None or not signatures:
        raise WebhookVerificationError("no_signature", f"{WEBHOOK_SIGNATURE_HEADER} has no t= timestamp or v1= signature")
    current = int(time.time() if now is None else now)
    if abs(current - timestamp) > tolerance_seconds:
        raise WebhookVerificationError(
            "timestamp_out_of_tolerance", f"Signature timestamp is more than {tolerance_seconds}s from now"
        )
    raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    expected = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode("ascii") + raw, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(s, expected) for s in signatures):
        raise WebhookVerificationError(
            "signature_mismatch",
            "Signature does not match: check the endpoint's signing secret and that you pass the raw body",
        )
    try:
        event = json.loads(raw.decode("utf-8"))
    except ValueError as e:
        raise WebhookVerificationError("invalid_body", "Body is not valid JSON") from e
    if not isinstance(event, dict):
        raise WebhookVerificationError("invalid_body", "Body is not a JSON object")
    return event
