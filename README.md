# humanless

**Your agents get past 2FA on your accounts — any site.** Humanless gives each login your agent uses a code source it can read: an authenticator secret (TOTP), an email inbox, or SMS codes (dedicated receive-only US numbers, or forwarded from a number you own). One call returns the parsed code or magic link the moment it arrives. QA and E2E tests of your sign-up and login flows use the same calls.

> Use Humanless only for accounts you own or are authorized to use. Never use it on accounts that aren't yours, to get around a site's verification, or to create accounts in bulk.

The official Python SDK. Python 3.9+, one dependency (`httpx`). Sync and async clients, plus pytest fixtures.

```bash
pip install humanless            # or: pip install "humanless[pytest]"
```

Get an API key at https://app.usehumanless.com/?utm_source=pypi-humanless&utm_medium=readme (pay as you go from $10 of credits, or plans from $17/month; see [pricing](https://usehumanless.com/pricing.md)) and set `HUMANLESS_API_KEY`.

## Quickstart

```python
from humanless import Humanless, now_ms

hl = Humanless()  # reads HUMANLESS_API_KEY

with hl.with_identity(channels=["email"]) as idn:
    since = now_ms()  # just before your app sends the code
    # ...make your app send a code to idn["email"]...
    msg = hl.wait_for_code(idn["identity_id"], since=since)
    print(msg["code"])
# the identity is deleted here, pass or fail
```

## Playwright example (your app on localhost)

```python
from playwright.sync_api import Page, expect
from humanless import Humanless, now_ms

hl = Humanless()

def test_sign_up_with_an_email_code(page: Page):
    with hl.with_identity(channels=["email"]) as idn:
        page.goto("http://localhost:3000/signup")
        page.get_by_label("Email").fill(idn["email"])
        since = now_ms()  # just before the app sends the code
        page.get_by_role("button", name="Send code").click()
        code = hl.wait_for_code(idn["identity_id"], since=since)["code"]
        page.get_by_label("Code").fill(code)
        expect(page.get_by_text("Welcome")).to_be_visible()
```

### pytest fixtures

Installing `humanless` registers pytest fixtures (`pip install "humanless[pytest]"` pulls in pytest). `humanless_identity` is a fresh identity for each test, deleted after it, pass or fail:

```python
from humanless import now_ms

def test_sign_up(page, humanless_identity):
    page.goto("http://localhost:3000/signup")
    page.get_by_label("Email").fill(humanless_identity["email"])
    since = now_ms()
    page.get_by_role("button", name="Send code").click()
    page.get_by_label("Code").fill(humanless_identity.wait_for_code(since=since)["code"])
```

| Fixture | What it gives you |
| --- | --- |
| `humanless` | A configured `Humanless` client. |
| `humanless_identity` | A fresh identity with `wait_for_code()`, `wait_for_link()`, `wait_for_message()`, `totp()` and `delete()` bound to it. |
| `new_humanless_identity` | A factory for extra identities (for example inviter and invitee); every one is deleted after the test. |
| `humanless_identity_options` | Override in a `conftest.py` to change what `humanless_identity` creates. Default `{"channels": ["email"]}`. |

`totp()` waits for the next code when 3 s or less remain in the 30 s window, so the code is still valid when your app checks it.

## Async

```python
from humanless import AsyncHumanless, now_ms

async with AsyncHumanless() as hl:
    async with hl.with_identity(channels=["email", "totp"]) as idn:
        since = now_ms()
        # ...
        msg = await hl.wait_for_link(idn["identity_id"], since=since)
        totp = await hl.get_totp(idn["identity_id"])
```

## API

| Method | What it does |
| --- | --- |
| `Humanless(api_key=None, *, base_url=None, http_client=None)` | Client. `api_key` defaults to `HUMANLESS_API_KEY`; `base_url` defaults to `HUMANLESS_BASE_URL` or `https://api.usehumanless.com`. `AsyncHumanless` takes the same arguments. |
| `create_identity(channels=None, *, domain=None, ttl_seconds=None)` | `POST /v1/identities`. `channels` defaults to `["email"]`; add `"totp"` for 2FA. Lifetime defaults to 1 hour. |
| `wait_for_code(identity_id, *, since=None, timeout=60, channel="any")` | Next message with an OTP `code`. Long-polls (push-based); re-polls on 408 until `timeout` seconds. |
| `wait_for_link(...)` | Next message with a magic-link `url`. |
| `wait_for_message(...)` | Next message of any `type` (`otp`, `magic_link`, `raw`). Read `raw_snippet` when nothing was parsed. |
| `get_totp(identity_id)` | `{"code", "seconds_remaining"}` for the identity's TOTP secret (30 s period). |
| `get_identity(identity_id)` / `delete_identity(identity_id)` | Read / delete (idempotent). |
| `with_identity(channels=None, ...)` | Context manager: create, yield, always delete. Also `humanless.with_identity(hl, ...)`. |
| `list_identities(*, status=None, limit=None, cursor=None)` | `GET /v1/identities`: the identities this key can use, newest first. |
| `create_key(*, agent_name=None, scope=None, identity_ids=None, permissions=None, expires_at=None)` / `list_keys()` / `revoke_key(key_id)` | Scoped keys for agents: limit a key to specific identities and to `read` + `totp`. Needs your full account key. The new `key` is shown once. |
| `audit(*, identity_id=None, action=None, since=None, until=None, limit=None, cursor=None)` | `GET /v1/audit`: who read which code, when, over REST/MCP/dashboard. Codes and bodies are never logged. |
| `identity(id).logins.save(origin, *, username=..., password=..., notes=...)` / `.generate_password(origin)` / `.get(origin)` / `.list()` / `.delete(origin)` | Saved logins: the username and password an identity uses on a site. `generate_password` stores a strong password and returns it once. `get` returns the password and needs the `secrets` permission. |
| `identity(id).sessions.save(origin, context.storage_state())` / `.load(origin)` / `.save_context(origin, context)` / `.restore_context(origin, context)` | Saved browser sessions (Playwright storage state, at most 512 KB). `load` returns the state or `None`, for `browser.new_context(storage_state=...)`; `restore_context` loads it into an existing context. Reading needs the `secrets` permission. Saved logins and sessions end with their identity. |
| `passkeys(identity_id).register(options, origin)` / `.assert_(options, origin, *, credential_id=None)` (alias `.sign_in`) / `.list()` / `.delete(passkey_id)` | Passkeys (WebAuthn) for accounts you own or are authorized to use: Humanless is the authenticator and keeps the private key. `options` is the dict the page passes to `navigator.credentials.create/get` (JSON form), `origin` the page origin; `["response"]` is what the page gets back. Also `register_passkey`, `assert_passkey`, `list_passkeys`, `delete_passkey`. |

Responses are plain dicts, typed with `TypedDict` (`Identity`, `Message`, `TotpCode`).

Errors raise `HumanlessError` with `status`, `code` (for example `unauthorized`, `credits_exhausted`, `rate_limited`, `identity_ended`), `message`, `retry_after_seconds` and `details`. `is_credits_exhausted` and `is_sms_quota_exceeded` check the two 402 cases; `is_forbidden` is true when the key lacks a permission (don't retry with the same key). A wait that runs out of time raises `HumanlessTimeoutError` (status 408).

Pass `since` (Unix ms from `now_ms()`, or a `datetime`, taken just before you trigger the send) so the wait is race-free and repeatable.

## Webhooks

Team and Scale plans can get a signed HTTPS request when a code arrives, an identity is created or deleted, or a code
needs the owner's approval. Verify each request with the endpoint's signing secret (shown once when you add it). Pass
the raw body bytes:

```python
from humanless import verify_webhook, WebhookVerificationError

@app.post("/humanless")
async def humanless_hook(request: Request):
    try:
        event = verify_webhook(await request.body(), request.headers.get("Humanless-Signature"),
                               os.environ["HUMANLESS_WEBHOOK_SECRET"])
    except WebhookVerificationError as e:
        return Response(e.reason, status_code=400)
    if event["type"] == "message.received":
        print(event["data"]["code"])
    return Response(status_code=200)
```

Retries reuse the event `id`: use it to de-duplicate. Docs: https://usehumanless.com/docs/webhooks?utm_source=pypi-humanless&utm_medium=readme

## Human approval

Identities created with `require_approval=True` hold every code and link until the account owner approves it in the
dashboard (or from Slack). The wait methods keep waiting through it:

```python
idn = hl.create_identity(require_approval=True)
code = hl.wait_for_code(
    idn["identity_id"],
    timeout=600,
    on_approval_pending=lambda p: print("Waiting for the owner:", p["approval"]["review_url"]),
)["code"]
```

A denial raises `HumanlessError` with code `approval_denied`; a request nobody answers within 10 minutes raises
`approval_expired`. Docs: https://usehumanless.com/docs/approvals?utm_source=pypi-humanless&utm_medium=readme

## MCP (for agents driving a browser)

Remote MCP server: `https://api.usehumanless.com/mcp` (streamable HTTP, `Authorization: Bearer $HUMANLESS_API_KEY`). Tools: `create_verification_identity`, `wait_for_verification_code`, `get_totp_code`, `delete_verification_identity`.

```bash
claude mcp add --transport http humanless https://api.usehumanless.com/mcp --header "Authorization: Bearer $HUMANLESS_API_KEY"
```

`npx humanless init` (from the npm package) writes the equivalent config for Cursor, VS Code, Codex and Windsurf.

Email, TOTP and dedicated receive-only US SMS numbers ($5/number/30 days + $0.10/SMS PAYG, or Builder $49/month) are live today. You can also forward SMS from a number you own.

## How it compares

Humanless focuses on the verification step: parsed OTP codes and magic links from one wait call, TOTP (including importing an existing authenticator), and dedicated US SMS numbers. It's free for 25 email/TOTP identities a month.

- Need sending, email previews or deliverability? MailSlurp or Mailosaur fit better. See [Humanless vs MailSlurp](https://usehumanless.com/compare/mailslurp-alternative?utm_source=pypi-humanless&utm_medium=readme) and [Humanless vs Mailosaur](https://usehumanless.com/compare/mailosaur-alternative?utm_source=pypi-humanless&utm_medium=readme).
- Only capturing your own app's mail locally? Mailpit is free.
- All tools side by side: https://usehumanless.com/compare/email-testing-tools?utm_source=pypi-humanless&utm_medium=readme

Docs: https://usehumanless.com/docs?utm_source=pypi-humanless&utm_medium=readme · LLM-readable docs: https://usehumanless.com/llms.txt · License: MIT
