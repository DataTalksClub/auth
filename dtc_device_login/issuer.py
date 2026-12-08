"""CLI human sign-in against the shared DTC issuer (oauth.dtcdev.click).

Every DTC CLI (dataops, dapier, hub) signs a person in the same way: the
RFC 8628 device grant on the shared issuer, approved on
``https://oauth.dtcdev.click/device`` (Google SSO limited to verified
@datatalks.club accounts, with the issuer's own error pages), and an
audience-bound access token plus a single-use rotating refresh token for
the app's API. The only per-app input is the API's resource indicator.

This module is that client. ``login.mjs``/``issuer.mjs`` are the Node
mirror. Apps store the returned token payload and call ``refresh`` when
the access token is rejected or near expiry; ``refresh_lock`` serializes
rotation across processes that share one credential file, because a
refresh token is single-use and a second concurrent refresh would burn
the family.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import DeviceLoginError, device_login

ISSUER = "https://oauth.dtcdev.click"
CLI_CLIENT_ID = "dtc-cli"
HUMAN_SCOPE = "openid email profile offline_access mcp admin"
# Failures that say nothing about the login: a dropped connection, a TLS
# handshake timeout, a reset socket. The loop retries them (and 5xx answers).
# HTTPError is a URLError too, but the transports turn it into an answer first.
TRANSIENT = (
    urllib.error.URLError,
    TimeoutError,
    ConnectionError,
    ssl.SSLError,
    http.client.HTTPException,
)


class IssuerError(Exception):
    """A refusal from the issuer, with its RFC 6749 ``error`` code."""

    def __init__(self, message: str, code: str = "error"):
        super().__init__(message)
        self.code = code


def issuer_base(issuer: str | None = None) -> str:
    """The issuer origin; ``DTC_OAUTH_ISSUER`` points tests elsewhere."""
    return str(issuer or os.environ.get("DTC_OAUTH_ISSUER") or ISSUER).rstrip("/")


def _read_json(raw: bytes):
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def post_form(url: str, fields: dict, timeout: float = 20) -> tuple[int, dict]:
    """POST x-www-form-urlencoded (the token endpoint); ``(status, body)``."""
    request = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(fields).encode(),
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, _read_json(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, _read_json(exc.read())


def post_json(url: str, body: dict, timeout: float = 20) -> tuple[int, dict]:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"content-type": "application/json", "accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, _read_json(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, _read_json(exc.read())


def start_failure(url: str, status: int, body: dict) -> IssuerError:
    """One line naming the target, status and the issuer's reason."""
    detail = str(body.get("error_description") or body.get("error") or
                 "missing device_code/user_code").strip()[:200]
    return IssuerError(
        f"Device login start failed at {url} (HTTP {status}): {detail}", "start_failed"
    )


def poster(url: str, body: dict) -> tuple[int, dict]:
    """The device loop's transport: the token endpoint is form-encoded."""
    if url.endswith("/oauth/token"):
        return post_form(url, body)
    return post_json(url, body)


def claims_of(token: str) -> dict:
    """Claims of an issuer JWT, unverified (display and expiry only)."""
    try:
        part = str(token or "").split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return {}


def device_grant(
    resource: str,
    *,
    issuer: str | None = None,
    client_id: str = CLI_CLIENT_ID,
    scope: str = HUMAN_SCOPE,
    transport=None,
    prompt=None,
    sleeper=time.sleep,
    clock=time.time,
    timeout: int | None = None,
) -> dict:
    """Sign a person in for ``resource``; returns the issuer's token payload.

    The payload carries ``access_token`` (aud = resource), ``refresh_token``,
    ``expires_in``, ``scope`` and, with ``openid``, an ``id_token``.
    Raises ``DeviceLoginError`` with the shared loop's codes and messages,
    or ``IssuerError`` (code ``start_failed``) naming the URL, HTTP status
    and the issuer's reason when the start is refused.
    """
    base = issuer_base(issuer)
    send = transport or poster

    def checked(url: str, body: dict) -> tuple[int, dict]:
        status, data = send(url, body)
        if url.endswith("/oauth/device") and (
            status != 200 or not isinstance(data, dict)
            or not data.get("device_code") or not data.get("user_code")
        ):
            raise start_failure(url, status, data if isinstance(data, dict) else {})
        return status, data

    result = device_login(
        base,
        checked,
        start_body={"client_id": client_id, "resource": resource, "scope": scope},
        start_path="/oauth/device",
        token_path="/oauth/token",
        prompt=prompt,
        sleeper=sleeper,
        clock=clock,
        timeout=timeout,
        transient=TRANSIENT,
    )
    if not result.get("access_token"):
        raise DeviceLoginError("The issuer returned no access token.", "invalid_response")
    return result


def session_from_tokens(payload: dict, now: float | None = None) -> dict:
    """The stored-session shape both CLIs keep (no secrets beyond tokens)."""
    now = int(now if now is not None else time.time())
    claims = claims_of(payload.get("access_token", ""))
    try:
        lifetime = int(payload.get("expires_in") or 3600)
    except (TypeError, ValueError):
        lifetime = 3600
    return {
        "kind": "issuer",
        "issuer": claims.get("iss") or issuer_base(),
        "access_token": payload["access_token"],
        "refresh_token": payload.get("refresh_token") or "",
        "resource": claims.get("aud") or "",
        "subject": claims.get("sub") or "",
        "email": claims.get("email") or "",
        "expires_at": int(claims.get("exp") or now + lifetime),
        "obtained_at": now,
    }


def refresh(
    refresh_token: str,
    resource: str,
    *,
    issuer: str | None = None,
    client_id: str = CLI_CLIENT_ID,
    transport=None,
) -> dict:
    """Rotate a refresh token; returns the new token payload.

    Raises ``IssuerError`` when the issuer refuses it (revoked, reused or
    expired family: sign in again) and lets network errors propagate.
    """
    if not refresh_token:
        raise IssuerError("No refreshable session; sign in again.", "invalid_grant")
    status, body = (transport or post_form)(
        f"{issuer_base(issuer)}/oauth/token",
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            "resource": resource,
        },
    )
    if status != 200 or not body.get("access_token"):
        code = str(body.get("error") or f"http_{status}")
        detail = str(body.get("error_description") or "").strip()
        message = f"The issuer refused the session refresh ({code})."
        if detail:
            message = f"{message} {detail}"
        raise IssuerError(message, code)
    return body


def revoke(
    refresh_token: str,
    *,
    issuer: str | None = None,
    client_id: str = CLI_CLIENT_ID,
    transport=None,
) -> bool:
    """Revoke a refresh-token family at the issuer; best effort."""
    if not refresh_token:
        return False
    try:
        status, _ = (transport or post_form)(
            f"{issuer_base(issuer)}/oauth/revoke",
            {"token": refresh_token, "client_id": client_id},
        )
    except Exception:
        return False
    return status == 200


@contextlib.contextmanager
def refresh_lock(credential_path, timeout: float = 30):
    """Hold an exclusive cross-process lock beside a credential file.

    Re-read the credential inside the lock: another process may already
    have rotated it, and its new refresh token is the only valid one.
    No-op where ``fcntl`` is unavailable (Windows).
    """
    try:
        import fcntl
    except ImportError:
        yield
        return
    path = f"{os.fspath(credential_path)}.refresh-lock"
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise IssuerError(
                        "Timed out waiting for another process to refresh the session.",
                        "lock_timeout",
                    ) from None
                time.sleep(0.1)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
