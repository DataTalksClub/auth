"""One device-login flow for apps on the DTC shared auth layer.

Cognito has no RFC 8628 device grant. Apps that already sign operators in
through that layer, and also need a CLI that cannot open a browser, broker
the grant themselves and mint their own credential after approval. The
polling loop used to be copied in each app. This module is that loop.

The wire shape is the device authorization grant:

- ``POST {base}/api/auth/device`` with an optional JSON body
- ``POST {base}/api/auth/device/token`` with ``grant_type`` and ``device_code``

Pending, slow-down, denial, and expiry use the RFC 8628 ``error`` codes.
A 200 response with no ``error`` is the app's credential payload, returned
unchanged. An app whose routes are mounted elsewhere passes ``start_path``
and ``token_path``.

A server may add an ``error_description`` to a terminal error (who denied
the request, why a code is unknown). It is surfaced as
``DeviceLoginError.description`` and appended to the message.

Network trouble is not a verdict. Exceptions listed in ``transient`` and
5xx answers without an RFC error code are retried: the start request a few
times, each poll until ``max_transient_failures`` consecutive failures. Then
the login fails with code ``network_error`` and the last cause chained.
"""

from __future__ import annotations

import time

GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
START_PATH = "/api/auth/device"
TOKEN_PATH = "/api/auth/device/token"
SLOW_DOWN_SECONDS = 5
START_ATTEMPTS = 3
MAX_TRANSIENT_FAILURES = 20
_RFC_ERRORS = {"authorization_pending", "slow_down", "access_denied", "expired_token"}


class DeviceLoginError(Exception):
    def __init__(self, message: str, code: str = "error", description: str = ""):
        super().__init__(message)
        self.code = code
        self.description = description


class TransientServerError(Exception):
    """A 5xx answer without an RFC 8628 error code."""

    def __init__(self, url: str, status: int):
        super().__init__(f"HTTP {status} from {url}")
        self.status = status


def describe_error(exc: BaseException | None) -> str:
    """One line for a network failure, walking the cause chain.

    ``URLError(reason=TimeoutError('timed out'))`` reads as
    ``URLError: timed out``; nested causes are joined with ``<-``.
    """
    parts: list[str] = []
    texts: list[str] = []
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen and len(parts) < 4:
        seen.add(id(exc))
        reason = getattr(exc, "reason", None)
        text = str(reason if reason is not None else exc).strip() or "no detail"
        if text not in texts:
            texts.append(text)
            parts.append(f"{type(exc).__name__}: {text}")
        nxt = exc.__cause__ or exc.__context__
        if nxt is None and isinstance(reason, BaseException):
            nxt = reason
        exc = nxt
    return " <- ".join(parts) or "unknown error"


def _description(result: dict) -> str:
    raw = result.get("error_description")
    if not isinstance(raw, str):
        return ""
    return " ".join(raw.split())[:300]


def _with_description(message: str, description: str) -> str:
    if not description or description.rstrip(".") in message:
        return message
    return f"{message} {description.rstrip('.')}."


def absolute_verification_uri(base_url: str, start: dict) -> str:
    raw = str(start.get("verification_uri_complete") or start.get("verification_uri") or "/device")
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    return base_url.rstrip("/") + "/" + raw.lstrip("/")


def wait_seconds(timeout: int | None, expires_in: int) -> int:
    """Wait out the code's lifetime, and any longer explicit timeout.

    A reported lifetime wins over a shorter timeout so the CLI does not give
    up while the code is still valid. Fifteen seconds of padding covers the
    last poll. With no lifetime and no timeout, wait ten minutes.
    """
    lifetime = int(expires_in or 0)
    if timeout is None:
        return lifetime if lifetime > 0 else 600
    if lifetime > 0:
        return max(int(timeout), lifetime + 15)
    return int(timeout)


def _interval(start: dict) -> float:
    try:
        interval = float(start.get("interval") or 5)
    except (TypeError, ValueError):
        interval = 5
    return interval if interval >= 1 else 1


def _prompt(prompt, text: str) -> None:
    if prompt is None:
        print(text, end="")
    else:
        prompt(text)


def device_login(
    base_url: str,
    poster,
    *,
    start_body: dict | None = None,
    start_path: str = START_PATH,
    token_path: str = TOKEN_PATH,
    prompt=None,
    present_uri=None,
    sleeper=time.sleep,
    clock=time.time,
    timeout: int | None = None,
    transient: tuple = (),
    max_transient_failures: int = MAX_TRANSIENT_FAILURES,
):
    """Run the device login. ``poster(url, body)`` returns ``(status, dict)``."""
    transient = tuple(transient)
    base = str(base_url or "").rstrip("/")
    if not base:
        raise DeviceLoginError("A server URL is required.", "invalid_request")
    start_url = f"{base}{start_path}"
    status, start = 0, None
    for attempt in range(1, START_ATTEMPTS + 1):
        try:
            status, start = poster(start_url, dict(start_body or {}))
        except transient as exc:
            if attempt == START_ATTEMPTS:
                raise DeviceLoginError(
                    f"Could not reach {start_url} after {attempt} attempts: {describe_error(exc)}",
                    "network_error",
                ) from exc
            sleeper(attempt)
            continue
        if isinstance(status, int) and status >= 500 and attempt < START_ATTEMPTS:
            sleeper(attempt)
            continue
        break
    offered = (
        status == 200
        and isinstance(start, dict)
        and start.get("device_code")
        and start.get("user_code")
    )
    if not offered:
        detail = _description(start) if isinstance(start, dict) else ""
        if not detail and isinstance(start, dict) and isinstance(start.get("error"), str):
            detail = start["error"][:100]
        message = f"The server did not offer device login (HTTP {status})."
        raise DeviceLoginError(_with_description(message, detail), "invalid_response", detail)

    interval = _interval(start)
    try:
        lifetime = int(start.get("expires_in") or 0)
    except (TypeError, ValueError):
        lifetime = 0
    deadline = clock() + wait_seconds(timeout, lifetime)
    uri = absolute_verification_uri(base, start)
    if present_uri is not None:
        uri = present_uri(uri)
    minutes = max((lifetime or int(deadline - clock())) // 60, 1)
    unit = "minute" if minutes == 1 else "minutes"
    _prompt(
        prompt,
        (
            f"\n  Confirm this code:  {start['user_code']}\n"
            f"  Open in a browser:  {uri}\n"
            "\n"
            "  Open that link on a machine you trust and sign in as usual.\n"
            f"  Waiting for confirmation (the code is valid for {minutes} {unit})...\n"
        ),
    )

    token_url = f"{base}{token_path}"
    failures = 0
    last_failure: BaseException | None = None

    def network_error(prefix: str) -> DeviceLoginError:
        error = DeviceLoginError(
            f"{prefix} {token_url}: {describe_error(last_failure)}", "network_error"
        )
        error.__cause__ = last_failure
        return error

    while clock() < deadline:
        sleeper(interval)
        if clock() >= deadline:
            break
        try:
            status, result = poster(
                token_url,
                {"grant_type": GRANT_TYPE, "device_code": start["device_code"]},
            )
        except transient as exc:
            failures += 1
            last_failure = exc
            if failures >= max_transient_failures:
                raise network_error(f"Gave up after {failures} failed polls of") from exc
            continue
        if not isinstance(result, dict):
            result = {}
        code = str(result.get("error") or "")
        if isinstance(status, int) and status >= 500 and code not in _RFC_ERRORS:
            failures += 1
            last_failure = TransientServerError(token_url, status)
            if failures >= max_transient_failures:
                raise network_error(f"Gave up after {failures} failed polls of")
            continue
        failures = 0
        if status == 200 and not code:
            return result
        description = _description(result)
        if code == "slow_down":
            interval += SLOW_DOWN_SECONDS
            continue
        if code == "authorization_pending":
            continue
        if code == "access_denied":
            raise DeviceLoginError(
                _with_description("The login was denied in the browser.", description),
                code,
                description,
            )
        if code == "expired_token":
            raise DeviceLoginError(
                _with_description("The code expired. Run login again.", description),
                code,
                description,
            )
        detail = code or f"Device login failed ({status})."
        raise DeviceLoginError(_with_description(detail, description), code or "error", description)
    if failures:
        raise network_error("Timed out; the last polls could not reach")
    raise DeviceLoginError("Timed out waiting for approval. Run login again.", "timeout")
