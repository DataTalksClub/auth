import time
import urllib.error

import pytest

from dtc_device_login import (
    GRANT_TYPE,
    DeviceLoginError,
    describe_error,
    device_login,
    wait_seconds,
)


def scripted(responses):
    calls = []

    def poster(url, body):
        calls.append({"url": url, "body": body})
        item = responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        status, payload = item
        return status, payload

    return poster, calls


def test_wait_seconds_holds_for_the_code_lifetime():
    assert wait_seconds(600, 900) == 915
    assert wait_seconds(900, 900) == 915
    assert wait_seconds(30, 0) == 30
    assert wait_seconds(0, 0) == 0
    assert wait_seconds(None, 0) == 600
    assert wait_seconds(None, 120) == 120


def test_device_login_polls_until_the_credential_arrives():
    poster, calls = scripted([
        (200, {
            "device_code": "secret",
            "user_code": "ABCD-EFGH",
            "verification_uri": "/device",
            "expires_in": 900,
            "interval": 2,
        }),
        (400, {"error": "authorization_pending"}),
        (200, {"token": "issued", "email": "op@datatalks.club"}),
    ])
    lines = []
    result = device_login(
        "https://app.example.test/",
        poster,
        start_body={"label": "laptop"},
        prompt=lines.append,
        sleeper=lambda seconds: None,
        clock=lambda: 1_000,
    )

    assert result == {"token": "issued", "email": "op@datatalks.club"}
    assert calls[0]["url"] == "https://app.example.test/api/auth/device"
    assert calls[0]["body"] == {"label": "laptop"}
    assert calls[1]["body"] == {"grant_type": GRANT_TYPE, "device_code": "secret"}
    assert calls[2]["url"].endswith("/api/auth/device/token")
    text = lines[0]
    assert "ABCD-EFGH" in text
    assert "https://app.example.test/device" in text
    assert "valid for 15 minutes" in text
    assert "secret" not in text


def test_device_login_backs_off_and_stops_on_denial():
    poster, _calls = scripted([
        (200, {"device_code": "secret", "user_code": "ABCD-EFGH", "expires_in": 60, "interval": 5}),
        (400, {"error": "slow_down"}),
        (400, {"error": "access_denied"}),
    ])
    sleeps = []
    with pytest.raises(DeviceLoginError, match="denied in the browser") as caught:
        device_login(
            "https://app.example.test",
            poster,
            sleeper=sleeps.append,
            clock=lambda: 0,
        )
    assert caught.value.code == "access_denied"
    assert sleeps == [5, 10]


def test_device_login_times_out_without_a_lifetime():
    poster, _calls = scripted([
        (200, {"device_code": "secret", "user_code": "ABCD-EFGH"}),
    ])
    with pytest.raises(DeviceLoginError, match="Timed out") as caught:
        device_login(
            "https://app.example.test",
            poster,
            sleeper=lambda _seconds: None,
            clock=time.time,
            timeout=0,
        )
    assert caught.value.code == "timeout"


def test_custom_paths_and_rewritten_link():
    poster, calls = scripted([
        (200, {
            "device_code": "secret",
            "user_code": "ABCD-EFGH",
            "verification_uri_complete": "https://lambda.example/device?code=ABCD-EFGH",
            "expires_in": 30,
            "interval": 1,
        }),
        (200, {"access_token": "a"}),
    ])
    device_login(
        "https://app.example.test",
        poster,
        start_path="/api/agent/device/start",
        token_path="/api/agent/device/token",
        present_uri=lambda uri: uri.replace("https://lambda.example", "https://app.example.test"),
        prompt=lambda _text: None,
        sleeper=lambda _seconds: None,
        clock=lambda: 0,
    )
    assert calls[0]["url"].endswith("/api/agent/device/start")
    assert calls[1]["url"].endswith("/api/agent/device/token")


START = (200, {"device_code": "secret", "user_code": "ABCD-EFGH", "expires_in": 60, "interval": 5})
HANDSHAKE = urllib.error.URLError(TimeoutError("_ssl.c:1015: The handshake operation timed out"))


def run(poster, **kwargs):
    return device_login(
        "https://app.example.test",
        poster,
        prompt=lambda _text: None,
        sleeper=lambda _seconds: None,
        clock=lambda: 0,
        **kwargs,
    )


def test_transient_poll_failures_and_5xx_are_retried():
    poster, calls = scripted([
        START,
        HANDSHAKE,
        (502, {"message": "Internal server error"}),
        ConnectionResetError(104, "Connection reset by peer"),
        (400, {"error": "authorization_pending"}),
        (200, {"token": "issued"}),
    ])
    result = run(poster, transient=(urllib.error.URLError, ConnectionError))
    assert result == {"token": "issued"}
    assert len(calls) == 6


def test_the_start_request_is_retried_on_transient_errors():
    poster, calls = scripted([HANDSHAKE, (503, {}), START, (200, {"token": "issued"})])
    assert run(poster, transient=(urllib.error.URLError,)) == {"token": "issued"}
    assert len(calls) == 4


def test_start_gives_up_with_the_network_cause():
    poster, _calls = scripted([HANDSHAKE, HANDSHAKE, HANDSHAKE])
    with pytest.raises(DeviceLoginError) as caught:
        run(poster, transient=(urllib.error.URLError,))
    assert caught.value.code == "network_error"
    assert "after 3 attempts" in str(caught.value)
    assert "handshake operation timed out" in str(caught.value)
    assert caught.value.__cause__ is HANDSHAKE


def test_polling_gives_up_after_consecutive_network_failures():
    poster, _calls = scripted([START, HANDSHAKE, (400, {"error": "authorization_pending"}),
                               HANDSHAKE, HANDSHAKE, HANDSHAKE])
    with pytest.raises(DeviceLoginError) as caught:
        run(poster, transient=(urllib.error.URLError,), max_transient_failures=3)
    assert caught.value.code == "network_error"
    assert "Gave up after 3 failed polls" in str(caught.value)
    assert "URLError: _ssl.c:1015: The handshake operation timed out" in str(caught.value)


def test_untransient_errors_still_raise():
    poster, _calls = scripted([START, ValueError("bug")])
    with pytest.raises(ValueError):
        run(poster, transient=(urllib.error.URLError,))


DENIED = "Denied in the browser by op@datatalks.club."


def test_server_error_description_is_surfaced():
    poster, _calls = scripted([
        START,
        (400, {"error": "access_denied", "error_description": DENIED}),
    ])
    with pytest.raises(DeviceLoginError) as caught:
        run(poster)
    assert caught.value.code == "access_denied"
    assert caught.value.description == DENIED
    assert str(caught.value) == f"The login was denied in the browser. {DENIED}"


def test_start_refusal_names_the_status_and_reason():
    poster, _calls = scripted([(400, {"error": "invalid_scope"})])
    with pytest.raises(DeviceLoginError, match=r"HTTP 400.*invalid_scope") as caught:
        run(poster)
    assert caught.value.code == "invalid_response"


def test_describe_error_walks_the_cause_chain():
    try:
        try:
            raise ConnectionResetError(104, "Connection reset by peer")
        except ConnectionResetError as inner:
            raise RuntimeError("poll failed") from inner
    except RuntimeError as outer:
        text = describe_error(outer)
    assert text == (
        "RuntimeError: poll failed <- ConnectionResetError: [Errno 104] Connection reset by peer"
    )
