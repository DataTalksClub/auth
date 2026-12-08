"""The shared CLI issuer client, end to end against the in-memory issuer."""

from __future__ import annotations

import json
import os
import urllib.parse

import pytest
from test_oauth_server import _make_event, env_setup  # noqa: F401  (fixture)

from dtc_device_login import DeviceLoginError
from dtc_device_login import issuer as client
from src.oauth_server import RESOURCE_DAPIER_API, verify_access_token


def _transport(server):
    def post(url, body, *_):
        path = urllib.parse.urlsplit(url).path
        form = "application/json"
        if path.startswith("/oauth/token"):
            form = "application/x-www-form-urlencoded"
        resp = server.dispatch(_make_event("POST", path, body=dict(body), content_type=form))
        return resp["statusCode"], json.loads(resp["body"])

    return post


def _approve(server, user_code, decision="approve"):
    r_login = server.dispatch(_make_event("GET", "/device", query={"code": user_code}))
    location = urllib.parse.urlsplit(r_login["headers"]["location"])
    state = dict(urllib.parse.parse_qsl(location.query))["state"]
    r_cb = server.dispatch(
        _make_event("GET", "/auth/callback", query={"code": "valid-cognito-code", "state": state})
    )
    cookie = r_cb["headers"]["set-cookie"].split(";", 1)[0]
    page = server.dispatch(
        _make_event("GET", "/device", query={"code": user_code}, cookies=[cookie])
    )
    marker = 'name="csrf_token" value="'
    idx = page["body"].index(marker) + len(marker)
    csrf = page["body"][idx : page["body"].index('"', idx)]
    server.dispatch(
        _make_event(
            "POST",
            "/device",
            body={"user_code": user_code, "csrf_token": csrf, "decision": decision},
            content_type="application/x-www-form-urlencoded",
            cookies=[cookie],
        )
    )


def _run_grant(env, decision="approve"):
    server, clock = env["server"], env["clock"]
    seen = {}
    transport = _transport(server)

    def post(url, body, *rest):
        status, data = transport(url, body)
        if url.endswith("/oauth/device"):
            seen["start"] = body
            _approve(server, data["user_code"], decision)
        return status, data

    printed = []
    payload = client.device_grant(
        RESOURCE_DAPIER_API,
        transport=post,
        prompt=printed.append,
        sleeper=clock.advance,
        clock=clock,
    )
    return payload, seen, "".join(printed)


def test_device_grant_issues_a_dapier_bound_token(env_setup):  # noqa: F811
    payload, seen, printed = _run_grant(env_setup)
    assert seen["start"] == {
        "client_id": "dtc-cli",
        "resource": RESOURCE_DAPIER_API,
        "scope": client.HUMAN_SCOPE,
    }
    assert "https://oauth.dtcdev.click/device?code=" in printed
    claims = verify_access_token(
        payload["access_token"],
        expected_issuer="https://oauth.dtcdev.click",
        expected_audience=RESOURCE_DAPIER_API,
        jwks=env_setup["server"].jwks_document(),
        now=env_setup["clock"](),
    )
    assert claims["email"] == "alexey@datatalks.club"
    session = client.session_from_tokens(payload, now=env_setup["clock"]())
    assert session["kind"] == "issuer"
    assert session["resource"] == RESOURCE_DAPIER_API
    assert session["subject"] == "google-uid-alexey"
    assert session["expires_at"] == claims["exp"]


def test_denied_grant_raises_the_shared_error(env_setup):  # noqa: F811
    with pytest.raises(DeviceLoginError) as exc:
        _run_grant(env_setup, decision="deny")
    assert exc.value.code == "access_denied"


def test_refresh_rotates_and_refuses_reuse(env_setup):  # noqa: F811
    payload, _, _ = _run_grant(env_setup)
    transport = _transport(env_setup["server"])
    fresh = client.refresh(payload["refresh_token"], RESOURCE_DAPIER_API, transport=transport)
    assert fresh["refresh_token"] != payload["refresh_token"]
    with pytest.raises(client.IssuerError) as exc:
        client.refresh(payload["refresh_token"], RESOURCE_DAPIER_API, transport=transport)
    assert exc.value.code == "invalid_grant"


def test_revoke_kills_the_family(env_setup):  # noqa: F811
    payload, _, _ = _run_grant(env_setup)
    transport = _transport(env_setup["server"])
    assert client.revoke(payload["refresh_token"], transport=transport)
    with pytest.raises(client.IssuerError):
        client.refresh(payload["refresh_token"], RESOURCE_DAPIER_API, transport=transport)


def test_unknown_resource_is_refused_at_start_with_the_reason(env_setup):  # noqa: F811
    with pytest.raises(client.IssuerError) as exc:
        client.device_grant(
            "https://unknown.example.test",
            transport=_transport(env_setup["server"]),
            prompt=lambda _: None,
            sleeper=lambda _: None,
        )
    assert exc.value.code == "start_failed"
    assert "https://oauth.dtcdev.click/oauth/device (HTTP 400)" in str(exc.value)
    assert "Unknown or unregistered resource indicator" in str(exc.value)


def test_issuer_base_honours_the_override(monkeypatch):
    monkeypatch.setenv("DTC_OAUTH_ISSUER", "http://127.0.0.1:9/")
    assert client.issuer_base() == "http://127.0.0.1:9"
    assert client.issuer_base("https://x.test/") == "https://x.test"


def test_refresh_lock_serializes(tmp_path):
    target = tmp_path / "creds.json"
    with client.refresh_lock(target):
        assert os.path.exists(f"{target}.refresh-lock")
        with pytest.raises(client.IssuerError) as exc, client.refresh_lock(target, timeout=0.2):
            pass
        assert exc.value.code == "lock_timeout"
    with client.refresh_lock(target, timeout=0.2):
        pass


def test_a_tls_handshake_timeout_and_a_5xx_are_retried(env_setup):  # noqa: F811
    import urllib.error

    server, clock = env_setup["server"], env_setup["clock"]
    transport = _transport(server)
    polls = []

    def post(url, body, *rest):
        if url.endswith("/oauth/token"):
            polls.append(url)
            if len(polls) == 1:
                raise urllib.error.URLError(TimeoutError("_ssl.c:1015: handshake timed out"))
            if len(polls) == 2:
                raise ConnectionResetError(104, "Connection reset by peer")
            if len(polls) == 3:
                return 502, {"message": "Internal Server Error"}
        status, data = transport(url, body)
        if url.endswith("/oauth/device"):
            _approve(server, data["user_code"])
        return status, data

    payload = client.device_grant(
        RESOURCE_DAPIER_API, transport=post, prompt=lambda _: None,
        sleeper=clock.advance, clock=clock,
    )
    assert payload["access_token"]
    assert len(polls) == 4
