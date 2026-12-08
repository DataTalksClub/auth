import assert from "node:assert/strict";
import test from "node:test";

import { DeviceLoginError } from "../dtc_device_login/login.mjs";
import {
  claimsOf,
  deviceGrant,
  IssuerError,
  issuerBase,
  refreshGrant,
  revokeGrant,
} from "../dtc_device_login/issuer.mjs";

function jsonResponse(status, body) {
  return { status, text: async () => JSON.stringify(body) };
}

function scriptedFetch(responses) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    const [status, body] = responses.shift();
    return jsonResponse(status, body);
  };
  return { fetchImpl, calls };
}

const jwt = (claims) =>
  `e30.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`;

test("deviceGrant runs the issuer device grant for the app resource", async () => {
  const { fetchImpl, calls } = scriptedFetch([
    [200, {
      device_code: "mcpd_x",
      user_code: "BCDF-GHJK",
      verification_uri_complete: "https://oauth.dtcdev.click/device?code=BCDF-GHJK",
      expires_in: 600,
      interval: 1,
    }],
    [400, { error: "authorization_pending" }],
    [200, { access_token: jwt({ aud: "https://dapier.dtcdev.click" }), refresh_token: "mcpr_r" }],
  ]);
  let printed = "";
  const result = await deviceGrant({
    resource: "https://dapier.dtcdev.click",
    issuer: "https://oauth.dtcdev.click",
    fetchImpl,
    prompt: (text) => { printed += text; },
    sleep: async () => {},
  });
  assert.equal(result.refresh_token, "mcpr_r");
  assert.equal(calls[0].url, "https://oauth.dtcdev.click/oauth/device");
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    client_id: "dtc-cli",
    resource: "https://dapier.dtcdev.click",
    scope: "openid email profile offline_access mcp admin",
  });
  assert.equal(calls[1].url, "https://oauth.dtcdev.click/oauth/token");
  assert.match(calls[1].init.headers["Content-Type"], /x-www-form-urlencoded/);
  assert.match(printed, /oauth\.dtcdev\.click\/device\?code=BCDF-GHJK/);
  assert.equal(claimsOf(result.access_token).aud, "https://dapier.dtcdev.click");
});

test("deviceGrant surfaces a denial as DeviceLoginError", async () => {
  const { fetchImpl } = scriptedFetch([
    [200, { device_code: "d", user_code: "u", expires_in: 600, interval: 1 }],
    [400, { error: "access_denied" }],
  ]);
  await assert.rejects(
    deviceGrant({ resource: "r", issuer: "https://i.test", fetchImpl, prompt: () => {}, sleep: async () => {} }),
    (error) => error instanceof DeviceLoginError && error.code === "access_denied",
  );
});

test("a refused start names the URL, status and the issuer's reason", async () => {
  const { fetchImpl } = scriptedFetch([[401, { error: "Unauthorized" }]]);
  await assert.rejects(
    deviceGrant({ resource: "r", issuer: "https://issuer.test", fetchImpl, prompt: () => {} }),
    (error) => error instanceof IssuerError && error.code === "start_failed" &&
      error.message === "Device login start failed at https://issuer.test/oauth/device (HTTP 401): Unauthorized",
  );
});

test("refreshGrant rotates and reports refusals with the issuer code", async () => {
  const { fetchImpl, calls } = scriptedFetch([
    [200, { access_token: "a2", refresh_token: "mcpr_2" }],
    [400, { error: "invalid_grant", error_description: "Refresh token reuse detected" }],
  ]);
  const fresh = await refreshGrant({ refreshToken: "mcpr_1", resource: "r", issuer: "https://i.test", fetchImpl });
  assert.equal(fresh.refresh_token, "mcpr_2");
  assert.equal(new URLSearchParams(calls[0].init.body).get("grant_type"), "refresh_token");
  await assert.rejects(
    refreshGrant({ refreshToken: "mcpr_1", resource: "r", issuer: "https://i.test", fetchImpl }),
    (error) => error instanceof IssuerError && error.code === "invalid_grant" && /reuse/.test(error.message),
  );
});

test("revokeGrant is best effort", async () => {
  const failing = async () => { throw new TypeError("fetch failed"); };
  assert.equal(await revokeGrant({ refreshToken: "mcpr_1", fetchImpl: failing }), false);
  assert.equal(await revokeGrant({ refreshToken: "" }), false);
});

test("issuerBase honours DTC_OAUTH_ISSUER", () => {
  const saved = process.env.DTC_OAUTH_ISSUER;
  process.env.DTC_OAUTH_ISSUER = "http://127.0.0.1:9/";
  try {
    assert.equal(issuerBase(), "http://127.0.0.1:9");
  } finally {
    if (saved === undefined) delete process.env.DTC_OAUTH_ISSUER;
    else process.env.DTC_OAUTH_ISSUER = saved;
  }
});
