import assert from "node:assert/strict";
import test from "node:test";

import {
  GRANT_TYPE,
  DeviceLoginError,
  describeError,
  deviceLogin,
  isNetworkError,
  waitSeconds,
} from "../dtc_device_login/login.mjs";

function scripted(responses) {
  const calls = [];
  const post = async (url, body) => {
    calls.push({ url, body });
    const item = responses.shift();
    if (item instanceof Error) throw item;
    return item;
  };
  return { post, calls };
}

test("waitSeconds holds for the code lifetime", () => {
  assert.equal(waitSeconds(600, 900), 915);
  assert.equal(waitSeconds(null, 120), 120);
  assert.equal(waitSeconds(0, 0), 0);
});

test("deviceLogin polls until the credential arrives", async () => {
  const { post, calls } = scripted([
    {
      status: 200,
      body: {
        device_code: "secret",
        user_code: "ABCD-EFGH",
        verification_uri_complete: "https://portal.test/device?code=ABCD-EFGH",
        expires_in: 600,
        interval: 1,
      },
    },
    { status: 400, body: { error: "authorization_pending" } },
    { status: 200, body: { token: "issued" } },
  ]);
  const lines = [];
  const result = await deviceLogin({
    post,
    baseUrl: "https://portal.test",
    startBody: { label: "laptop" },
    prompt: (text) => lines.push(text),
    sleep: async () => {},
    now: () => 1_000,
  });
  assert.equal(result.token, "issued");
  assert.equal(calls[0].body.label, "laptop");
  assert.deepEqual(calls[1].body, { grant_type: GRANT_TYPE, device_code: "secret" });
  assert.match(lines[0], /ABCD-EFGH/);
  assert.doesNotMatch(lines[0], /secret/);
});

test("deviceLogin stops when the browser denies the login", async () => {
  const { post } = scripted([
    {
      status: 200,
      body: { device_code: "secret", user_code: "ABCD-EFGH", expires_in: 60, interval: 1 },
    },
    { status: 400, body: { error: "access_denied" } },
  ]);
  await assert.rejects(
    () => deviceLogin({ post, baseUrl: "https://portal.test", sleep: async () => {}, now: () => 0 }),
    (error) => error instanceof DeviceLoginError && /denied in the browser/.test(error.message),
  );
});

const START = {
  status: 200,
  body: { device_code: "secret", user_code: "ABCD-EFGH", expires_in: 60, interval: 1 },
};

function fetchFailed(code = "ECONNRESET") {
  return new TypeError("fetch failed", { cause: Object.assign(new Error(`read ${code}`), { code }) });
}

function run(post, extra = {}) {
  return deviceLogin({
    post,
    baseUrl: "https://portal.test",
    prompt: () => {},
    sleep: async () => {},
    now: () => 0,
    ...extra,
  });
}

test("isNetworkError recognises fetch and socket failures only", () => {
  assert.equal(isNetworkError(fetchFailed()), true);
  assert.equal(isNetworkError(new TypeError("fetch failed")), true);
  const undici = new TypeError("fetch failed", {
    cause: Object.assign(new Error("Connect Timeout Error"), { code: "UND_ERR_CONNECT_TIMEOUT" }),
  });
  assert.equal(isNetworkError(undici), true);
  assert.equal(isNetworkError(Object.assign(new Error("x"), { code: "ETIMEDOUT" })), true);
  assert.equal(isNetworkError(new TypeError("x is not a function")), false);
  assert.equal(isNetworkError(new Error("boom")), false);
});

test("deviceLogin retries transient poll failures and 5xx answers", async () => {
  const { post, calls } = scripted([
    START,
    fetchFailed(),
    { status: 503, body: null },
    fetchFailed("ETIMEDOUT"),
    { status: 400, body: { error: "authorization_pending" } },
    { status: 200, body: { token: "issued" } },
  ]);
  const result = await run(post, { isTransient: isNetworkError });
  assert.equal(result.token, "issued");
  assert.equal(calls.length, 6);
});

test("deviceLogin retries the start request", async () => {
  const { post } = scripted([fetchFailed(), { status: 502, body: {} }, START, { status: 200, body: { token: "t" } }]);
  assert.equal((await run(post, { isTransient: isNetworkError })).token, "t");
});

test("deviceLogin gives up with the cause chain when the network stays down", async () => {
  const { post } = scripted([START, fetchFailed(), fetchFailed(), fetchFailed()]);
  await assert.rejects(
    () => run(post, { isTransient: isNetworkError, maxTransientFailures: 3 }),
    (error) =>
      error instanceof DeviceLoginError &&
      error.code === "network_error" &&
      /Gave up after 3 failed polls/.test(error.message) &&
      /fetch failed <- read ECONNRESET/.test(error.message) &&
      error.cause instanceof TypeError,
  );
});

test("deviceLogin without a transient rule still throws the raw error", async () => {
  const { post } = scripted([START, fetchFailed()]);
  await assert.rejects(() => run(post), (error) => error instanceof TypeError);
});

test("deviceLogin surfaces the server's error_description", async () => {
  const { post } = scripted([
    START,
    { status: 400, body: { error: "access_denied", error_description: "Denied in the browser by op@datatalks.club." } },
  ]);
  await assert.rejects(
    () => run(post),
    (error) =>
      error.code === "access_denied" &&
      error.description === "Denied in the browser by op@datatalks.club." &&
      error.message === "The login was denied in the browser. Denied in the browser by op@datatalks.club.",
  );
});

test("describeError joins codes along the cause chain", () => {
  const error = new TypeError("fetch failed", {
    cause: Object.assign(new Error("connect ECONNREFUSED 127.0.0.1:443"), { code: "ECONNREFUSED" }),
  });
  assert.equal(describeError(error), "fetch failed <- connect ECONNREFUSED 127.0.0.1:443");
});
