"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const { loadI18n } = require("./i18n_env");

function loadPage(responses) {
  const requests = [];
  const history = [];
  const navigations = [];
  const result = { textContent: "" };
  let ready;
  const context = {
    URLSearchParams, AbortController, setTimeout, clearTimeout,
    document: {
      addEventListener(name, callback) { if (name === "DOMContentLoaded") ready = callback; },
      getElementById() { return result; },
    },
    window: {
      history: { replaceState(_state, _unused, url) { history.push(url); } },
      location: {
        pathname: "/oauth/callback/google", search: "?state=state-test&code=code-test",
        replace(url) { navigations.push(url); }, assign(url) { navigations.push(url); },
      },
    },
    async fetch(url, options) {
      requests.push({ url, options, history: [...history] });
      const value = responses.shift();
      if (value instanceof Error) throw value;
      return {
        ok: !value.httpStatus, status: value.httpStatus || 200,
        headers: { get: () => "application/json" }, async json() { return value.body || value; },
      };
    },
  };
  vm.createContext(context);
  loadI18n(context);
  for (const source of ["shared_static/http.js", "approval_ui/static/oauth-callback.js"]) {
    vm.runInContext(fs.readFileSync(path.resolve(__dirname, "../../apps", source), "utf8"), context);
  }
  return { requests, history, navigations, result, ready, context };
}

test("callback authenticates from the landing document and redeems once with CSRF", async () => {
  const page = loadPage([{ csrf: "csrf-test" }, { account: "work", status: "authorized" }]);
  await page.ready();
  assert.equal(page.requests[0].url, "/session?surface=oauth");
  assert.equal(page.requests[0].options.credentials, "same-origin");
  assert.deepEqual(page.requests[0].history, []);
  const exchange = page.requests[1];
  assert.equal(exchange.url, "/oauth/callback/google");
  assert.equal(exchange.options.method, "POST");
  assert.equal(exchange.options.headers["X-CSRF-Token"], "csrf-test");
  assert.deepEqual(JSON.parse(exchange.options.body), { state: "state-test", code: "code-test", error: null });
  assert.deepEqual(exchange.history, ["/oauth/callback/google"]);
  assert.deepEqual(page.navigations, ["/oauth?status=authorized&account=work"]);
});

test("an expired session returns through login without consuming or discarding the code", async () => {
  const page = loadPage([{ httpStatus: 401, body: { detail: "expired" } }]);
  await page.ready();
  assert.equal(page.requests.length, 1);
  assert.deepEqual(page.history, []);
  assert.deepEqual(page.navigations, ["/login?next=%2Foauth%2Fcallback%2Fgoogle%3Fstate%3Dstate-test%26code%3Dcode-test"]);
});

test("a failed exchange shows its error and never automatically repeats the write", async () => {
  const page = loadPage([{ csrf: "csrf-test" }, new TypeError("network lost")]);
  await page.ready();
  assert.equal(page.requests.length, 2);
  assert.deepEqual(page.navigations, []);
  assert.match(page.result.textContent, /网络/);
  assert.deepEqual(page.history, ["/oauth/callback/google"]);
});
