import test from "node:test";
import assert from "node:assert/strict";
import { normalizeCookieInput } from "../src/worker.js";

test("bare cookie string passes through", () => {
  assert.equal(normalizeCookieInput("session=abc123; cf_clearance=xyz"), "session=abc123; cf_clearance=xyz");
});
test("full Cookie header from DevTools", () => {
  assert.equal(normalizeCookieInput("cookie: session=abc; theme=dark"), "session=abc; theme=dark");
});
test("Set-Cookie attributes are dropped", () => {
  assert.equal(
    normalizeCookieInput("session=abc; Path=/; HttpOnly; Secure; SameSite=Lax; Expires=Wed, 23 Dec 2026 00:00:00 GMT"),
    "session=abc");
});
test("JSON cookie export", () => {
  assert.equal(normalizeCookieInput('[{"name":"session","value":"abc"},{"name":"x","value":"1"}]'), "session=abc; x=1");
});
test("garbage returns empty", () => {
  assert.equal(normalizeCookieInput("hello world"), "");
  assert.equal(normalizeCookieInput(""), "");
});

import { parseTsoMessages } from "../src/worker.js";
test("tempsmsonline parser reads gated-pool messages", () => {
  const html = `<div class="app-msg-card app-msg-card--latest"><a href="/messages/uber/">Uber</a>
    <button class="copy-otp-btn" data-copy-value="123456">Copy</button>
    <span data-sms-time="2026-12-23 08:00:00">x</span>
    <div class="message-content fw-medium">Your Uber code is <mark>123456</mark></div></div>`;
  const msgs = parseTsoMessages(html, Date.parse("2026-12-23T08:05:00Z"));
  assert.equal(msgs.length, 1);
  assert.equal(msgs[0].sender, "Uber");
  assert.equal(msgs[0].code, "123456");
  assert.match(msgs[0].text, /Uber code/);
});
