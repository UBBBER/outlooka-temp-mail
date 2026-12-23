// Regression tests for the 2026-12-23 Gemini-review fixes (bugs 2-8).
// Run: node test/fixes-2026-12-23.test.mjs
import { DatabaseSync } from "node:sqlite";
import worker, { parseMime, extractCode } from "../src/worker.js";

let passed = 0, failed = 0;
function check(name, cond, extra = "") {
  if (cond) { passed++; console.log("PASS", name); }
  else { failed++; console.log("FAIL", name, extra); }
}

function makeDb() {
  const db = new DatabaseSync(":memory:");
  return {
    prepare(sql) {
      let binds = [];
      const stmt = {
        bind(...args) { binds = args; return stmt; },
        async first() { return db.prepare(sql).get(...binds) ?? null; },
        async all() { return { results: db.prepare(sql).all(...binds) }; },
        async run() {
          const info = db.prepare(sql).run(...binds);
          return { meta: { last_row_id: Number(info.lastInsertRowid) } };
        },
      };
      return stmt;
    },
    _raw: db,
  };
}
function makeEnv(db) {
  return { DB: db, ADMIN_PASSWORD: "test-admin-pass", SESSION_SECRET: "test-secret", FORWARD_TO: "owner@example.com" };
}
async function call(env, path, { method = "GET", body, cookie, ip } = {}) {
  const res = await worker.fetch(new Request("https://mail.outlooka.shop" + path, {
    method,
    headers: {
      "content-type": "application/json",
      ...(cookie ? { cookie } : {}),
      ...(ip ? { "cf-connecting-ip": ip } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  }), env);
  const session = ((res.headers.get("set-cookie") || "").match(/tm_session=([^;]*)/) || [])[1];
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* html */ }
  return { status: res.status, data, text, cookie: session ? `tm_session=${session}` : cookie, setCookie: res.headers.get("set-cookie") || "" };
}

// 7: extractCode grouped + alphanumeric next to keyword
check("grouped code 123-456", extractCode("", "Your verification code is 123-456") === "123456");
check("grouped code 123 456", extractCode("", "code: 123 456") === "123456");
check("alphanumeric code AB12CD", extractCode("", "Your code is AB12CD") === "AB12CD");
check("alphanumeric code AB1-CD2", extractCode("", "verification code: AB1-CD2") === "AB1-CD2");
check("plain word not a code", extractCode("", "Your code is ready") === "");
check("order number still ignored", extractCode("Order 123456 confirmed", "Your verification code is 482913") === "482913");

// 7: parseMime keeps activation links
{
  const raw = "From: a@example.com\r\nSubject: activate\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
    + '<p>Click to activate</p><a href="https://example.com/activate?token=abc&amp;x=1">Activate now</a>';
  const parsed = parseMime(raw);
  check("html link preserved in text", parsed.text.includes("https://example.com/activate?token=abc&x=1"), parsed.text);
  const raw2 = [
    "From: a@example.com", "Subject: mixed", 'Content-Type: multipart/alternative; boundary="BB"', "",
    "--BB", "Content-Type: text/plain", "", "Hello there",
    "--BB", "Content-Type: text/html", "", '<a href="https://example.com/verify/xyz">Verify</a>',
    "--BB--", "",
  ].join("\r\n");
  const parsed2 = parseMime(raw2);
  check("html-only link appended to text part", parsed2.text.includes("https://example.com/verify/xyz"), parsed2.text);
}

// 3: empty inbox baseline in UI code
{
  const env = makeEnv(makeDb());
  const ui = await call(env, "/");
  check("noteIncoming empty inbox sets baseline 0",
    ui.text.includes("if(!messages.length){if(knownMaxId===null)knownMaxId=0;return}"));
}

// 2: change-password returns fresh cookie, other sessions die
{
  const env = makeEnv(makeDb());
  const adm = await call(env, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  await call(env, "/api/users", { method: "POST", cookie: adm.cookie, body: { username: "sara", password: "sara-pass-1", quota: 5 } });
  const s1 = await call(env, "/api/login", { method: "POST", body: { username: "sara", password: "sara-pass-1" } });
  const s2 = await call(env, "/api/login", { method: "POST", body: { username: "sara", password: "sara-pass-1" } });
  const changed = await call(env, "/api/change-password", {
    method: "POST", cookie: s1.cookie,
    body: { current_password: "sara-pass-1", new_password: "sara-pass-2" },
  });
  check("change-password sets fresh cookie", changed.status === 200 && changed.setCookie.includes("tm_session="));
  const meNew = await call(env, "/api/me", { cookie: changed.cookie });
  check("current session survives password change", meNew.status === 200, String(meNew.status));
  const meOld = await call(env, "/api/me", { cookie: s1.cookie });
  check("pre-change cookie dead", meOld.status === 401);
  const meOther = await call(env, "/api/me", { cookie: s2.cookie });
  check("other session killed by password change", meOther.status === 401);
}

// 4: admin not account-locked by attacker; attacker IP throttled
{
  const env = makeEnv(makeDb());
  await call(env, "/api/login", { method: "POST", ip: "1.1.1.1", body: { username: "admin", password: "test-admin-pass" } });
  for (let i = 0; i < 5; i++) {
    await call(env, "/api/login", { method: "POST", ip: "6.6.6.6", body: { username: "admin", password: "wrong-password" } });
  }
  const fromAttacker = await call(env, "/api/login", { method: "POST", ip: "6.6.6.6", body: { username: "admin", password: "test-admin-pass" } });
  check("attacker IP throttled after 5 fails", fromAttacker.status === 429, String(fromAttacker.status));
  const fromAdmin = await call(env, "/api/login", { method: "POST", ip: "1.1.1.1", body: { username: "admin", password: "test-admin-pass" } });
  check("admin still logs in from own IP", fromAdmin.status === 200, String(fromAdmin.status));
}

// 5: generate does not block numbers on parse failure (only confirmed 404)
{
  const env = makeEnv(makeDb());
  const adm = await call(env, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response("<html><body>totally new layout</body></html>", { status: 200 });
  let gen;
  try {
    gen = await call(env, "/api/numbers/generate", {
      method: "POST", cookie: adm.cookie, body: { base: "12543207595", slug: "US", count: 1 },
    });
  } finally { globalThis.fetch = realFetch; }
  check("generate parse failure blocks nothing", gen.status === 200 && gen.data.blocked === 0, JSON.stringify(gen.data));
  const rows = env.DB._raw.prepare("SELECT COUNT(*) AS c FROM saved_numbers WHERE status='blocked'").get();
  check("no blocked rows after parse failure", rows.c === 0);
}

// 6: oversized raw email read via stream, stored truncated, headers intact
{
  const env = makeEnv(makeDb());
  const adm = await call(env, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  const gen = await call(env, "/api/addresses/generate", { method: "POST", cookie: adm.cookie, body: {} });
  const head = `From: a@example.com\r\nTo: ${gen.data.address}\r\nSubject: big\r\nContent-Type: text/plain\r\n\r\nYour verification code is 246810\r\n`;
  const big = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(head));
      const chunk = new Uint8Array(500_000).fill(120);
      for (let i = 0; i < 8; i++) controller.enqueue(chunk); // 4MB total
      controller.close();
    },
  });
  const pending = [];
  await worker.email(
    { to: gen.data.address, from: "a@example.com", raw: big, forward: async () => {}, setReject() {} },
    env, { waitUntil: (p) => pending.push(p) }
  );
  await Promise.all(pending);
  const msgs = await call(env, "/api/messages", { cookie: adm.cookie });
  const msg = msgs.data.messages.find((m) => m.subject === "big");
  check("oversized email stored with code", !!msg && msg.code === "246810", JSON.stringify(msg?.code));
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
