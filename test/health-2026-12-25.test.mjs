// Health/reliability fixes 2026-12-25. Run: node test/health-2026-12-25.test.mjs
import { DatabaseSync } from "node:sqlite";
import worker, { firstHit, normalizeAddress, probeSources, readTextCapped, runCleanup } from "../src/worker.js";

let passed = 0, failed = 0;
function check(name, cond, extra = "") {
  if (cond) { passed++; console.log("PASS", name); }
  else { failed++; console.log("FAIL", name, extra); }
}

// firstHit: fast hit wins without waiting for a slow miss.
{
  const started = Date.now();
  const hit = await firstHit([
    new Promise((r) => setTimeout(() => r(null), 300)),
    Promise.resolve({ messages: [1], source: "fast" }),
  ]);
  check("firstHit returns fast hit", hit?.source === "fast");
  check("firstHit does not wait for slow source", Date.now() - started < 200);
  check("firstHit all miss -> null", (await firstHit([Promise.resolve(null), Promise.reject(new Error("x"))])) === null);
  check("firstHit empty -> null", (await firstHit([])) === null);
}

// normalizeAddress: extra @ rejected, normal forms kept.
check("address plain", normalizeAddress("karen5076") === "karen5076@outlooka.shop");
check("address full", normalizeAddress("Karen5076@Outlooka.Shop") === "karen5076@outlooka.shop");
check("address double @ rejected", normalizeAddress("a@outlooka.shop@evil.com") === "");
check("address wrong domain rejected", normalizeAddress("a@example.com") === "");

// readTextCapped enforces the cap while streaming.
{
  const res = new Response("x".repeat(5000));
  const text = await readTextCapped(res, 1000);
  check("readTextCapped caps bytes", text.length === 1000, String(text.length));
}

// probeSources reports ok/down per source without throwing.
{
  const fake = async (url) => {
    if (url.includes("asms")) throw Object.assign(new Error("boom"), { name: "TimeoutError" });
    return { status: 200 };
  };
  const sources = await probeSources(fake);
  check("probe covers 5 sources", sources.length === 5);
  check("probe marks down source", sources.find((x) => x.source === "asms.ai")?.ok === false);
  check("probe marks up source", sources.find((x) => x.source === "receive-sms.cc")?.ok === true);
}

// runCleanup: stale cache gone, latest-10 per recipient enforced.
{
  const db = new DatabaseSync(":memory:");
  const fakeDb = {
    prepare(sql) {
      let binds = [];
      const stmt = {
        bind(...a) { binds = a; return stmt; },
        async first() { return db.prepare(sql).get(...binds) ?? null; },
        async all() { return { results: db.prepare(sql).all(...binds) }; },
        async run() {
          const info = db.prepare(sql).run(...binds);
          return { meta: { changes: Number(info.changes), last_row_id: Number(info.lastInsertRowid) } };
        },
      };
      return stmt;
    },
  };
  const env = { DB: fakeDb, SESSION_SECRET: "test-secret", ADMIN_PASSWORD: "test-admin-pass" };
  // Boot once so tables exist.
  await worker.fetch(new Request("https://mail.outlooka.shop/api/health"), env);
  const now = Date.now();
  db.prepare("INSERT INTO number_checks(cache_key,payload,fetched_at) VALUES('old','{}',?)").run(now - 8 * 86400_000);
  db.prepare("INSERT INTO number_checks(cache_key,payload,fetched_at) VALUES('new','{}',?)").run(now);
  for (let i = 0; i < 13; i++) {
    db.prepare("INSERT INTO messages(recipient,sender,subject,received_at) VALUES('a@outlooka.shop','s',?,?)")
      .run("m" + i, now + i);
  }
  const out = await runCleanup(env);
  const cacheLeft = db.prepare("SELECT COUNT(*) c FROM number_checks").get().c;
  const msgsLeft = db.prepare("SELECT COUNT(*) c FROM messages").get().c;
  check("cleanup deletes stale cache only", cacheLeft === 1, JSON.stringify(out));
  check("cleanup keeps latest 10 messages", msgsLeft === 10, String(msgsLeft));
}

// Public health endpoint + mutating guards.
{
  const db = new DatabaseSync(":memory:");
  const fakeDb = {
    prepare(sql) {
      let binds = [];
      const stmt = {
        bind(...a) { binds = a; return stmt; },
        async first() { return db.prepare(sql).get(...binds) ?? null; },
        async all() { return { results: db.prepare(sql).all(...binds) }; },
        async run() { const i = db.prepare(sql).run(...binds); return { meta: { changes: Number(i.changes) } }; },
      };
      return stmt;
    },
  };
  const env = { DB: fakeDb, SESSION_SECRET: "test-secret", ADMIN_PASSWORD: "test-admin-pass" };
  const health = await worker.fetch(new Request("https://mail.outlooka.shop/api/health"), env);
  check("health 200", health.status === 200);
  const cross = await worker.fetch(new Request("https://mail.outlooka.shop/api/logout", {
    method: "POST", headers: { "sec-fetch-site": "cross-site", "content-type": "application/json" }, body: "{}",
  }), env);
  check("cross-site POST rejected 403", cross.status === 403, String(cross.status));
  const big = await worker.fetch(new Request("https://mail.outlooka.shop/api/login", {
    method: "POST", headers: { "content-type": "application/json", "content-length": "70000" }, body: "{}",
  }), env);
  check("oversized body rejected 413", big.status === 413, String(big.status));
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
