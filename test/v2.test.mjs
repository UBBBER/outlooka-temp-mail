// Local test harness for worker v2. Not deployed.
// Run: node test/v2.test.mjs
import { DatabaseSync } from "node:sqlite";
import worker, { parseCountries, parseCountryNumbers, parseNumberMessages, isNumberNotFound, extractSmsCode } from "../src/worker.js";
import { readFileSync } from "node:fs";

let passed = 0, failed = 0;
function check(name, cond, extra = "") {
  if (cond) { passed++; console.log("PASS", name); }
  else { failed++; console.log("FAIL", name, extra); }
}

// Minimal D1 fake backed by in-memory SQLite.
function makeDb(seedSql = "") {
  const db = new DatabaseSync(":memory:");
  if (seedSql) db.exec(seedSql);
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
  return {
    DB: db,
    ADMIN_PASSWORD: "test-admin-pass",
    SESSION_SECRET: "test-session-secret",
    FORWARD_TO: "owner@example.com",
  };
}

async function call(env, path, { method = "GET", body, cookie } = {}) {
  const res = await worker.fetch(new Request("https://mail.outlooka.shop" + path, {
    method,
    headers: {
      "content-type": "application/json",
      ...(cookie ? { cookie } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  }), env);
  const setCookie = res.headers.get("set-cookie") || "";
  const session = (setCookie.match(/tm_session=([^;]*)/) || [])[1];
  let data = null;
  const text = await res.text();
  try { data = JSON.parse(text); } catch { /* html etc */ }
  return { status: res.status, data, text, cookie: session ? `tm_session=${session}` : cookie, headers: res.headers };
}

async function deliver(env, to, subject, bodyText) {
  const raw = `From: Sender <sender@example.com>\r\nTo: ${to}\r\nSubject: ${subject}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${bodyText}\r\n`;
  const pending = [];
  let forwarded = 0;
  await worker.email(
    { to, from: "sender@example.com", raw, forward: async () => { forwarded++; }, setReject() {} },
    env,
    { waitUntil: (p) => pending.push(p) }
  );
  await Promise.all(pending);
  return forwarded;
}

const env = makeEnv(makeDb());

// PWA assets + UI
{
  const m = await call(env, "/manifest.webmanifest");
  check("manifest standalone + icons", m.data.display === "standalone" && m.data.icons.length >= 2);
  const icon = await worker.fetch(new Request("https://mail.outlooka.shop/icon-192.png"), env);
  const bytes = new Uint8Array(await icon.arrayBuffer());
  check("icon-192 is PNG", icon.headers.get("content-type") === "image/png" && bytes[0] === 0x89 && bytes[1] === 0x50);
  const sw = await call(env, "/sw.js");
  check("service worker served", sw.text.includes("addEventListener"));
  const ui = await call(env, "/");
  check("UI has apple PWA meta + login fields",
    ui.text.includes("apple-mobile-web-app-capable") && ui.text.includes("loginUser") && ui.text.includes("manifest.webmanifest"));
}

// Auth required
{
  const r = await call(env, "/api/messages");
  check("unauthenticated API rejected", r.status === 401);
}

// Admin bootstrap
let adminCookie;
{
  const wrong = await call(env, "/api/login", { method: "POST", body: { username: "admin", password: "nope-nope" } });
  check("admin wrong password rejected", wrong.status === 401);
  const ok = await call(env, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  check("admin bootstrap login", ok.status === 200 && ok.data.user.role === "admin", JSON.stringify(ok.data));
  adminCookie = ok.cookie;
}

// Admin creates users; non-admin cannot
let aliceId, bobId;
{
  const a = await call(env, "/api/users", { method: "POST", cookie: adminCookie, body: { username: "alice", password: "alice-pass", quota: 2 } });
  check("admin creates alice", a.status === 201, JSON.stringify(a.data));
  aliceId = a.data.user.id;
  const b = await call(env, "/api/users", { method: "POST", cookie: adminCookie, body: { username: "bob", password: "bob-pass-1", quota: 50 } });
  check("admin creates bob", b.status === 201);
  bobId = b.data.user.id;
  const dup = await call(env, "/api/users", { method: "POST", cookie: adminCookie, body: { username: "alice", password: "whatever-123" } });
  check("duplicate username rejected", dup.status === 409);
}

// User logins + generation format + quota
let aliceCookie, bobCookie, aliceAddr, bobAddr;
{
  const wrong = await call(env, "/api/login", { method: "POST", body: { username: "alice", password: "wrong-pass" } });
  check("user wrong password rejected", wrong.status === 401);
  const a = await call(env, "/api/login", { method: "POST", body: { username: "alice", password: "alice-pass" } });
  check("alice login", a.status === 200 && a.data.user.role === "user");
  aliceCookie = a.cookie;
  const b = await call(env, "/api/login", { method: "POST", body: { username: "bob", password: "bob-pass-1" } });
  bobCookie = b.cookie;

  const gen = await call(env, "/api/addresses/generate", { method: "POST", cookie: aliceCookie, body: {} });
  aliceAddr = gen.data.address;
  check("generated address = american name + 4 digits",
    /^[a-z]+\d{4}@outlooka\.shop$/.test(aliceAddr || ""), aliceAddr);

  const custom = await call(env, "/api/addresses", { method: "POST", cookie: aliceCookie, body: { address: "alice-shop" } });
  check("custom address created", custom.data.address === "alice-shop@outlooka.shop");

  const overQuota = await call(env, "/api/addresses/generate", { method: "POST", cookie: aliceCookie, body: {} });
  check("quota enforced (2)", overQuota.status === 403, JSON.stringify(overQuota.data));

  const steal = await call(env, "/api/addresses", { method: "POST", cookie: bobCookie, body: { address: "alice-shop" } });
  check("cannot claim another user's address", steal.status === 409);

  const genB = await call(env, "/api/addresses/generate", { method: "POST", cookie: bobCookie, body: {} });
  bobAddr = genB.data.address;
  check("bob generated address", /^[a-z]+\d{4}@outlooka\.shop$/.test(bobAddr || ""), bobAddr);

  const forbidden = await call(env, "/api/users", { cookie: aliceCookie });
  check("user cannot list users", forbidden.status === 403);
}

// Incoming mail + privacy scoping
let bobMsgId;
{
  const fwd = await deliver(env, aliceAddr, "Your code", "Your verification code is 482913");
  check("user mail NOT forwarded to admin Gmail", fwd === 0);
  await deliver(env, bobAddr, "Bob secret", "hello bob, code 111222");
  await deliver(env, "unknown777@outlooka.shop", "Legacy", "mail to unknown address");

  const aliceMsgs = await call(env, "/api/messages", { cookie: aliceCookie });
  check("alice sees only her message",
    aliceMsgs.data.messages.length === 1 && aliceMsgs.data.messages[0].recipient === aliceAddr
    && aliceMsgs.data.messages[0].code === "482913",
    JSON.stringify(aliceMsgs.data.messages));

  const bobMsgs = await call(env, "/api/messages", { cookie: bobCookie });
  check("bob sees only his message", bobMsgs.data.messages.length === 1 && bobMsgs.data.messages[0].recipient === bobAddr);
  bobMsgId = bobMsgs.data.messages[0].id;

  const peek = await call(env, `/api/messages/${bobMsgId}`, { cookie: aliceCookie });
  check("alice cannot open bob's message", peek.status === 404);

  const aliceAddrs = await call(env, "/api/addresses", { cookie: aliceCookie });
  check("alice sees only her addresses",
    aliceAddrs.data.addresses.length === 2 && aliceAddrs.data.addresses.every((x) => x.owner_id === aliceId));

  const all = await call(env, "/api/messages", { cookie: adminCookie });
  check("admin sees all, grouped by owner incl unassigned",
    all.data.messages.length === 3
    && all.data.groups.alice === 1 && all.data.groups.bob === 1 && all.data.groups.unassigned === 1,
    JSON.stringify(all.data.groups));

  const unassigned = await call(env, "/api/messages?user_id=unassigned", { cookie: adminCookie });
  check("admin filter unassigned", unassigned.data.messages.length === 1
    && unassigned.data.messages[0].recipient === "unknown777@outlooka.shop");

  const search = await call(env, "/api/messages?q=482913", { cookie: aliceCookie });
  check("search works scoped", search.data.messages.length === 1);
}

// Retention: latest 10 per address
{
  for (let i = 0; i < 12; i++) await deliver(env, bobAddr, `bulk ${i}`, `message ${i}`);
  const bobMsgs = await call(env, `/api/messages?address=${encodeURIComponent(bobAddr)}`, { cookie: bobCookie });
  check("retention keeps latest 10", bobMsgs.data.messages.length === 10
    && bobMsgs.data.messages[0].subject === "bulk 11");
}

// Settings: forward toggle
{
  const off = await call(env, "/api/settings", { method: "PATCH", cookie: adminCookie, body: { forward_enabled: false } });
  check("admin disables forwarding", off.data.forward_enabled === false);
  const fwd = await deliver(env, aliceAddr, "No forward", "code 999888");
  check("no forward copy when disabled", fwd === 0);
  const userTry = await call(env, "/api/settings", { method: "PATCH", cookie: aliceCookie, body: { forward_enabled: true } });
  check("user cannot change settings", userTry.status === 403);
}

// Delete user keeps mail unassigned
{
  const del = await call(env, `/api/users/${bobId}`, { method: "DELETE", cookie: adminCookie });
  check("admin deletes bob", del.status === 200);
  const unassigned = await call(env, "/api/messages?user_id=unassigned", { cookie: adminCookie });
  check("bob mail kept as unassigned", unassigned.data.messages.length === 11,
    String(unassigned.data.messages.length));
  const login = await call(env, "/api/login", { method: "POST", body: { username: "bob", password: "bob-pass-1" } });
  check("deleted user cannot login", login.status === 401);
}

// Lockout after 5 failures
{
  for (let i = 0; i < 5; i++) {
    await call(env, "/api/login", { method: "POST", body: { username: "alice", password: "bad-pass-" + i } });
  }
  const locked = await call(env, "/api/login", { method: "POST", body: { username: "alice", password: "alice-pass" } });
  check("locked after 5 failed logins", locked.status === 429, JSON.stringify(locked.data));
}

// Legacy v1 database migration
{
  const legacyDb = makeDb(`
    CREATE TABLE addresses (address TEXT PRIMARY KEY, created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL);
    CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT NOT NULL,
      sender TEXT NOT NULL DEFAULT '', subject TEXT NOT NULL DEFAULT '', body_text TEXT NOT NULL DEFAULT '',
      body_html TEXT NOT NULL DEFAULT '', code TEXT NOT NULL DEFAULT '', received_at INTEGER NOT NULL);
    INSERT INTO addresses VALUES('old123@outlooka.shop', 1, 1);
    INSERT INTO messages(recipient, sender, subject, body_text, code, received_at)
      VALUES('old123@outlooka.shop', 'x@example.com', 'old mail', 'hi', '123456', 2);
  `);
  const legacyEnv = makeEnv(legacyDb);
  const login = await call(legacyEnv, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  check("legacy DB: admin bootstrap after migration", login.status === 200);
  const msgs = await call(legacyEnv, "/api/messages", { cookie: login.cookie });
  check("legacy mail visible to admin as unassigned",
    msgs.data.messages.length === 1 && msgs.data.groups.unassigned === 1);
}


// v2.1: code extraction, clean preview, backfill, translation
{
  const env3 = makeEnv(makeDb());
  const adm = await call(env3, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  const carol = await call(env3, "/api/users", { method: "POST", cookie: adm.cookie, body: { username: "carol", password: "carol-pass" } });
  const dave = await call(env3, "/api/users", { method: "POST", cookie: adm.cookie, body: { username: "dave", password: "dave-pass-1" } });
  const carolLogin = await call(env3, "/api/login", { method: "POST", body: { username: "carol", password: "carol-pass" } });
  const daveLogin = await call(env3, "/api/login", { method: "POST", body: { username: "dave", password: "dave-pass-1" } });
  const gen = await call(env3, "/api/addresses/generate", { method: "POST", cookie: carolLogin.cookie, body: {} });
  const carolAddr = gen.data.address;
  const carolId = carol.data.user.id;

  // Uber-style: 4-digit code in subject, entity-garbled body
  await deliver(env3, carolAddr, "Do not share: 5376",
    "&#847; &shy;Your Uber code is 5376. Do not share it with anyone.&nbsp;&#847;");
  // 4-digit code in body only
  await deliver(env3, carolAddr, "Login", "Use this one-time password: 2468 to continue");
  // Amounts/years must not become codes
  await deliver(env3, carolAddr, "Receipt 2026", "Total $123456 paid in 2026. Thank you.");

  const msgs = await call(env3, "/api/messages", { cookie: carolLogin.cookie });
  const uber = msgs.data.messages.find((m) => m.subject.includes("Do not share"));
  check("Uber subject code extracted = 5376", uber && uber.code === "5376", JSON.stringify(uber));
  check("preview stripped of HTML entities",
    uber && !uber.preview.includes("&#") && !uber.preview.includes("&shy;") && uber.preview.includes("Your Uber code"),
    uber && uber.preview);
  const bodyCode = msgs.data.messages.find((m) => m.subject === "Login");
  check("4-digit body code extracted", bodyCode && bodyCode.code === "2468", JSON.stringify(bodyCode));
  const receipt = msgs.data.messages.find((m) => m.subject.startsWith("Receipt"));
  check("amount/year not extracted as code", receipt && receipt.code === "", JSON.stringify(receipt));

  // Backfill on read: legacy row stored with empty code
  env3.DB._raw.prepare(
    `INSERT INTO messages(recipient, sender, subject, body_text, body_html, code, received_at, owner_id)
     VALUES(?, 'Uber <admin@uber.com>', 'Do not share: 9876', 'code inside', '', '', ?, ?)`
  ).run(carolAddr, Date.now() + 1000, carolId);
  const after = await call(env3, "/api/messages", { cookie: carolLogin.cookie });
  const backfilled = after.data.messages.find((m) => m.subject.includes("9876"));
  check("backfill on read shows code", backfilled && backfilled.code === "9876", JSON.stringify(backfilled));
  const persisted = env3.DB._raw.prepare("SELECT code FROM messages WHERE subject LIKE '%9876%'").get();
  check("backfilled code persisted", persisted && persisted.code === "9876");

  // Translation with mocked fetch (no real MyMemory call)
  const realFetch = globalThis.fetch;
  let fetchCalls = 0;
  globalThis.fetch = async (url) => {
    fetchCalls++;
    check("translate calls MyMemory en|ar", String(url).includes("api.mymemory.translated.net") && String(url).includes("langpair=en|ar"));
    return new Response(JSON.stringify({
      responseData: { translatedText: "ترجمة تجريبية للرسالة" }, responseStatus: "200",
    }), { headers: { "content-type": "application/json" } });
  };
  try {
    const tr = await call(env3, `/api/messages/${uber.id}/translate`, { method: "POST", cookie: carolLogin.cookie, body: {} });
    check("translate returns Arabic text", tr.status === 200 && tr.data.translated_text.includes("ترجمة تجريبية") && tr.data.cached === false,
      JSON.stringify(tr.data));
    const callsAfterFirst = fetchCalls;
    const tr2 = await call(env3, `/api/messages/${uber.id}/translate`, { method: "POST", cookie: carolLogin.cookie, body: {} });
    check("translate served from cache", tr2.data.cached === true && fetchCalls === callsAfterFirst);
    const peek = await call(env3, `/api/messages/${uber.id}/translate`, { method: "POST", cookie: daveLogin.cookie, body: {} });
    check("user cannot translate another user's message", peek.status === 404);
    const admTr = await call(env3, `/api/messages/${uber.id}/translate`, { method: "POST", cookie: adm.cookie, body: {} });
    check("admin can translate any message (cached)", admTr.status === 200 && admTr.data.cached === true);
    // Failure is graceful Arabic error
    globalThis.fetch = async () => { throw new Error("network down"); };
    const fail = await call(env3, `/api/messages/${bodyCode.id}/translate`, { method: "POST", cookie: carolLogin.cookie, body: {} });
    check("translate failure -> Arabic 502", fail.status === 502 && /الترجمة/.test(fail.data.error || ""), JSON.stringify(fail.data));
  } finally {
    globalThis.fetch = realFetch;
  }

  // UI: code chip copy outside message, quick generate, translate, 5s poll
  const ui = await call(env3, "/");
  check("UI has code chip + copy + quick generate + translate + 5s refresh",
    ui.text.includes("نسخ الكود") && ui.text.includes("copyCode") && ui.text.includes("stopPropagation")
    && ui.text.includes("topAddr") && ui.text.includes("generateAddr")
    && ui.text.includes("ترجمة للعربي") && ui.text.includes("visibilitychange") && ui.text.includes(",5000)"));

  // Theming: 5 colors x dark/light, persisted, pre-paint restore
  const themes = ["green", "blue", "purple", "amber", "rose"];
  check("UI has 5 theme swatches + dark/light toggle",
    themes.every(t => ui.text.includes(`data-theme-pick="${t}"`))
    && ui.text.includes("toggleMode") && ui.text.includes("setTheme")
    && ui.text.includes("الوضع الليلي") && ui.text.includes("الوضع النهاري"));
  check("all 10 theme/mode CSS palettes present",
    themes.every(t => ui.text.includes(`html[data-theme="${t}"][data-mode="dark"]`)
      && ui.text.includes(`html[data-theme="${t}"][data-mode="light"]`)));
  check("theme persisted in localStorage + prefers-color-scheme + pre-paint",
    ui.text.includes('localStorage.getItem("rdb-theme")') && ui.text.includes('localStorage.getItem("rdb-mode")')
    && ui.text.includes('localStorage.setItem("rdb-theme"') && ui.text.includes('localStorage.setItem("rdb-mode"')
    && ui.text.includes("prefers-color-scheme")
    && ui.text.indexOf("<style>") < ui.text.indexOf("html[data-theme=")
    && ui.text.indexOf("rdb-theme") < ui.text.indexOf("</head>"));
  check("theme-color meta updates with mode", ui.text.includes("themeColorMeta") && ui.text.includes("THEME_BG"));
  check("RDB branding kept", ui.text.includes("<title>RDB Mail</title>") && ui.text.includes("⚡ RDB"));

  // Inline JS must parse (regression: blank page from copy-code quoting bug)
  const scripts = [...ui.text.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
  let inlineOk = scripts.length >= 2;
  for (const code of scripts) { try { new Function(code); } catch (e) { inlineOk = false; console.log("inline JS error:", e.message); } }
  check("inline page JS parses without syntax errors", inlineOk, `scripts=${scripts.length}`);
}

// Numbers feature: parsers, generate/block, saved CRUD, privacy, refresh
{
  const fx = (n) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), "utf8");
  const countries = parseCountries(fx("countries.html"));
  check("parse countries fixture", countries.length === 4 && countries[0].slug === "US"
    && countries[0].name === "United States" && countries[0].count === 120, JSON.stringify(countries));
  const browse = parseCountryNumbers(fx("country-us.html"), "US");
  check("parse country numbers fixture", browse.length === 3 && browse[0].number === "12543207595"
    && browse[0].message_count === 320 && browse[0].last_message_at_text === "1 weeks ago", JSON.stringify(browse));
  const sms = parseNumberMessages(fx("number-us.html"));
  check("parse number messages fixture", sms.length === 4 && sms[0].sender.includes("18332980382")
    && sms[0].time === "1 weeks ago", JSON.stringify(sms));
  check("sms codes 6/6/4/8 digits", sms[0].code === "671612" && sms[1].code === "113951"
    && sms[2].code === "0780" && sms[3].code === "12345678", JSON.stringify(sms.map((m) => m.code)));
  check("404 fixture detected", isNumberNotFound(fx("number-404.html"), 404) === true
    && isNumberNotFound(fx("number-us.html"), 200) === false);
  check("extractSmsCode 4/6/8", extractSmsCode("code 1234") === "1234"
    && extractSmsCode("OTP: 123456") === "123456"
    && extractSmsCode("verification code 12345678") === "12345678");

  const envN = makeEnv(makeDb());
  const adm = await call(envN, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  await call(envN, "/api/users", { method: "POST", cookie: adm.cookie, body: { username: "nina", password: "nina-pass-1" } });
  await call(envN, "/api/users", { method: "POST", cookie: adm.cookie, body: { username: "omar", password: "omar-pass-1" } });
  const nina = await call(envN, "/api/login", { method: "POST", body: { username: "nina", password: "nina-pass-1" } });
  const omar = await call(envN, "/api/login", { method: "POST", body: { username: "omar", password: "omar-pass-1" } });

  const realFetch = globalThis.fetch;
  let smsMode = "normal";
  let siteHits = 0;
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u.includes("api.mymemory")) {
      return new Response(JSON.stringify({ responseData: { translatedText: "ترجمة الرسالة" }, responseStatus: "200" }),
        { headers: { "content-type": "application/json" } });
    }
    siteHits++;
    if (smsMode === "blocked") {
      return new Response("<title>Attention Required! | Cloudflare</title>", { status: 403 });
    }
    if (u.endsWith("/Countries/")) return new Response(fx("countries.html"));
    if (u.includes("/US-Phone-Number/Page/")) return new Response(fx("country-us.html"));
    if (u.endsWith("/US-Phone-Number/")) return new Response(fx("country-us.html"));
    const m = u.match(/\/US-Phone-Number\/(\d+)(?:_\d+\.html)?$/);
    if (m) {
      const last3 = Number(m[1].slice(-3));
      if (m[1] === "12543207595") {
        const html = smsMode === "newmsg"
          ? fx("number-us.html").replace("671612", "999111")
          : fx("number-us.html");
        return new Response(html);
      }
      // Even suffixes valid, odd suffixes 404 (deterministic generate test)
      if (last3 % 2 === 0) {
        return new Response(`<title>+${m[1]} Receive SMS Online</title><table>
          <tr><th>From</th><th>Message</th></tr>
          <tr><td>Uber <span>1 hours ago</span></td><td>Your code is 445566</td></tr></table>`);
      }
      return new Response(fx("number-404.html"), { status: 404 });
    }
    return new Response("not found", { status: 404 });
  };
  try {
    const unauth = await call(envN, "/api/numbers/countries?source=receive");
    check("numbers API requires auth", unauth.status === 401);
    const c1 = await call(envN, "/api/numbers/countries?source=receive", { cookie: nina.cookie });
    check("countries endpoint + parse", c1.status === 200 && c1.data.countries.length === 4);
    const hitsAfterCountries = siteHits;
    const c2 = await call(envN, "/api/numbers/countries?source=receive", { cookie: nina.cookie });
    check("countries cached (no second site hit)", c2.data.cached === true && siteHits === hitsAfterCountries);
    const br = await call(envN, "/api/numbers/browse?slug=US&page=1&source=receive", { cookie: nina.cookie });
    check("browse endpoint", br.status === 200 && br.data.numbers.length === 3);
    const msgs = await call(envN, "/api/numbers/messages?slug=US&number=12543207595", { cookie: nina.cookie });
    check("messages endpoint with codes", msgs.status === 200 && msgs.data.messages.length === 4
      && msgs.data.messages[2].code === "0780");
    const missing = await call(envN, "/api/numbers/messages?slug=US&number=12543207593", { cookie: nina.cookie });
    check("invalid number -> Arabic 404", missing.status === 404 && /مش موجود/.test(missing.data.error || ""));

    const gen = await call(envN, "/api/numbers/generate", {
      method: "POST", cookie: nina.cookie,
      body: { base: "12543207595", slug: "US", count: 5 },
    });
    check("generate returns valid candidates only", gen.status === 200 && gen.data.candidates.length === 5
      && gen.data.candidates.every((c) => Number(c.number.slice(-3)) % 2 === 0
        && c.number.startsWith("12543207") && c.latest_code === "445566"),
      JSON.stringify(gen.data));
    const blockedList = await call(envN, "/api/numbers/saved?status=blocked", { cookie: nina.cookie });
    check("generate auto-blocks invalid numbers", blockedList.data.numbers.length === gen.data.blocked
      && blockedList.data.numbers.every((n) => n.block_reason === "غير موجود"),
      JSON.stringify(blockedList.data.numbers));
    const gen2 = await call(envN, "/api/numbers/generate", {
      method: "POST", cookie: nina.cookie,
      body: { base: "12543207595", slug: "US", count: 3 },
    });
    const blockedNums = new Set(blockedList.data.numbers.map((n) => n.number));
    check("generate skips already blocked", gen2.data.candidates.every((c) => !blockedNums.has(c.number)));

    // Saved CRUD + label + used/blocked + privacy
    const save = await call(envN, "/api/numbers/saved", {
      method: "POST", cookie: nina.cookie,
      body: { number: "12543207595", slug: "US", country_name: "United States", label: "أوبر 1", status: "saved" },
    });
    check("save number with label", save.status === 201 && save.data.number.label === "أوبر 1");
    const savedId = save.data.number.id;
    const omarList = await call(envN, "/api/numbers/saved", { cookie: omar.cookie });
    check("user cannot see another user's numbers", omarList.data.numbers.length === 0);
    const omarPatch = await call(envN, `/api/numbers/saved/${savedId}`, {
      method: "PATCH", cookie: omar.cookie, body: { status: "blocked" },
    });
    check("user cannot patch another user's number", omarPatch.status === 404);
    const admList = await call(envN, "/api/numbers/saved", { cookie: adm.cookie });
    check("admin sees all numbers classified", admList.data.numbers.some((n) => n.id === savedId && n.owner_username === "nina"));
    const used = await call(envN, `/api/numbers/saved/${savedId}`, {
      method: "PATCH", cookie: nina.cookie, body: { status: "used", label: "أوبر الرئيسي" },
    });
    check("patch status+label", used.status === 200);

    // Refresh: baseline then new message detection
    const r1 = await call(envN, "/api/numbers/refresh", { method: "POST", cookie: nina.cookie, body: {} });
    const mine1 = r1.data.numbers.find((n) => n.id === savedId);
    check("refresh baseline, latest code stored", mine1 && mine1.has_new === false && mine1.latest_code === "671612",
      JSON.stringify(r1.data));
    // Expire the 30s message cache, then simulate a newer message
    envN.DB._raw.prepare("UPDATE number_checks SET fetched_at=0 WHERE cache_key LIKE 'messages:%'").run();
    smsMode = "newmsg";
    const r2 = await call(envN, "/api/numbers/refresh", { method: "POST", cookie: nina.cookie, body: {} });
    const mine2 = r2.data.numbers.find((n) => n.id === savedId);
    check("refresh detects new message + code", mine2 && mine2.has_new === true && mine2.latest_code === "999111",
      JSON.stringify(r2.data));
    smsMode = "normal";

    const tr = await call(envN, "/api/numbers/translate", {
      method: "POST", cookie: nina.cookie, body: { text: "Your verification code is 0780" },
    });
    check("numbers translate endpoint", tr.status === 200 && tr.data.translated_text.includes("ترجمة"));

    smsMode = "blocked";
    envN.DB._raw.prepare("DELETE FROM number_checks WHERE cache_key='countries'").run();
    const blockedSite = await call(envN, "/api/numbers/countries?source=receive", { cookie: nina.cookie });
    check("site block -> clear Arabic error, no crash", blockedSite.status === 502
      && /حاجب/.test(blockedSite.data.error || ""), JSON.stringify(blockedSite.data));
    smsMode = "normal";

    const del = await call(envN, `/api/numbers/saved/${savedId}`, { method: "DELETE", cookie: nina.cookie });
    check("delete saved number", del.status === 200);
  } finally {
    globalThis.fetch = realFetch;
  }

  const ui = await call(envN, "/");
  check("UI has Numbers section tabs + sound + translate",
    ui.text.includes("أرقام") && ui.text.includes("numtab-browse") && ui.text.includes("numtab-generate")
    && ui.text.includes("المحفوظة") && ui.text.includes("المحظورة") && ui.text.includes("AudioContext")
    && ui.text.includes("رسالة جديدة") && ui.text.includes("/api/numbers/refresh"));
  const scripts = [...ui.text.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
  let inlineOk = scripts.length >= 2;
  for (const code of scripts) { try { new Function(code); } catch (e) { inlineOk = false; console.log("inline JS error:", e.message); } }
  check("inline JS still parses with Numbers UI", inlineOk);
}


// ===== Redesign + audit fixes =====
{
  const envR = makeEnv(makeDb());
  const adm = await call(envR, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  const admCookie = adm.cookie;
  await call(envR, "/api/users", { method: "POST", cookie: admCookie, body: { username: "sara", password: "sara-pass-1" } });
  await call(envR, "/api/users", { method: "POST", cookie: admCookie, body: { username: "omar", password: "omar-pass-1" } });
  const sara = await call(envR, "/api/login", { method: "POST", body: { username: "sara", password: "sara-pass-1" } });
  const omar = await call(envR, "/api/login", { method: "POST", body: { username: "omar", password: "omar-pass-1" } });

  // UI redesign hooks: sheet in place, no scroll jumps, bottom nav, topbar
  const ui = await call(envR, "/");
  check("UI: bottom-sheet + no scrollIntoView + bottom nav + topbar",
    ui.text.includes("sheetOverlay") && ui.text.includes("closeSheet")
    && !ui.text.includes("scrollIntoView")
    && ui.text.includes("topAddr") && ui.text.includes("latestCodeCard")
    && ui.text.includes('data-filter="code"') && ui.text.includes("startWaiting")
    && ui.text.includes("labelAddr") && ui.text.includes("toggleMailSound")
    && ui.text.includes("env(safe-area-inset-bottom)"));
  check("UI: logout reachable on mobile (settings account card + topbar account btn)",
    ui.text.includes('id="settingsWhoami"') && ui.text.includes("logoutBtn")
    && ui.text.includes('id="acctBtn"')
    && (ui.text.match(/onclick="doLogout\(\)"/g) || []).length >= 2);
  check("UI: security headers", (ui.headers.get("x-frame-options") || "") === "DENY"
    && (ui.headers.get("content-security-policy") || "").includes("frame-ancestors 'none'"));
  const manifest = await call(envR, "/manifest.webmanifest");
  check("PWA manifest shortcuts", Array.isArray(manifest.data.shortcuts) && manifest.data.shortcuts.length === 3);
  const sw = await call(envR, "/sw.js");
  check("SW v5 + push handler ready", sw.text.includes("rdb-mail-v5") && sw.text.includes('"push"'));

  // CSRF origin guard
  const csrf = await worker.fetch(new Request("https://mail.outlooka.shop/api/addresses/generate", {
    method: "POST",
    headers: { "content-type": "application/json", cookie: sara.cookie, origin: "https://evil.example" },
    body: "{}",
  }), envR);
  check("cross-origin POST rejected", csrf.status === 403);

  // malformed inputs don't 500
  const badCookie = await call(envR, "/api/me", { cookie: "tm_session=%E0%A4%A" });
  check("malformed cookie -> 401 not 500", badCookie.status === 401);
  const nullBody = await worker.fetch(new Request("https://mail.outlooka.shop/api/login", {
    method: "POST", headers: { "content-type": "application/json" }, body: "null",
  }), envR);
  check("null JSON body handled", nullBody.status === 400 || nullBody.status === 401);

  // address label: owner sets, other user cannot, label shows in list
  const gen = await call(envR, "/api/addresses/generate", { method: "POST", cookie: sara.cookie, body: {} });
  const saraAddr = gen.data.address;
  const lab = await call(envR, "/api/addresses/" + encodeURIComponent(saraAddr),
    { method: "PATCH", cookie: sara.cookie, body: { label: "أوبر" } });
  check("owner labels address", lab.status === 200 && lab.data.label === "أوبر");
  const labSteal = await call(envR, "/api/addresses/" + encodeURIComponent(saraAddr),
    { method: "PATCH", cookie: omar.cookie, body: { label: "hack" } });
  check("other user cannot label address", labSteal.status === 404);
  const addrList = await call(envR, "/api/addresses", { cookie: sara.cookie });
  check("label in address list", addrList.data.addresses.some((a) => a.address === saraAddr && a.label === "أوبر"));

  // forwarding: user mail no, admin mail yes, unassigned yes
  const fwdUser = await deliver(envR, saraAddr, "code", "verification code 555111");
  check("sara mail not forwarded", fwdUser === 0);
  const admGen = await call(envR, "/api/addresses/generate", { method: "POST", cookie: admCookie, body: {} });
  const fwdAdmin = await deliver(envR, admGen.data.address, "code", "verification code 555222");
  check("admin mail forwarded", fwdAdmin === 1);
  const fwdUn = await deliver(envR, "nobody999@outlooka.shop", "hi", "hello");
  check("unassigned mail forwarded", fwdUn === 1);

  // message detail has no body_html; label attached
  const saraMsgs = await call(envR, "/api/messages", { cookie: sara.cookie });
  const detail = await call(envR, "/api/messages/" + saraMsgs.data.messages[0].id, { cookie: sara.cookie });
  check("detail omits body_html, carries label",
    detail.data.message.body_html === undefined && detail.data.message.recipient_label === "أوبر");

  // code extraction: body OTP beats order number in subject; barcode ignored
  await deliver(envR, saraAddr, "Order 123456 confirmed", "Your verification code is 482913");
  await deliver(envR, saraAddr, "receipt", "barcode: 987654 thanks");
  const after = await call(envR, "/api/messages", { cookie: sara.cookie });
  const orderMsg = after.data.messages.find((m) => m.subject.includes("Order"));
  const barcodeMsg = after.data.messages.find((m) => m.subject === "receipt");
  check("body OTP beats subject order number", orderMsg.code === "482913", orderMsg.code);
  check("barcode not treated as code", !barcodeMsg.code, barcodeMsg.code);

  // claim unassigned address wipes old mail; reserved names blocked
  await deliver(envR, "shop777@outlooka.shop", "old secret", "verification code 111999");
  const claim = await call(envR, "/api/addresses", { method: "POST", cookie: omar.cookie, body: { address: "shop777" } });
  check("claim unassigned address", claim.status === 200, JSON.stringify(claim.data));
  const omarMsgs = await call(envR, "/api/messages", { cookie: omar.cookie });
  check("claimed address old mail wiped", omarMsgs.data.messages.length === 0);
  const reserved = await call(envR, "/api/addresses", { method: "POST", cookie: omar.cookie, body: { address: "postmaster" } });
  check("reserved name blocked", reserved.status === 400);

  // session invalidation on password change and admin reset
  const sara2 = await call(envR, "/api/login", { method: "POST", body: { username: "sara", password: "sara-pass-1" } });
  await call(envR, "/api/change-password", { method: "POST", cookie: sara.cookie,
    body: { current_password: "sara-pass-1", new_password: "sara-pass-2" } });
  const stale = await call(envR, "/api/me", { cookie: sara2.cookie });
  check("old session killed after password change", stale.status === 401);
  const sara3 = await call(envR, "/api/login", { method: "POST", body: { username: "sara", password: "sara-pass-2" } });
  const users = await call(envR, "/api/users", { cookie: admCookie });
  const saraId = users.data.users.find((u) => u.username === "sara").id;
  const omarId = users.data.users.find((u) => u.username === "omar").id;
  await call(envR, "/api/users/" + saraId + "/reset-password",
    { method: "POST", cookie: admCookie, body: { password: "sara-pass-3" } });
  const stale2 = await call(envR, "/api/me", { cookie: sara3.cookie });
  check("old session killed after admin reset", stale2.status === 401);

  // delete user removes saved numbers
  await call(envR, "/api/numbers/saved", { method: "POST", cookie: omar.cookie,
    body: { number: "12543207595", slug: "US", name: "United States" } });
  await call(envR, "/api/users/" + omarId, { method: "DELETE", cookie: admCookie });
  const orphans = envR.DB._raw.prepare("SELECT COUNT(*) AS c FROM saved_numbers WHERE owner_id=?").get(omarId);
  check("deleted user saved numbers removed", orphans.c === 0);
}

// MIME: attachment text part is not the body
{
  const envM = makeEnv(makeDb());
  const adm = await call(envM, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  const gen = await call(envM, "/api/addresses/generate", { method: "POST", cookie: adm.cookie, body: {} });
  const raw = [
    "From: a@example.com", "To: " + gen.data.address, "Subject: mixed",
    'Content-Type: multipart/mixed; boundary="BB"', "",
    "--BB", "Content-Type: text/plain", 'Content-Disposition: attachment; filename="x.txt"', "",
    "attachment code 999999",
    "--BB", "Content-Type: text/plain; charset=utf-8", "",
    "Your verification code is 123123",
    "--BB--", "",
  ].join("\r\n");
  const pending = [];
  await worker.email({ to: gen.data.address, from: "a@example.com", raw, forward: async () => {}, setReject() {} },
    envM, { waitUntil: (p) => pending.push(p) });
  await Promise.all(pending);
  const msgs = await call(envM, "/api/messages", { cookie: adm.cookie });
  check("attachment text not used as body", msgs.data.messages[0].code === "123123",
    JSON.stringify(msgs.data.messages[0]));
}

// Numbers: admin opening invalid number doesn't block other user's copy
{
  const envX = makeEnv(makeDb());
  const adm = await call(envX, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  await call(envX, "/api/users", { method: "POST", cookie: adm.cookie, body: { username: "laila", password: "laila-pass" } });
  const laila = await call(envX, "/api/login", { method: "POST", body: { username: "laila", password: "laila-pass" } });
  await call(envX, "/api/numbers/saved", { method: "POST", cookie: laila.cookie,
    body: { number: "12540000000", slug: "US", name: "United States" } });
  const realFetch2 = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (/receive-sms\.cc|tempsmsonline\.com|asms\.ai|receive-sms\.app|freephonenum\.com/.test(String(url))) {
      return new Response("<html><body>Error 404 (Not Found)!!!</body></html>",
        { status: 404, headers: { "content-type": "text/html" } });
    }
    return realFetch2(url);
  };
  try {
    const opened = await call(envX, "/api/numbers/messages?slug=US&number=12540000000", { cookie: adm.cookie });
    check("admin sees invalid number result", opened.status === 404);
    const saved = await call(envX, "/api/numbers/saved", { cookie: laila.cookie });
    check("other user copy NOT blocked by admin", saved.data.numbers[0].status === "saved",
      JSON.stringify(saved.data.numbers));
  } finally { globalThis.fetch = realFetch2; }
}



// Web Push + password minimum + load-more
{
  const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
  const unb64u = (str) => new Uint8Array(Buffer.from(str, "base64url"));
  const concat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let off = 0; for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  };
  const hmacB = async (key, data) => {
    const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
  };
  async function decryptPush(clientPriv, uaPublic, authSecret, body) {
    const salt = body.slice(0, 16);
    const idlen = body[20];
    const asPublic = body.slice(21, 21 + idlen);
    const cipher = body.slice(21 + idlen);
    const asKey = await crypto.subtle.importKey("raw", asPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: asKey }, clientPriv, 256));
    const prkKey = await hmacB(authSecret, shared);
    const info = concat(new TextEncoder().encode("WebPush: info"), new Uint8Array([0]), uaPublic, asPublic);
    const ikm = (await hmacB(prkKey, concat(info, new Uint8Array([1])))).slice(0, 32);
    const prk = await hmacB(salt, ikm);
    const expand = async (label, len) => {
      const t = await hmacB(prk, concat(new TextEncoder().encode(label), new Uint8Array([0, 1])));
      return t.slice(0, len);
    };
    const cek = await expand("Content-Encoding: aes128gcm", 16);
    const nonce = await expand("Content-Encoding: nonce", 12);
    const aes = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["decrypt"]);
    const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, aes, cipher));
    return new TextDecoder().decode(plain.slice(0, -1)); // strip padding delimiter
  }

  const envP = makeEnv(makeDb());
  const vapid = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const vapidPub = new Uint8Array(await crypto.subtle.exportKey("raw", vapid.publicKey));
  const vapidJwk = await crypto.subtle.exportKey("jwk", vapid.privateKey);
  envP.VAPID_PUBLIC_KEY = b64u(vapidPub);
  envP.VAPID_PRIVATE_KEY = vapidJwk.d;
  envP.VAPID_SUBJECT = "mailto:test@example.com";

  const adm = await call(envP, "/api/login", { method: "POST", body: { username: "admin", password: "test-admin-pass" } });
  const shortPw = await call(envP, "/api/users", { method: "POST", cookie: adm.cookie, body: { username: "shorty", password: "short123" } });
  check("password under 10 rejected on create", shortPw.status === 400);
  await call(envP, "/api/users", { method: "POST", cookie: adm.cookie, body: { username: "pushuser", password: "push-pass-123" } });
  await call(envP, "/api/users", { method: "POST", cookie: adm.cookie, body: { username: "otheruser", password: "other-pass-123" } });
  const pu = await call(envP, "/api/login", { method: "POST", body: { username: "pushuser", password: "push-pass-123" } });
  const ou = await call(envP, "/api/login", { method: "POST", body: { username: "otheruser", password: "other-pass-123" } });
  const gen = await call(envP, "/api/addresses/generate", { method: "POST", cookie: pu.cookie, body: {} });
  const puAddr = gen.data.address;

  const cfg = await call(envP, "/api/push/config", { cookie: pu.cookie });
  check("push config enabled + public key", cfg.data.enabled === true && cfg.data.public_key === envP.VAPID_PUBLIC_KEY);

  const client = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const uaPublic = new Uint8Array(await crypto.subtle.exportKey("raw", client.publicKey));
  const authSecret = crypto.getRandomValues(new Uint8Array(16));
  const subBody = {
    endpoint: "https://push.example.com/sub-pushuser",
    keys: { p256dh: b64u(uaPublic), auth: b64u(authSecret) },
    show_code: false,
  };
  const badSub = await call(envP, "/api/push/subscribe", { method: "POST", cookie: pu.cookie, body: { endpoint: "http://x", keys: {} } });
  check("invalid push subscription rejected", badSub.status === 400);
  const sub = await call(envP, "/api/push/subscribe", { method: "POST", cookie: pu.cookie, body: subBody });
  check("push subscribe ok, code hidden by default", sub.status === 200 && sub.data.show_code === false);

  const client2 = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  await call(envP, "/api/push/subscribe", { method: "POST", cookie: ou.cookie, body: {
    endpoint: "https://push.example.com/sub-other",
    keys: {
      p256dh: b64u(new Uint8Array(await crypto.subtle.exportKey("raw", client2.publicKey))),
      auth: b64u(crypto.getRandomValues(new Uint8Array(16))),
    },
  } });

  // Other user cannot delete pushuser's subscription.
  await call(envP, "/api/push/unsubscribe", { method: "POST", cookie: ou.cookie, body: { endpoint: subBody.endpoint } });
  const stillThere = envP.DB._raw.prepare("SELECT COUNT(*) AS c FROM push_subscriptions WHERE endpoint=?").get(subBody.endpoint);
  check("cannot unsubscribe another user's device", stillThere.c === 1);

  const realFetchP = globalThis.fetch;
  let pushHits = [];
  let pushStatus = 201;
  globalThis.fetch = async (url, opts) => {
    if (String(url).startsWith("https://push.example.com/")) {
      pushHits.push({ url: String(url), opts });
      return new Response(null, { status: pushStatus });
    }
    return realFetchP(url, opts);
  };
  try {
    await deliver(envP, puAddr, "Your code", "Your verification code is 135790.");
    check("push sent to owner device only", pushHits.length === 1 && pushHits[0].url === subBody.endpoint,
      JSON.stringify(pushHits.map((h) => h.url)));
    const auth = pushHits[0].opts.headers.authorization || "";
    check("push has VAPID authorization", auth.startsWith("vapid t=") && auth.includes("k=" + envP.VAPID_PUBLIC_KEY));
    check("push aes128gcm encoding", pushHits[0].opts.headers["content-encoding"] === "aes128gcm");
    const payload1 = JSON.parse(await decryptPush(client.privateKey, uaPublic, authSecret, new Uint8Array(pushHits[0].opts.body)));
    check("push payload has sender+recipient, no code by default",
      payload1.body.includes(puAddr) && !payload1.body.includes("135790") && /msg=\d+/.test(payload1.url),
      JSON.stringify(payload1));

    await call(envP, "/api/push/subscribe", { method: "PATCH", cookie: pu.cookie, body: { endpoint: subBody.endpoint, show_code: true } });
    pushHits = [];
    await deliver(envP, puAddr, "Your code", "Your verification code is 246802.");
    const payload2 = JSON.parse(await decryptPush(client.privateKey, uaPublic, authSecret, new Uint8Array(pushHits[0].opts.body)));
    check("push payload shows code when enabled", payload2.body.includes("246802"), JSON.stringify(payload2));

    // Dead subscription (410) is cleaned up.
    pushStatus = 410;
    pushHits = [];
    await deliver(envP, puAddr, "Your code", "Your verification code is 112233.");
    const gone = envP.DB._raw.prepare("SELECT COUNT(*) AS c FROM push_subscriptions WHERE endpoint=?").get(subBody.endpoint);
    check("410 subscription deleted", pushHits.length === 1 && gone.c === 0);
    pushStatus = 201;
    pushHits = [];
    await deliver(envP, puAddr, "Your code", "Your verification code is 445566.");
    check("no push after cleanup, mail still stored", pushHits.length === 0);
    const inbox = await call(envP, "/api/messages?limit=2", { cookie: pu.cookie });
    check("load more: limit + has_more", inbox.data.messages.length === 2 && inbox.data.has_more === true);
    const inboxAll = await call(envP, "/api/messages?limit=500", { cookie: pu.cookie });
    check("load more: all + no has_more", inboxAll.data.messages.length >= 4 && inboxAll.data.has_more === false);
  } finally { globalThis.fetch = realFetchP; }

  const uiP = await call(envP, "/");
  check("security headers present", (uiP.headers.get("permissions-policy") || "").includes("camera=()")
    && uiP.headers.get("cross-origin-opener-policy") === "same-origin");
  check("UI has push settings + glass 3D css", uiP.text.includes("إشعارات الرسائل الجديدة")
    && uiP.text.includes("backdrop-filter:blur(24px)") && uiP.text.includes("تحميل المزيد"));
}


// Self-generated VAPID keys (no env secrets): generated once, stored in
// worker_secrets, reused, private key never exposed.
{
  const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
  const envV = makeEnv(makeDb()); // deliberately no VAPID_* env secrets
  // Forge the admin session directly: the suite already used its login
  // rate-limit budget in earlier blocks.
  await call(envV, "/api/me"); // triggers DB setup + admin bootstrap
  const adminRow = envV.DB._raw.prepare("SELECT id FROM users WHERE username='admin'").get();
  const payload = `${adminRow.id}.${Date.now() + 86400_000}.0`;
  const sigKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(envV.SESSION_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sessionSig = b64u(new Uint8Array(await crypto.subtle.sign("HMAC", sigKey, new TextEncoder().encode(payload))));
  const adm = { cookie: `tm_session=${payload}.${sessionSig}` };

  // Parallel first-use calls must all land on one stored pair.
  const cfgs = await Promise.all(Array.from({ length: 5 },
    () => call(envV, "/api/push/config", { cookie: adm.cookie })));
  const pubs = new Set(cfgs.map((c) => c.data.public_key));
  check("vapid self-generated: config enabled without env secrets",
    cfgs.every((c) => c.data.enabled === true) && pubs.size === 1 && [...pubs][0].length > 80,
    JSON.stringify(cfgs.map((c) => c.data)));
  const pub = [...pubs][0];
  const rows = envV.DB._raw.prepare("SELECT value FROM worker_secrets WHERE key='vapid_keys'").all();
  check("vapid stored exactly once in worker_secrets", rows.length === 1);
  const stored = JSON.parse(rows[0].value);
  check("stored public key matches config", stored.publicKey === pub);
  check("private key not in config response",
    cfgs.every((c) => !c.text.includes(stored.privateKey) && !("private_key" in c.data)));

  // Reused on later calls (not regenerated).
  const again = await call(envV, "/api/push/config", { cookie: adm.cookie });
  check("vapid keys reused, not regenerated", again.data.public_key === pub);

  // Private key must not leak through other APIs either.
  const me = await call(envV, "/api/me", { cookie: adm.cookie });
  const settings = await call(envV, "/api/settings", { cookie: adm.cookie });
  check("private key absent from me/settings responses",
    !me.text.includes(stored.privateKey) && !settings.text.includes(stored.privateKey));

  // A subscription made against the generated key receives a push signed
  // with it (JWT verifies against the public key).
  const gen = await call(envV, "/api/addresses/generate", { method: "POST", cookie: adm.cookie, body: {} });
  const client = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  await call(envV, "/api/push/subscribe", { method: "POST", cookie: adm.cookie, body: {
    endpoint: "https://push.example.com/sub-selfgen",
    keys: {
      p256dh: b64u(new Uint8Array(await crypto.subtle.exportKey("raw", client.publicKey))),
      auth: b64u(crypto.getRandomValues(new Uint8Array(16))),
    },
  } });
  const realFetchV = globalThis.fetch;
  let hit = null;
  globalThis.fetch = async (url, opts) => {
    if (String(url).startsWith("https://push.example.com/")) { hit = { url: String(url), opts }; return new Response(null, { status: 201 }); }
    return realFetchV(url, opts);
  };
  try {
    await deliver(envV, gen.data.address, "Your code", "Your verification code is 998877.");
  } finally { globalThis.fetch = realFetchV; }
  const auth = hit?.opts.headers.authorization || "";
  check("push sent with self-generated vapid key", Boolean(hit) && auth.includes("k=" + pub), auth);
  const jwt = (auth.match(/t=([^,]+)/) || [])[1] || "";
  const [h, pl, sig] = jwt.split(".");
  const pubKey = await crypto.subtle.importKey("raw", Buffer.from(pub, "base64url"),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const okSig = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pubKey,
    Buffer.from(sig || "", "base64url"), new TextEncoder().encode(`${h}.${pl}`));
  check("vapid JWT signature verifies with generated public key", okSig === true);

  // Env secrets take priority over the stored pair, without overwriting it.
  const envKeys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const envPub = b64u(new Uint8Array(await crypto.subtle.exportKey("raw", envKeys.publicKey)));
  const envOverride = { ...envV, VAPID_PUBLIC_KEY: envPub,
    VAPID_PRIVATE_KEY: (await crypto.subtle.exportKey("jwk", envKeys.privateKey)).d };
  const cfgEnv = await call(envOverride, "/api/push/config", { cookie: adm.cookie });
  check("env vapid secrets take priority", cfgEnv.data.public_key === envPub);
  const rowAfter = envV.DB._raw.prepare("SELECT value FROM worker_secrets WHERE key='vapid_keys'").get();
  check("stored pair untouched by env override", JSON.parse(rowAfter.value).publicKey === pub);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
