// Outlooka Temp Mail v2 — multi-user, admin + users, PWA.
// One Cloudflare Worker + D1. See README.md.
const DOMAIN = "outlooka.shop";
const MAX_PER_ADDRESS = 10;
const MAX_RAW_BYTES = 2_000_000;
const SESSION_DAYS = 30;
const PBKDF2_ITERATIONS = 100_000; // Cloudflare Workers caps PBKDF2 at 100k
const DEFAULT_QUOTA = 50;
const MAX_FAILED_LOGINS = 5;
const LOCK_MS = 15 * 60_000;
const MIN_PASSWORD_LENGTH = 10; // applied on create/reset/change only, never at login
const MAX_PUSH_SUBS_PER_USER = 10;

// American first names only (mixed male/female) for generated addresses.
const AMERICAN_NAMES = [
  "james","mary","john","patricia","robert","jennifer","michael","linda","william","elizabeth",
  "david","barbara","richard","susan","joseph","jessica","thomas","sarah","charles","karen",
  "daniel","nancy","matthew","lisa","anthony","betty","mark","margaret","donald","sandra",
  "steven","ashley","paul","kimberly","andrew","emily","joshua","michelle","kevin","dorothy",
  "brian","amanda","george","melissa","timothy","deborah","ronald","stephanie","jason","rebecca",
  "edward","laura","jeffrey","sharon","ryan","cynthia","jacob","kathleen","gary","amy",
  "nicholas","shirley","eric","angela","jonathan","helen","stephen","anna","larry","brenda",
  "justin","pamela","scott","nicole","brandon","emma","benjamin","samantha","samuel","katherine",
  "gregory","christine","alexander","debra","frank","rachel","patrick","carolyn","raymond","janet",
  "jack","maria","dennis","olivia","jerry","heather","tyler","diane","aaron","julie",
  "jose","joyce","adam","victoria","nathan","kelly","henry","christina","douglas","lauren",
  "zachary","joan","kyle","evelyn","noah","judith","ethan","andrea","jeremy","hannah",
  "walter","megan","keith","cheryl","christian","jacqueline","roger","martha","terry","madison",
  "austin","teresa","sean","gloria","gerald","sara","carl","janice","harold","grace",
  "jordan","julia","bryan","judy","billy","theresa","bruce","rose","logan","beverly",
  "alan","denise","albert","marilyn","willie","amber","arthur","danielle","lawrence","abigail",
];

const enc = new TextEncoder();
const dec = new TextDecoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
}

function b64url(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

function b64urlDecode(str) {
  const b64 = String(str).replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (String(str).length % 4)) % 4);
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function hmac(secret, value) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, enc.encode(value)));
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ---------- passwords (PBKDF2) ----------
async function hashPassword(password, saltB64, iterations = PBKDF2_ITERATIONS) {
  const salt = saltB64 ? b64urlDecode(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(String(password)), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    256
  );
  return { hash: b64url(bits), salt: b64url(salt), iterations };
}

async function verifyPassword(password, user) {
  const { hash } = await hashPassword(password, user.salt, user.iterations || PBKDF2_ITERATIONS);
  return safeEqual(hash, user.password_hash);
}

// ---------- sessions ----------
async function makeSession(env, user) {
  const exp = Date.now() + SESSION_DAYS * 86400_000;
  const payload = `${user.id}.${exp}.${user.session_version || 0}`;
  return `${payload}.${await hmac(env.SESSION_SECRET, payload)}`;
}

function sessionCookie(value, maxAge) {
  return `tm_session=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

async function sessionUser(request, env) {
  if (!env.SESSION_SECRET) return null;
  const cookie = request.headers.get("cookie") || "";
  const match = cookie.match(/(?:^|;\s*)tm_session=([^;]+)/);
  if (!match) return null;
  let decoded;
  try { decoded = decodeURIComponent(match[1]); } catch { return null; }
  const parts = decoded.split(".");
  if (parts.length !== 4) return null; // pre-v3 tokens are rejected (one re-login)
  const [uid, exp, ver, sig] = parts;
  if (!/^\d+$/.test(uid) || !/^\d+$/.test(exp) || !/^\d+$/.test(ver) || Number(exp) < Date.now()) return null;
  if (!safeEqual(sig, await hmac(env.SESSION_SECRET, `${uid}.${exp}.${ver}`))) return null;
  const user = await env.DB.prepare(
    "SELECT id, username, role, quota, disabled, session_version FROM users WHERE id=?1"
  ).bind(Number(uid)).first();
  if (!user || user.disabled || Number(ver) !== Number(user.session_version || 0)) return null;
  return user;
}

// ---------- DB setup / migration / admin bootstrap ----------
const dbReady = new WeakMap();

function ensureDb(env) {
  let p = dbReady.get(env.DB);
  if (!p) {
    p = (async () => {
      const stmts = [
        `CREATE TABLE IF NOT EXISTS users (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           username TEXT NOT NULL UNIQUE COLLATE NOCASE,
           password_hash TEXT NOT NULL,
           salt TEXT NOT NULL,
           iterations INTEGER NOT NULL,
           role TEXT NOT NULL DEFAULT 'user',
           quota INTEGER NOT NULL DEFAULT ${DEFAULT_QUOTA},
           disabled INTEGER NOT NULL DEFAULT 0,
           failed_attempts INTEGER NOT NULL DEFAULT 0,
           locked_until INTEGER NOT NULL DEFAULT 0,
           session_version INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL
         )`,
        `CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
        `CREATE TABLE IF NOT EXISTS addresses (
           address TEXT PRIMARY KEY,
           created_at INTEGER NOT NULL,
           last_used_at INTEGER NOT NULL,
           owner_id INTEGER,
           label TEXT NOT NULL DEFAULT ''
         )`,
        `CREATE TABLE IF NOT EXISTS messages (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           recipient TEXT NOT NULL,
           sender TEXT NOT NULL DEFAULT '',
           subject TEXT NOT NULL DEFAULT '',
           body_text TEXT NOT NULL DEFAULT '',
           body_html TEXT NOT NULL DEFAULT '',
           code TEXT NOT NULL DEFAULT '',
           translated_text TEXT NOT NULL DEFAULT '',
           received_at INTEGER NOT NULL,
           owner_id INTEGER,
           code_scan_done INTEGER NOT NULL DEFAULT 0
         )`,
        `CREATE INDEX IF NOT EXISTS idx_messages_recipient_time
           ON messages(recipient, received_at DESC, id DESC)`,
        `CREATE TABLE IF NOT EXISTS saved_numbers (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           owner_id INTEGER NOT NULL,
           number TEXT NOT NULL,
           country_slug TEXT NOT NULL,
           country_name TEXT NOT NULL DEFAULT '',
           label TEXT NOT NULL DEFAULT '',
           status TEXT NOT NULL DEFAULT 'saved',
           block_reason TEXT NOT NULL DEFAULT '',
           last_seen_count INTEGER NOT NULL DEFAULT 0,
           last_message_at_text TEXT NOT NULL DEFAULT '',
           latest_code TEXT NOT NULL DEFAULT '',
           last_hash TEXT NOT NULL DEFAULT '',
           created_at INTEGER NOT NULL,
           updated_at INTEGER NOT NULL,
           UNIQUE(owner_id, country_slug, number)
         )`,
        `CREATE INDEX IF NOT EXISTS idx_saved_numbers_owner_status
           ON saved_numbers(owner_id, status, updated_at DESC)`,
        `CREATE TABLE IF NOT EXISTS number_checks (
           cache_key TEXT PRIMARY KEY,
           payload TEXT NOT NULL,
           fetched_at INTEGER NOT NULL
         )`,
                `CREATE TABLE IF NOT EXISTS source_health (
           source TEXT PRIMARY KEY, state TEXT NOT NULL DEFAULT 'unknown',
           consec_fail INTEGER NOT NULL DEFAULT 0, consec_ok INTEGER NOT NULL DEFAULT 0,
           last_ok_at INTEGER NOT NULL DEFAULT 0, last_fail_at INTEGER NOT NULL DEFAULT 0,
           last_checked_at INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT ''
         )`,
        `CREATE TABLE IF NOT EXISTS number_visibility (
           number TEXT PRIMARY KEY, country_slug TEXT NOT NULL DEFAULT '',
           source TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'visible',
           consec_fail INTEGER NOT NULL DEFAULT 0, consec_ok INTEGER NOT NULL DEFAULT 0,
           last_seen_at INTEGER NOT NULL DEFAULT 0, last_ok_at INTEGER NOT NULL DEFAULT 0,
           last_fail_at INTEGER NOT NULL DEFAULT 0, last_checked_at INTEGER NOT NULL DEFAULT 0,
           last_activity_text TEXT NOT NULL DEFAULT ''
         )`,
        `CREATE TABLE IF NOT EXISTS push_subscriptions (
           id INTEGER PRIMARY KEY AUTOINCREMENT,
           user_id INTEGER NOT NULL,
           endpoint TEXT NOT NULL UNIQUE,
           p256dh TEXT NOT NULL,
           auth TEXT NOT NULL,
           show_code INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL,
           last_ok_at INTEGER NOT NULL DEFAULT 0
         )`,
        `CREATE INDEX IF NOT EXISTS idx_push_user ON push_subscriptions(user_id)`,
        // Worker-only secrets (e.g. self-generated VAPID keys). Never
        // exposed through any user API.
        `CREATE TABLE IF NOT EXISTS worker_secrets (
           key TEXT PRIMARY KEY,
           value TEXT NOT NULL,
           created_at INTEGER NOT NULL
         )`,
      ];
      for (const sql of stmts) await env.DB.prepare(sql).run();
      // Columns for pre-v2 databases (ignore "duplicate column" errors).
      for (const sql of [
        "ALTER TABLE addresses ADD COLUMN owner_id INTEGER",
        "ALTER TABLE addresses ADD COLUMN label TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE messages ADD COLUMN code_scan_done INTEGER NOT NULL DEFAULT 0",
        "CREATE INDEX IF NOT EXISTS idx_messages_owner_time ON messages(owner_id, received_at DESC, id DESC)",
        "CREATE INDEX IF NOT EXISTS idx_addresses_owner ON addresses(owner_id)",
        "ALTER TABLE messages ADD COLUMN owner_id INTEGER",
        "ALTER TABLE messages ADD COLUMN translated_text TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE saved_numbers ADD COLUMN check_status TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE saved_numbers ADD COLUMN check_at INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE saved_numbers ADD COLUMN check_detail TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE saved_numbers ADD COLUMN source TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE saved_numbers ADD COLUMN uber_status TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE saved_numbers ADD COLUMN uber_at INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE saved_numbers ADD COLUMN uber_detail TEXT NOT NULL DEFAULT ''",
      ]) {
        try { await env.DB.prepare(sql).run(); } catch { /* already exists */ }
      }
      // Bootstrap admin on first run.
      const count = await env.DB.prepare("SELECT COUNT(*) AS c FROM users").first();
      if (count && Number(count.c) === 0 && env.ADMIN_PASSWORD) {
        const { hash, salt, iterations } = await hashPassword(env.ADMIN_PASSWORD);
        try {
          await env.DB.prepare(
            `INSERT INTO users(username, password_hash, salt, iterations, role, quota, created_at)
             VALUES('admin', ?1, ?2, ?3, 'admin', -1, ?4)`
          ).bind(hash, salt, iterations, Date.now()).run();
        } catch { /* raced with another isolate; admin already created */ }
      }
    })();
    p.catch(() => { if (dbReady.get(env.DB) === p) dbReady.delete(env.DB); });
    dbReady.set(env.DB, p);
  }
  return p;
}

async function getSetting(env, key, fallback = null) {
  const row = await env.DB.prepare("SELECT value FROM settings WHERE key=?1").bind(key).first();
  return row ? row.value : fallback;
}

async function setSetting(env, key, value) {
  await env.DB.prepare(
    "INSERT INTO settings(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
  ).bind(key, String(value)).run();
}

const rateBuckets = new Map();
function rateLimited(key, limit, windowMs) {
  const now = Date.now();
  const bucket = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  if (bucket.length >= limit) { rateBuckets.set(key, bucket); return true; }
  bucket.push(now);
  rateBuckets.set(key, bucket);
  if (rateBuckets.size > 5000) {
    // Prune expired buckets only; clearing everything would reset all
    // active limits at once (an attacker could force that).
    for (const [k, v] of rateBuckets) {
      if (!v.length || now - v[v.length - 1] >= windowMs) rateBuckets.delete(k);
    }
    while (rateBuckets.size > 5000) rateBuckets.delete(rateBuckets.keys().next().value);
  }
  return false;
}

// Failed-login throttle keyed by IP+username: an attacker hammering the
// admin account from one IP gets throttled there, without locking the
// admin out from everywhere (the DB account lock below is not applied
// to admins for exactly that reason).
function loginFailures(key, windowMs) {
  const now = Date.now();
  const bucket = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  rateBuckets.set(key, bucket);
  return bucket;
}

// ---------- addresses ----------
function randomLocal() {
  const name = AMERICAN_NAMES[Math.floor(Math.random() * AMERICAN_NAMES.length)];
  const num = 1000 + Math.floor(Math.random() * 9000);
  return `${name}${num}`;
}

export function normalizeAddress(value) {
  if (!value) return "";
  let v = String(value).trim().toLowerCase();
  if (!v.includes("@")) v = `${v}@${DOMAIN}`;
  const parts = v.split("@");
  if (parts.length !== 2) return "";
  const [local, domain] = parts;
  if (domain !== DOMAIN || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(local)) return "";
  return `${local}@${domain}`;
}

function normalizeUsername(value) {
  const v = String(value || "").trim().toLowerCase();
  return /^[a-z0-9][a-z0-9._-]{1,31}$/.test(v) ? v : "";
}

// ---------- MIME parsing (kept from v1) ----------
export function decodeEncodedWords(value = "") {
  return String(value).replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi, (_, charset, encoding, text) => {
    try {
      let bytes;
      if (encoding.toLowerCase() === "b") {
        const bin = atob(text);
        bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      } else {
        const qp = text.replaceAll("_", " ");
        bytes = decodeQuotedPrintableBytes(qp);
      }
      return new TextDecoder(charset || "utf-8").decode(bytes);
    } catch {
      return text;
    }
  });
}

function decodeQuotedPrintableBytes(text) {
  const clean = String(text).replace(/=\r?\n/g, "");
  const bytes = [];
  for (let i = 0; i < clean.length; i++) {
    if (clean[i] === "=" && /^[0-9a-f]{2}$/i.test(clean.slice(i + 1, i + 3))) {
      bytes.push(parseInt(clean.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(clean.charCodeAt(i) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

function decodeBody(body, encoding = "", charset = "utf-8") {
  try {
    let bytes;
    const e = encoding.toLowerCase();
    if (e.includes("base64")) {
      const bin = atob(body.replace(/\s/g, ""));
      bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    } else if (e.includes("quoted-printable")) {
      bytes = decodeQuotedPrintableBytes(body);
    } else {
      // body is a binary string (one byte per char) from the email handler.
      bytes = Uint8Array.from(body, (c) => c.charCodeAt(0) & 0xff);
    }
    return new TextDecoder(charset || "utf-8").decode(bytes);
  } catch {
    return body;
  }
}

function parseHeaders(rawHead) {
  const headers = {};
  const lines = rawHead.replace(/\r\n/g, "\n").split("\n");
  let current = "";
  for (const line of lines) {
    if (/^[ \t]/.test(line) && current) {
      headers[current] += " " + line.trim();
      continue;
    }
    const idx = line.indexOf(":");
    if (idx < 1) continue;
    current = line.slice(0, idx).trim().toLowerCase();
    headers[current] = line.slice(idx + 1).trim();
  }
  return headers;
}

function splitHeadBody(raw) {
  const normalized = raw.replace(/\r\n/g, "\n");
  const idx = normalized.indexOf("\n\n");
  if (idx === -1) return [normalized, ""];
  return [normalized.slice(0, idx), normalized.slice(idx + 2)];
}

function param(header, name) {
  const match = String(header || "").match(new RegExp(`${name}="?([^";]+)"?`, "i"));
  return match ? match[1] : "";
}

export function parseMime(raw, depth = 0) {
  const [head, body] = splitHeadBody(raw);
  const headers = parseHeaders(head);
  const contentType = headers["content-type"] || "text/plain";
  let text = "";
  let html = "";

  if (depth > 8) return { subject: "(بدون عنوان)", from: "", date: "", text: "", html: "" };
  if (/multipart\//i.test(contentType)) {
    const boundary = param(contentType, "boundary");
    if (boundary) {
      const parts = body.split(`--${boundary}`);
      for (const part of parts) {
        const trimmed = part.replace(/^\n/, "").replace(/--\s*$/, "");
        if (!trimmed.trim()) continue;
        if (/content-disposition:\s*attachment/i.test(trimmed.slice(0, 2000))) continue;
        const parsed = parseMime(trimmed, depth + 1);
        if (!text && parsed.text) text = parsed.text;
        if (!html && parsed.html) html = parsed.html;
      }
    }
  } else {
    const decoded = decodeBody(body, headers["content-transfer-encoding"], param(contentType, "charset") || "utf-8");
    if (/text\/html/i.test(contentType)) html = decoded;
    else if (/text\/plain/i.test(contentType) || !headers["content-type"]) text = decoded;
  }

  if (!text && html) {
    // Keep link targets: activation links often live only in <a href>
    // behind a button label, and stripping tags would lose them.
    text = html.replace(/<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>([\s\S]*?)<\/a>/gi,
      (m, dq, sq, label) => {
        const href = String(dq || sq || "").replace(/&amp;/gi, "&").trim();
        const cleanLabel = label.replace(/<[^>]+>/g, " ").trim();
        if (!/^https?:\/\//i.test(href)) return cleanLabel;
        return cleanLabel && !href.includes(cleanLabel) ? `${cleanLabel} (${href})` : href;
      });
    text = text
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<br\s*\/?>/gi, "\n")
      .replace(/<\/p>/gi, "\n\n")
      .replace(/<[^>]+>/g, " ")
      .trim();
    text = cleanText(text);
  }

  if (text && html) {
    // Text part exists but the HTML part may carry links it omits.
    const links = [...new Set([...html.matchAll(/<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)]
      .map((m) => String(m[1] || m[2] || "").replace(/&amp;/gi, "&").trim())
      .filter((h) => /^https?:\/\//i.test(h) && !text.includes(h)))].slice(0, 20);
    if (links.length) text += "\n\nروابط:\n" + links.join("\n");
  }

  return {
    subject: cleanText(decodeEncodedWords(headers.subject || "(بدون عنوان)")) || "(بدون عنوان)",
    from: cleanText(decodeEncodedWords(headers.from || "")),
    date: headers.date || "",
    text: cleanText(text).slice(0, 200_000),
    html: html.slice(0, 300_000),
  };
}

const NAMED_ENTITIES = {
  nbsp: " ", shy: "", zwnj: "", zwj: "", amp: "&", lt: "<", gt: ">",
  quot: '"', apos: "'", copy: "©", reg: "®", trade: "™", hellip: "…",
  mdash: "—", ndash: "–", lsquo: "'", rsquo: "'", ldquo: '"', rdquo: '"',
  laquo: "«", raquo: "»", middot: "·", bull: "•", deg: "°",
};

export function cleanText(value) {
  let t = String(value || "");
  t = t.replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
    const cp = parseInt(hex, 16);
    return cp > 0 && cp < 0x110000 ? String.fromCodePoint(cp) : "";
  });
  t = t.replace(/&#(\d+);/g, (_, dec) => {
    const cp = parseInt(dec, 10);
    return cp > 0 && cp < 0x110000 ? String.fromCodePoint(cp) : "";
  });
  t = t.replace(/&([a-z]+);/gi, (m, name) => {
    const v = NAMED_ENTITIES[name.toLowerCase()];
    return v === undefined ? " " : v;
  });
  // Zero-width / soft-hyphen / bidi-control junk mailers sprinkle in previews.
  t = t.replace(/[\u00ad\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g, "");
  t = t.replace(/\r\n?/g, "\n");
  t = t.split("\n").map((line) => line.replace(/[ \t]+/g, " ").trim()).join("\n");
  t = t.replace(/\n{3,}/g, "\n\n").trim();
  return t;
}

function normalizeDigits(text) {
  return String(text || "").replace(/[\u0660-\u0669\u06f0-\u06f9]/g, (ch) => {
    const cp = ch.codePointAt(0);
    return String(cp >= 0x06f0 ? cp - 0x06f0 : cp - 0x0660);
  });
}

const CODE_KEYWORDS = "(?:\\b(?:verification\\s*code|security\\s*code|one[- ]?time\\s*(?:password|code|pin)?|passcode|otp|pin\\s*code|code)\\b|رمز(?:\\s*التحقق)?|كود(?:\\s*التحقق)?|رقم\\s*التحقق)";

// Score-based extraction: subject codes and keyword-adjacent codes win;
// years, money amounts, dates and long tracking/phone numbers are rejected.
export function extractCode(subject, body) {
  // Backward compat: extractCode(singleText)
  if (body === undefined) { body = subject; subject = ""; }
  const subj = normalizeDigits(cleanText(subject));
  const text = normalizeDigits(cleanText(body));
  const candidates = [];
  const add = (raw, score, context) => {
    const digits = String(raw || "").replace(/[ -]/g, "");
    if (!/^\d{4,8}$/.test(digits)) return;
    const ctx = String(context || "");
    // Money / decimals / percentages are not codes.
    if (/[$€£¥]\s*$/.test(ctx.slice(0, ctx.indexOf(raw))) ) return;
    candidates.push({ digits, score });
  };
  const scan = (hay, kwBase, isSubject) => {
    const base = isSubject ? 60 : 0; // standalone subject numbers must not beat a real body OTP
    if (!hay) return;
    let m;
    // Keyword before the number: "code is 1234", "رمز التحقق: 123456"
    const kwBefore = new RegExp(CODE_KEYWORDS + "[^\\d]{0,40}?(?<!\\d)(\\d{4,8})(?!\\d)", "gi");
    while ((m = kwBefore.exec(hay))) add(m[1], kwBase + 100, m[0]);
    // Grouped digits next to a keyword: "code is 123-456" / "123 456".
    const kwGrouped = new RegExp(CODE_KEYWORDS + "[^\\d]{0,40}?(?<!\\d)(\\d{3}[ -]\\d{3}|\\d{4}[ -]\\d{4})(?!\\d)", "gi");
    while ((m = kwGrouped.exec(hay))) add(m[1], kwBase + 100, m[0]);
    const kwGroupedAfter = new RegExp("(?<!\\d)(\\d{3}[ -]\\d{3}|\\d{4}[ -]\\d{4})(?!\\d)[^\\d]{0,30}?" + CODE_KEYWORDS, "gi");
    while ((m = kwGroupedAfter.exec(hay))) add(m[1], kwBase + 95, m[0]);
    // Alphanumeric codes next to a keyword: "code: AB12CD" / "AB1-CD2".
    // Must mix letters and digits so plain words never qualify.
    const kwAlnum = new RegExp(CODE_KEYWORDS + "[\\s\\S]{0,40}?(?<![A-Za-z0-9-])((?=[A-Za-z0-9-]*\\d)(?=[A-Za-z0-9-]*[A-Za-z])[A-Za-z0-9]{2,4}-[A-Za-z0-9]{2,4}|(?=[A-Za-z0-9]*\\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{4,8})(?![A-Za-z0-9-])", "gi");
    while ((m = kwAlnum.exec(hay))) candidates.push({ digits: m[1].toUpperCase(), score: kwBase + 90 });
    // Keyword after the number: "123456 is your code"
    const kwAfter = new RegExp("(?<!\\d)(\\d{4,8})(?!\\d)[^\\d]{0,30}?" + CODE_KEYWORDS, "gi");
    while ((m = kwAfter.exec(hay))) add(m[1], kwBase + 95, m[0]);
    // "Do not share: 5376" / "Subject: 1234" style, mainly in subject.
    const colon = /[:：]\s*(?<!\d)(\d{4,8})(?!\d)/g;
    if (isSubject) while ((m = colon.exec(hay))) add(m[1], 80, m[0]);
    // Standalone groups (allow 123 456 / 123-456), with rejection filters.
    const standalone = /(?<![\d$€£¥.,/-])(\d{3}[ -]\d{3}|\d{4,8})(?![\d.,/-])/g;
    while ((m = standalone.exec(hay))) {
      const digits = m[1].replace(/[ -]/g, "");
      const before = hay.slice(Math.max(0, m.index - 25), m.index);
      const after = hay.slice(m.index + m[1].length, m.index + m[1].length + 25);
      if (/[$€£¥]\s*$/.test(before)) continue;                       // amount
      if (/\b(?:barcode|order|tracking|invoice|receipt|phone|tel|ref(?:erence)?)\b[^\d]{0,15}$/i.test(before)) continue; // not a code
      if (/^\s*(?:egp|usd|eur|جنيه|ريال|دولار|%|٪)/i.test(after)) continue; // amount/percent
      if (/(?:19|20)\d{2}$/.test(digits) && digits.length === 4 && !isSubject) continue; // year in body
      if (/(?:19|20)\d{2}$/.test(digits) && digits.length === 4 && isSubject
          && !/(?:code|otp|share|رمز|كود)/i.test(hay)) continue;     // year in subject
      let score = base + (digits.length === 6 ? 50 : digits.length === 4 ? 30 : 40);
      if (isSubject) score += 25;
      add(m[1], score, m[0]);
    }
  };
  scan(subj, 500, true);
  scan(text, 100, false);
  if (!candidates.length) return "";
  candidates.sort((a, b) => b.score - a.score);
  return candidates[0].digits;
}

// Fill in a missing code on read (legacy rows stored before extraction
// handled subject/4-digit codes) and persist it so it sticks.
async function backfillCode(env, message) {
  if (!message) return message;
  message.subject = cleanText(message.subject);
  if (message.preview !== undefined) message.preview = cleanText(message.preview).slice(0, 220);
  if (!message.code && !message.code_scan_done) {
    const found = extractCode(message.subject, message.body_text || message._body || message.preview || "");
    if (found) message.code = found;
    try {
      await env.DB.prepare("UPDATE messages SET code=?1, code_scan_done=1 WHERE id=?2")
        .bind(found || "", message.id).run();
    } catch { /* display value still returned */ }
  }
  delete message.code_scan_done;
  delete message._body;
  return message;
}

// ---------- storing incoming mail ----------
const MAX_UNASSIGNED_ADDRESSES = 1000;
async function storeMessage(env, recipient, sender, raw) {
  const parsed = parseMime(raw);
  const now = Date.now();
  const existing = await env.DB.prepare("SELECT owner_id FROM addresses WHERE address=?1").bind(recipient).first();
  const ownerId = existing ? existing.owner_id : null;
  if (!existing) {
    // Flood guard: catch-all mail to brand-new addresses is capped, and
    // stale unassigned mail/addresses are pruned so D1 can't fill forever.
    const cnt = await env.DB.prepare("SELECT COUNT(*) AS c FROM addresses WHERE owner_id IS NULL").first();
    if (Number(cnt?.c || 0) >= MAX_UNASSIGNED_ADDRESSES) return { id: null, ownerId: null, dropped: true };
    if (Math.random() < 0.05) {
      const cutoff = now - 30 * 86400_000;
      await env.DB.prepare("DELETE FROM messages WHERE owner_id IS NULL AND received_at < ?1").bind(cutoff).run().catch(() => {});
      await env.DB.prepare(
        `DELETE FROM addresses WHERE owner_id IS NULL AND last_used_at < ?1
         AND address NOT IN (SELECT DISTINCT recipient FROM messages)`
      ).bind(cutoff).run().catch(() => {});
    }
  }
  await env.DB.prepare(
    `INSERT INTO addresses(address, created_at, last_used_at, owner_id) VALUES(?1, ?2, ?2, ?3)
     ON CONFLICT(address) DO UPDATE SET last_used_at=excluded.last_used_at`
  ).bind(recipient, now, ownerId).run();
  const code = extractCode(parsed.subject, parsed.text);
  const result = await env.DB.prepare(
    `INSERT INTO messages(recipient, sender, subject, body_text, body_html, code, received_at, owner_id)
     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`
  ).bind(
    recipient,
    parsed.from || sender || "",
    parsed.subject,
    parsed.text,
    "", // body_html is not stored: UI shows text only, HTML is dead weight + XSS surface
    code,
    now,
    ownerId
  ).run();

  // Retention: latest 10 per recipient address.
  await env.DB.prepare(
    `DELETE FROM messages
     WHERE recipient=?1 AND id NOT IN (
       SELECT id FROM messages WHERE recipient=?1 ORDER BY received_at DESC, id DESC LIMIT ?2
     )`
  ).bind(recipient, MAX_PER_ADDRESS).run();

  return { id: result.meta?.last_row_id, ownerId, sender: parsed.from || sender || "", subject: parsed.subject, code };
}


// ---------- Numbers (receive-sms.cc) ----------
const SMS_BASE = "https://receive-sms.cc";
const SMS_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1";

export function stripTags(html) {
  return cleanText(String(html || "")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|tr|li|h\d)>/gi, "\n")
    .replace(/<[^>]+>/g, " "));
}

function validSlug(slug) {
  const v = String(slug || "").trim();
  return /^[A-Za-z][A-Za-z-]{0,40}$/.test(v) ? v : "";
}
function validPhoneNumber(number) {
  const v = String(number || "").replace(/\D/g, "");
  return /^\d{5,15}$/.test(v) ? v : "";
}
export function extractSmsCode(text) {
  return extractCode("", text || "");
}

export function parseCountries(html) {
  const out = [];
  const seen = new Set();
  const re = /<a\b[^>]*href=["'](?:https?:\/\/receive-sms\.cc)?\/([A-Za-z][A-Za-z-]*)-Phone-Number\/?["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(String(html || "")))) {
    const slug = m[1];
    if (seen.has(slug.toLowerCase())) continue;
    const around = stripTags(String(html).slice(Math.max(0, m.index - 300), m.index + m[0].length + 500));
    const inner = stripTags(m[2]);
    const countMatch = around.match(/(\d[\d,]*)\s*(?:numbers?|phone numbers?|أرقام)/i)
      || inner.match(/(\d[\d,]*)\s*$/);
    let name = inner.replace(/\d[\d,]*\s*(?:numbers?)?\s*$/i, "").trim();
    if (!name || /phone number/i.test(name)) {
      name = slug.replace(/([a-z])([A-Z])/g, "$1 $2");
      if (slug === "US") name = "United States";
      if (slug === "UK") name = "United Kingdom";
    }
    seen.add(slug.toLowerCase());
    out.push({ slug, name, count: countMatch ? Number(countMatch[1].replaceAll(",", "")) : null });
  }
  return out;
}

export function parseCountryNumbers(html, slug) {
  const out = [];
  const seen = new Set();
  const escSlug = String(slug || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`<a\\b[^>]*href=["'](?:https?:\\/\\/receive-sms\\.cc)?\\/${escSlug}-Phone-Number\\/(\\d{5,15})\\/?["'][^>]*>([\\s\\S]*?)<\\/a>`, "gi");
  let m;
  while ((m = re.exec(String(html || "")))) {
    const number = m[1];
    if (seen.has(number)) continue;
    seen.add(number);
    const around = stripTags(String(html).slice(m.index, m.index + m[0].length + 700));
    const time = (around.match(/(\d+\s+(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?)\s+ago|just now)/i) || [])[1] || "";
    const count = (around.match(/(\d[\d,]*)\s*(?:messages?|sms)/i) || [])[1];
    out.push({
      number, country_slug: slug,
      message_count: count ? Number(count.replaceAll(",", "")) : null,
      last_message_at_text: time,
    });
  }
  return out;
}

export function isNumberNotFound(html, status) {
  const h = String(html || "");
  return status === 404 || /Error 404 \(Not Found\)|404\s*\|\s*NOT FOUND/i.test(h);
}
export function isSiteBlocked(html, status) {
  const h = String(html || "");
  return status === 403 || status === 429 || /Attention Required! \| Cloudflare|cf-challenge|Just a moment/i.test(h);
}

export function parseNumberMessages(html) {
  const messages = [];
  const rows = String(html || "").match(/<tr\b[^>]*>[\s\S]*?<\/tr>/gi) || [];
  for (const row of rows) {
    const cells = [...row.matchAll(/<t[dh]\b[^>]*>([\s\S]*?)<\/t[dh]>/gi)].map((x) => stripTags(x[1]));
    if (cells.length < 2) continue;
    if (/^from$/i.test(cells[0]) && /^message$/i.test(cells[1])) continue;
    const rowText = stripTags(row);
    const time = (rowText.match(/(\d+\s+(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?)\s+ago|just now)/i) || [])[1] || "";
    let sender = cells[0].replace(time, "").trim();
    let text = cells.slice(1).join("\n").replace(time, "").trim();
    if (!text) continue;
    messages.push({ sender, time, text, code: extractSmsCode(text) });
  }
  if (messages.length) return messages;
  // Fallback: card-like markup "From X ... ago" followed by message text.
  const plain = stripTags(html);
  const re = /From\s+([^\n]{1,60}?)\s+(\d+\s+(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?)\s+ago|just now)\s*\n([\s\S]*?)(?=\nFrom\s+|\nAbout This|$)/gi;
  let m;
  while ((m = re.exec(plain))) {
    const text = cleanText(m[3]);
    if (text) messages.push({ sender: cleanText(m[1]), time: m[2], text, code: extractSmsCode(text) });
  }
  return messages;
}


export const SMS_GATED_TEXT = "For security reasons, you need to register and log in";
export function isGatedMessages(messages) {
  return Array.isArray(messages) && messages.length > 0 &&
    messages.every((m) => String(m.text || "").includes(SMS_GATED_TEXT));
}
// Partial gating: newer messages readable, older ones gated (seen on the
// Finland number ending 76). Counting only all-gated pages missed those,
// so gated English text leaked through with no fallback attempt.
export function gatedCount(messages) {
  return (Array.isArray(messages) ? messages : [])
    .filter((m) => String(m.text || "").includes(SMS_GATED_TEXT)).length;
}
export function hasGatedMessages(messages) { return gatedCount(messages) > 0; }
// Merge readable primary messages with fallback-source messages, deduped
// by sender+text, gated bodies dropped. Fallback fills coverage gaps
// instead of replacing messages the old source already showed readable.
export function mergeReadableMessages(primary, fallback) {
  const seen = new Set();
  const out = [];
  for (const m of [...(primary || []), ...(fallback || [])]) {
    if (!m || String(m.text || "").includes(SMS_GATED_TEXT)) continue;
    const key = (String(m.sender || "") + "|" + String(m.text || ""))
      .toLowerCase().replace(/\s+/g, " ").trim();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(m);
  }
  if (out.some((m) => m.ts)) out.sort((a, b) => (b.ts || 0) - (a.ts || 0));
  return out;
}
export function relativeTimeText(iso, now = Date.now()) {
  const t = Date.parse(iso || "");
  if (!Number.isFinite(t)) return "";
  const sec = Math.max(0, Math.floor((now - t) / 1000));
  if (sec < 60) return sec <= 1 ? "1 second ago" : `${sec} seconds ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return min === 1 ? "1 minute ago" : `${min} minutes ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return hr === 1 ? "1 hour ago" : `${hr} hours ago`;
  const day = Math.floor(hr / 24);
  if (day < 7) return day === 1 ? "1 day ago" : `${day} days ago`;
  const wk = Math.floor(day / 7);
  return wk === 1 ? "1 week ago" : `${wk} weeks ago`;
}
// Fallback source: asms.ai lists the same public number pools with the
// inbox readable without an account. Used only when receive-sms.cc gates
// message bodies and the saved-account login could not unlock them.
export function parseAsmsMessages(html, now = Date.now()) {
  const messages = [];
  const blocks = String(html || "").match(/<div class="ring-gradient rounded-2xl[^"]*p-5">[\s\S]*?<\/p>(?:<button[\s\S]*?<\/button>)?\s*<\/div>/gi) || [];
  for (const block of blocks) {
    const timeMatch = block.match(/<time[^>]*dateTime="([^"]+)"/i);
    const textMatch = block.match(/<p class="mt-2[^"]*">([\s\S]*?)<\/p>/i);
    if (!textMatch) continue;
    const head = block.slice(0, block.indexOf("<time"));
    const sender = stripTags(head.replace(/<svg[\s\S]*?<\/svg>/gi, " ")).trim();
    const text = stripTags(textMatch[1]);
    if (!text) continue;
    messages.push({
      sender: sender || "SMS",
      time: timeMatch ? relativeTimeText(timeMatch[1], now) : "",
      ts: timeMatch ? Date.parse(timeMatch[1]) || 0 : 0,
      text, code: extractSmsCode(text),
    });
  }
  return messages;
}


// asms.ai browse source: countries + number lists are server-rendered at
// /free-phone-numbers?country=<iso>&page=<n>, number inbox at /number/<n>.
// Slugs stay compatible with saved_numbers / flagFor (Finland, UK, ...).
export const ASMS_COUNTRIES = {
  fi: { slug: "Finland", name: "Finland" }, gb: { slug: "UK", name: "United Kingdom" },
  uk: { slug: "UK", name: "United Kingdom" }, nl: { slug: "Netherlands", name: "Netherlands" },
  se: { slug: "Sweden", name: "Sweden" }, de: { slug: "Germany", name: "Germany" },
  fr: { slug: "France", name: "France" }, be: { slug: "Belgium", name: "Belgium" },
  ge: { slug: "Georgia", name: "Georgia" }, us: { slug: "US", name: "United States" },
  ca: { slug: "Canada", name: "Canada" }, es: { slug: "Spain", name: "Spain" },
  it: { slug: "Italy", name: "Italy" }, pl: { slug: "Poland", name: "Poland" },
  dk: { slug: "Denmark", name: "Denmark" }, no: { slug: "Norway", name: "Norway" },
  at: { slug: "Austria", name: "Austria" }, ch: { slug: "Switzerland", name: "Switzerland" },
  pt: { slug: "Portugal", name: "Portugal" }, ie: { slug: "Ireland", name: "Ireland" },
  cz: { slug: "Czech", name: "Czech" }, hu: { slug: "Hungary", name: "Hungary" },
  ro: { slug: "Romania", name: "Romania" }, ua: { slug: "Ukraine", name: "Ukraine" },
  ru: { slug: "Russia", name: "Russia" }, tr: { slug: "Turkey", name: "Turkey" },
  in: { slug: "International", name: "International" }, au: { slug: "Australia", name: "Australia" },
};
const ASMS_SLUG_TO_ISO = Object.fromEntries(
  Object.entries(ASMS_COUNTRIES).map(([iso, c]) => [c.slug.toLowerCase(), iso === "uk" ? "gb" : iso]));
export function asmsIsoForSlug(slug) {
  return ASMS_SLUG_TO_ISO[String(slug || "").toLowerCase()] || "";
}
export function parseAsmsNumbers(html) {
  const out = []; const seen = new Set();
  const re = /<a\b[^>]*href=["'](?:https?:\/\/asms\.ai)?\/number\/(\d{5,15})\/?["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(String(html || "")))) {
    const number = m[1];
    if (seen.has(number)) continue;
    seen.add(number);
    const inner = stripTags(m[2]).replace(/\s+/g, " ").trim();
    const time = (inner.match(/(\d+\s*(?:s|m|h|d|w|mo)\s*ago|just now|\d+\s+(?:seconds?|minutes?|hours?|days?|weeks?|months?)\s+ago)/i) || [])[1] || "";
    const noMessages = /no messages yet/i.test(inner);
    const count = (inner.replace("+" + number, "").match(/([\d,]+)\s*(?:messages?|sms)?\s*(?:\d+\s*[smhdw]\s*ago|$)/i) || [])[1];
    const nameMatch = inner.replace("+" + number, "").trim().match(/^([A-Za-z][A-Za-z ]*?)(?:\s+[\d,]+|\s+\d+\s*[smhdw]\s*ago|$)/);
    const name = (nameMatch?.[1] || "").trim();
    const known = Object.values(ASMS_COUNTRIES).find((c) => c.name.toLowerCase() === name.toLowerCase());
    out.push({
      number, country_slug: known?.slug || name.replace(/\s+/g, "") || "",
      country_name: name || known?.name || "",
      message_count: noMessages ? 0 : (count ? Number(count.replaceAll(",", "")) : null),
      last_message_at_text: noMessages ? "no messages yet"
        : time.replace(/^(\d+)\s*(mo|[smhdw])\s*ago$/i,
          (_, n, u) => `${n} ${{ s: "seconds", m: "minutes", h: "hours", d: "days", w: "weeks", mo: "months" }[u.toLowerCase()]} ago`),
      source: "asms",
    });
  }
  return out;
}
export function parseAsmsCountries(html) {
  const out = []; const seen = new Set();
  const re = /href=["'][^"']*\/free-phone-numbers\?[^"']*country=([a-z]{2})[^"']*["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(String(html || "")))) {
    const iso = m[1].toLowerCase();
    const inner = stripTags(m[2]).replace(/\s+/g, " ").trim();
    const count = (inner.match(/([\d,]+)\s*(?:numbers?)?\s*$/i) || [])[1];
    const numCount = count ? Number(count.replaceAll(",", "")) : null;
    if (!numCount) continue; // hide empty countries (only non-empty shown)
    const known = ASMS_COUNTRIES[iso];
    const name = known?.name || inner.replace(/[\d,]+\s*(?:numbers?)?\s*$/i, "").trim() || iso.toUpperCase();
    const slug = known?.slug || name.replace(/[^A-Za-z]/g, "");
    if (!slug || seen.has(slug)) continue;
    seen.add(slug);
    out.push({ slug, name, iso, count: numCount, source: "asms" });
  }
  if (out.length) return out;
  // Fallback: derive countries present on the first numbers page.
  const bySlug = new Map();
  for (const n of parseAsmsNumbers(html)) {
    if (!n.country_slug) continue;
    const cur = bySlug.get(n.country_slug) || { slug: n.country_slug, name: n.country_name || n.country_slug,
      iso: asmsIsoForSlug(n.country_slug), count: 0, source: "asms" };
    cur.count++; bySlug.set(n.country_slug, cur);
  }
  return [...bySlug.values()].filter((c) => c.count > 0);
}


// ---------- Extra readable sources (2026-12-23) ----------
// receive-sms.app: ~27 countries / ~8k numbers, messages readable with
// no account (verified live). freephonenum.com: US+CA only, readable.
// Merged with asms.ai into one «أرقام مقروءة» view; empty countries hidden.
export const RSA_SLUG_MAP = {
  "finland": ["Finland", "Finland"], "united-kingdom": ["UK", "United Kingdom"],
  "united-states": ["US", "United States"], "south-africa": ["SouthAfrica", "South Africa"],
  "hong-kong": ["HongKong", "Hong Kong"], "czechia": ["Czech", "Czechia"],
  "international": ["International", "International"],
};
export function rsaSlugFor(slug) {
  const hit = Object.entries(RSA_SLUG_MAP).find(([, [s]]) => s.toLowerCase() === String(slug).toLowerCase());
  if (hit) return hit[0];
  return String(slug || "").toLowerCase();
}
export function parseRsaCountries(html) {
  const out = []; const seen = new Set();
  const re = /href=["'](?:https?:\/\/receive-sms\.app)?\/country\/([a-z-]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(String(html || "")))) {
    const rsaSlug = m[1];
    if (seen.has(rsaSlug)) continue;
    const inner = stripTags(m[2]).replace(/\s+/g, " ").trim();
    const count = (inner.match(/([\d,]+)\s*$/) || [])[1];
    const numCount = count ? Number(count.replaceAll(",", "")) : null;
    if (!numCount) continue; // hide empty
    seen.add(rsaSlug);
    const [slug, name] = RSA_SLUG_MAP[rsaSlug]
      || [rsaSlug.split("-").map((w) => w[0].toUpperCase() + w.slice(1)).join(""),
          inner.replace(/[\d,]+\s*$/, "").replace(/^🌐\s*/, "").trim() || rsaSlug];
    out.push({ slug, name, rsa_slug: rsaSlug, count: numCount, source: "rsa" });
  }
  return out;
}
export function parseRsaNumbers(html, slug, name) {
  const out = []; const seen = new Set();
  const re = /href=["'](?:https?:\/\/receive-sms\.app)?\/number\/(\d{5,15})["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(String(html || "")))) {
    if (seen.has(m[1])) continue;
    seen.add(m[1]);
    const inner = stripTags(m[2]).replace(/\s+/g, " ");
    const time = (inner.match(/(\d+\s*[smhdw]\s*ago|just now)/i) || [])[1] || "";
    out.push({ number: m[1], country_slug: slug, country_name: name || slug,
      message_count: null, source: "rsa",
      last_message_at_text: time.replace(/^(\d+)\s*([smhdw])\s*ago$/i,
        (_, n, u) => `${n} ${{ s: "seconds", m: "minutes", h: "hours", d: "days", w: "weeks" }[u.toLowerCase()]} ago`) });
  }
  return out;
}
export function parseRsaMessages(html, now = Date.now()) {
  const messages = [];
  const push = (sender, iso, text) => {
    const clean = stripTags(text || "");
    if (!clean) return;
    messages.push({
      sender: stripTags(sender || "") || "SMS",
      time: iso ? relativeTimeText(iso, now) : "",
      ts: iso ? Date.parse(iso) || 0 : 0,
      text: clean, code: extractSmsCode(clean),
    });
  };
  // Latest message card.
  const latest = String(html || "").split(/<div class="rounded-2xl border bg-surface p-5/)[1] || "";
  push((latest.match(/<span class="font-semibold text-ink">([^<]+)<\/span>/i) || [])[1],
    (latest.match(/<time[^>]*dateTime="([^"]+)"/i) || [])[1],
    (latest.match(/<p class="mt-3[^"]*">([\s\S]*?)<\/p>/i) || [])[1]);
  // Older messages list.
  for (const li of String(html || "").split(/<li class="rounded-card/).slice(1)) {
    push((li.match(/<span class="truncate font-semibold text-ink">([^<]+)<\/span>/i) || [])[1],
      (li.match(/<time[^>]*dateTime="([^"]+)"/i) || [])[1],
      (li.match(/<p class="mt-1\.5[^"]*">([\s\S]*?)<\/p>/i) || [])[1]);
  }
  return messages;
}
export function parseFpnNumbers(html, slug, name) {
  const out = []; const seen = new Set();
  const re = /href=["']\/(us|ca)\/receive-sms\/(\d{10})["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(String(html || "")))) {
    const number = "1" + m[2];
    if (seen.has(number)) continue;
    seen.add(number);
    out.push({ number, country_slug: slug, country_name: name,
      message_count: null, last_message_at_text: "", source: "fpn" });
  }
  return out;
}
export function parseFpnMessages(html) {
  const messages = [];
  const blocks = String(html || "").split(/<div class="msg"/).slice(1);
  for (const block of blocks) {
    const senderMatch = block.match(/<span class="font-bold text-sm">([^<]+)<\/span>/i);
    const textMatch = block.match(/js-msgtext">([\s\S]*?)<\/div>/i);
    if (!textMatch) continue;
    const text = stripTags(textMatch[1]);
    if (!text) continue;
    messages.push({ sender: senderMatch ? stripTags(senderMatch[1]) : "SMS",
      time: "", ts: 0, text, code: extractSmsCode(text) });
  }
  return messages;
}
// Merge country lists from readable sources: sum counts, drop empty,
// biggest first. Each entry keeps which sources feed it.
export function mergeCountries(lists) {
  const bySlug = new Map();
  for (const list of lists) {
    for (const c of list || []) {
      if (!c.count) continue;
      const cur = bySlug.get(c.slug) || { slug: c.slug, name: c.name, count: 0, sources: [] };
      cur.count += c.count;
      if (!cur.sources.includes(c.source)) cur.sources.push(c.source);
      bySlug.set(c.slug, cur);
    }
  }
  return [...bySlug.values()].sort((a, b) => b.count - a.count);
}
export function numberQualityScore(n) {
  const age = ageHoursFromText(n?.last_message_at_text);
  let score = age == null ? 20 : age <= 1 ? 100 : age <= 24 ? 85 : age <= 48 ? 70
    : age <= 24 * 14 ? 45 : 15;
  if (n?.message_count === 0) score -= 40;
  if ((n?.sources || []).length > 1) score += 10; // corroborated by 2+ sources
  return Math.max(0, Math.min(110, score));
}
export function dedupeNumbers(lists) {
  const byNumber = new Map();
  for (const list of lists) for (const n of list || []) {
    const cur = byNumber.get(n.number);
    if (!cur) { byNumber.set(n.number, { ...n, sources: n.source ? [n.source] : [] }); continue; }
    if (n.source && !cur.sources.includes(n.source)) cur.sources.push(n.source);
    const curAge = ageHoursFromText(cur.last_message_at_text) ?? 1e9;
    const newAge = ageHoursFromText(n.last_message_at_text) ?? 1e9;
    if (newAge < curAge) { cur.last_message_at_text = n.last_message_at_text; cur.source = n.source || cur.source; }
    if (cur.message_count == null && n.message_count != null) cur.message_count = n.message_count;
  }
  const out = [...byNumber.values()];
  for (const n of out) n.quality_score = numberQualityScore(n);
  return out.sort((a, b) => b.quality_score - a.quality_score);
}
// Auto hide/return lifecycle (Eslam: stopped numbers/sites disappear and
// come back by themselves). Grace: 3 consecutive failures hide, so one
// network blip never hides anything; 2 consecutive successes bring a
// hidden item back, so a flapping source does not bounce in and out.
export const HEALTH_FAIL_THRESHOLD = 3;
export const HEALTH_RETURN_THRESHOLD = 2;
export function nextHealthState(prev, ok) {
  const state = prev?.state || "unknown";
  const consec_fail = ok ? 0 : Number(prev?.consec_fail || 0) + 1;
  const consec_ok = ok ? Number(prev?.consec_ok || 0) + 1 : 0;
  let next = state;
  if (ok) next = state === "down" || state === "hidden"
    ? (consec_ok >= HEALTH_RETURN_THRESHOLD ? "up" : state) : "up";
  else next = consec_fail >= HEALTH_FAIL_THRESHOLD ? "down" : (state === "down" ? "down" : "degraded");
  return { state: next, consec_fail, consec_ok,
    visible: next !== "down" };
}
export function filterVisibleNumbers(numbers, visibilityByNumber) {
  return (numbers || []).filter((n) => {
    const v = visibilityByNumber?.[n.number] ?? visibilityByNumber?.get?.(n.number);
    return !v || (v.state !== "down" && v.state !== "hidden");
  });
}
// ---------- Number search (Eslam: «عدل اني اقدر ابحث عن الرقم») ----------
// Accepts +358..., 00358..., spaces/dashes/parens, Arabic-Indic digits.
export function normalizePhoneQuery(raw) {
  let digits = String(raw || "")
    .replace(/[٠-٩]/g, (d) => String("٠١٢٣٤٥٦٧٨٩".indexOf(d)))
    .replace(/[۰-۹]/g, (d) => String("۰۱۲۳۴۵۶۷۸۹".indexOf(d)))
    .replace(/\D/g, "");
  if (digits.startsWith("00")) digits = digits.slice(2);
  return digits.slice(0, 15);
}
// Calling code -> slug for the countries our sources carry. Longest
// prefix wins; 1 = US/Canada (US default, Canada checked via saved).
export const CALLING_CODE_SLUGS = {
  "1": ["US", "United States"], "44": ["UK", "United Kingdom"],
  "358": ["Finland", "Finland"], "31": ["Netherlands", "Netherlands"],
  "46": ["Sweden", "Sweden"], "49": ["Germany", "Germany"],
  "33": ["France", "France"], "32": ["Belgium", "Belgium"],
  "995": ["Georgia", "Georgia"], "34": ["Spain", "Spain"],
  "39": ["Italy", "Italy"], "48": ["Poland", "Poland"],
  "45": ["Denmark", "Denmark"], "47": ["Norway", "Norway"],
  "43": ["Austria", "Austria"], "41": ["Switzerland", "Switzerland"],
  "351": ["Portugal", "Portugal"], "353": ["Ireland", "Ireland"],
  "420": ["Czech", "Czechia"], "36": ["Hungary", "Hungary"],
  "40": ["Romania", "Romania"], "380": ["Ukraine", "Ukraine"],
  "7": ["Russia", "Russia"], "90": ["Turkey", "Turkey"],
  "61": ["Australia", "Australia"], "62": ["Indonesia", "Indonesia"],
  "91": ["India", "India"], "63": ["Philippines", "Philippines"],
  "84": ["Vietnam", "Vietnam"], "66": ["Thailand", "Thailand"],
  "60": ["Malaysia", "Malaysia"], "65": ["Singapore", "Singapore"],
  "81": ["Japan", "Japan"], "82": ["Korea", "Korea"],
  "86": ["China", "China"], "852": ["HongKong", "Hong Kong"],
  "55": ["Brazil", "Brazil"], "52": ["Mexico", "Mexico"],
  "20": ["Egypt", "Egypt"], "966": ["SaudiArabia", "Saudi Arabia"],
  "971": ["UAE", "UAE"], "972": ["Israel", "Israel"],
  "30": ["Greece", "Greece"], "27": ["SouthAfrica", "South Africa"],
  "234": ["Nigeria", "Nigeria"], "254": ["Kenya", "Kenya"],
  "92": ["Pakistan", "Pakistan"], "880": ["Bangladesh", "Bangladesh"],
};
export function guessSlugForNumber(number) {
  const digits = normalizePhoneQuery(number);
  for (let len = 3; len >= 1; len--) {
    const hit = CALLING_CODE_SLUGS[digits.slice(0, len)];
    if (hit) return { slug: hit[0], name: hit[1] };
  }
  return { slug: "International", name: "International" };
}
// Rank matches: exact first, then prefix, then contains; saved first.
export function rankSearchResults(results, query) {
  const score = (r) => (r.number === query ? 0 : r.number.startsWith(query) ? 1 : 2)
    - (r.saved ? 0.5 : 0);
  return [...results].sort((a, b) => score(a) - score(b)
    || a.number.length - b.number.length || a.number.localeCompare(b.number));
}

// ---------- Number checker (Eslam: «اداة فحص لفحص الأرقام») ----------
// A number can come back after days, sit quiet for a month, or be
// deleted from the source. Classify by latest-message age + existence.
export function ageHoursFromText(text) {
  const t = String(text || "").toLowerCase();
  if (/just now/.test(t)) return 0;
  const m = t.match(/(\d+)\s+(second|minute|hour|day|week|month|year)s?\s+ago/);
  if (!m) return null;
  const mult = { second: 1 / 3600, minute: 1 / 60, hour: 1, day: 24, week: 168, month: 720, year: 8760 };
  return Number(m[1]) * mult[m[2]];
}
export function classifyNumberCheck(result, now = Date.now()) {
  if (!result || result.notFound) {
    return { status: "gone", label: "❌ مش موجود عند المصدر، غالبًا اتمسح", age_hours: null };
  }
  if (result.gated) {
    return { status: "gated", label: "🔒 موجود بس رسائله محجوبة", age_hours: null };
  }
  const msgs = result.messages || [];
  if (!msgs.length) {
    return { status: "quiet", label: "💤 موجود بس مفيش رسائل لسه، ممكن يشتغل بعدين", age_hours: null };
  }
  const first = msgs[0];
  let age = first.ts ? Math.max(0, (now - first.ts) / 3600_000) : ageHoursFromText(first.time);
  if (age == null) return { status: "active", label: "✅ موجود ورسائله مقروءة، بس وقت آخر رسالة مش معروف من المصدر", age_hours: null };
  const ageText = age < 1 ? "من أقل من ساعة"
    : age < 24 ? `من ${Math.round(age)} ساعة`
    : age < 48 ? "من يوم" : `من ${Math.round(age / 24)} يوم`;
  if (age <= 48) return { status: "active", label: `✅ شغال، آخر رسالة ${ageText}`, age_hours: age };
  if (age <= 24 * 14) return { status: "slow", label: `🟡 هادي، آخر رسالة ${ageText}، ممكن يرجع يشتغل`, age_hours: age };
  return { status: "quiet", label: `💤 ساكت، آخر رسالة ${ageText}، ممكن يرجع بعد أيام أو يقعد شهر`, age_hours: age };
}


// ---------- Uber evidence check (Eslam: فحص الرقم على أوبر) ----------
// Honest, lawful: reads only the number's public inbox history that the
// checker already fetched. Never sends a code or touches Uber. Absence
// of Uber mail is NOT proof the number is accepted; a ban-looking mail
// may be about someone else who used this public number before.
export function classifyUberEvidence(messages, now = Date.now()) {
  const msgs = Array.isArray(messages) ? messages : [];
  const scanned = msgs.length;
  if (!scanned) return { uber_status: "uber_unknown",
    uber_label: "🚗 Uber: مش قادر أحكم، مفيش رسائل مقروءة على الرقم",
    evidence: { scanned: 0, uber_count: 0, code_count: 0, risk_count: 0 } };
  const isUber = (m) => /\buber\b/i.test(`${m.sender || ""} ${m.text || ""}`);
  const isEats = (m) => /uber\s*eats/i.test(`${m.sender || ""} ${m.text || ""}`);
  const riskRe = /account (has been )?(disabled|deactivated|suspended|permanently blocked)|permanently (blocked|deactivated|disabled)|can no longer use uber|no longer (eligible|able) to (use|drive|ride)|تم (حظر|إيقاف|تعطيل) حسابك|حسابك (محظور|موقوف)/i;
  const codeRe = /verification code|your (uber )?code|code is|رمز التحقق|كود التحقق/i;
  const ageOf = (m) => m.ts ? Math.max(0, (now - m.ts) / 3600_000) : ageHoursFromText(m.time);
  const uber = msgs.filter(isUber);
  const eats = uber.filter(isEats);
  const core = uber.filter((m) => !isEats(m));
  const risk = core.filter((m) => riskRe.test(m.text || ""));
  const codes = core.filter((m) => m.code || codeRe.test(m.text || ""));
  const ages = (list) => list.map(ageOf).filter((a) => a != null);
  const latestCodeAge = ages(codes).length ? Math.min(...ages(codes)) : null;
  const latestUberAge = ages(uber).length ? Math.min(...ages(uber)) : null;
  const ageText = (h) => h == null ? "من وقت مش معروف"
    : h < 1 ? "من أقل من ساعة" : h < 24 ? `من ${Math.round(h)} ساعة`
    : h < 48 ? "من يوم" : `من ${Math.round(h / 24)} يوم`;
  const evidence = { scanned, uber_count: uber.length, eats_count: eats.length,
    code_count: codes.length, risk_count: risk.length,
    latest_uber_age_hours: latestUberAge, latest_code_age_hours: latestCodeAge };
  if (risk.length) {
    const snippet = String(risk[0].text || "").replace(/\b\d{4,8}\b/g, "•••").slice(0, 140);
    return { uber_status: "uber_risk", evidence,
      uber_label: `🚗 Uber: 🔴 فيه رسالة حظر/إيقاف في سجل الرقم (${ageText(ageOf(risk[0]))}) — ممكن تكون عن حد استخدم الرقم قبلك: «${snippet}»` };
  }
  if (codes.length && latestCodeAge != null && latestCodeAge <= 48) {
    return { uber_status: "uber_code_recent", evidence,
      uber_label: `🚗 Uber: 🟠 كود Uber وصل ${ageText(latestCodeAge)} (${codes.length} كود في السجل) — غالبًا حد بيستخدم الرقم دلوقتي` };
  }
  if (codes.length) {
    return { uber_status: "uber_code_old", evidence,
      uber_label: `🚗 Uber: 🟡 الرقم اتستخدم مع Uber قبل كده، آخر كود ${ageText(latestCodeAge)} (${codes.length} كود في السجل)` };
  }
  if (uber.length) {
    return { uber_status: "uber_activity", evidence,
      uber_label: `🚗 Uber: 🔵 فيه ${uber.length} رسالة Uber من غير أكواد، آخرها ${ageText(latestUberAge)}` };
  }
  return { uber_status: "no_uber_evidence", evidence,
    uber_label: `🚗 Uber: ⚪ مفيش رسائل Uber في آخر ${scanned} رسالة اتقرت — ده مش ضمان إن Uber هيقبل الرقم` };
}

// Safe diagnostic from a login POST response: page title + visible
// error/alert text (or JSON error), secrets redacted, hard-truncated.
// Tells apart wrong password vs captcha vs extra verification.
export function parseLoginDiagnostic(body, secrets = []) {
  let text = String(body || "").slice(0, 500_000);
  const redact = (v) => {
    let out = cleanText(v).replace(/\s+/g, " ").trim();
    for (const secret of secrets) {
      if (secret && String(secret).length >= 4) out = out.split(String(secret)).join("[redacted]");
    }
    return out.replace(/[\w.+-]+@[\w-]+\.[\w.]+/g, "[email]").slice(0, 240);
  };
  const diag = { title: "", error: "", captcha: /recaptcha|hcaptcha|turnstile|captcha/i.test(text) };
  const title = text.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (title) diag.title = redact(stripTags(title[1])).slice(0, 120);
  try {
    const data = JSON.parse(text);
    const msg = data?.error?.message || data?.error || data?.message || data?.detail;
    if (typeof msg === "string" && msg) { diag.error = redact(msg); return diag; }
  } catch { /* HTML page */ }
  const candidates = [];
  const alertRe = /<(?:div|p|span|li)[^>]*(?:role=["']alert["']|class=["'][^"']*(?:alert|error|invalid|danger|warning|notice|toast)[^"']*["'])[^>]*>([\s\S]*?)<\/(?:div|p|span|li)>/gi;
  let m;
  while ((m = alertRe.exec(text))) {
    const t = redact(stripTags(m[1]));
    if (t.length >= 4) candidates.push(t);
  }
  if (!candidates.length) {
    const plain = stripTags(text);
    const hit = plain.split("\n").map((l) => l.trim()).find((l) =>
      /invalid|incorrect|wrong password|credentials|captcha|too many|verify your|verification required|blocked|not verified|activate|check your email/i.test(l) && l.length < 300);
    if (hit) candidates.push(redact(hit));
  }
  diag.error = [...new Set(candidates)].join(" | ").slice(0, 240);
  return diag;
}

async function smsCacheGet(env, key, maxAgeMs) {
  try {
    const row = await env.DB.prepare("SELECT payload, fetched_at FROM number_checks WHERE cache_key=?1").bind(key).first();
    if (row && Date.now() - Number(row.fetched_at) < maxAgeMs) return JSON.parse(row.payload);
  } catch { /* cache is best-effort */ }
  return null;
}
async function smsCacheSet(env, key, payload) {
  try {
    if (Math.random() < 0.02) {
      await env.DB.prepare("DELETE FROM number_checks WHERE fetched_at < ?1")
        .bind(Date.now() - 7 * 86400_000).run();
    }
    await env.DB.prepare(
      "INSERT INTO number_checks(cache_key, payload, fetched_at) VALUES(?1, ?2, ?3) ON CONFLICT(cache_key) DO UPDATE SET payload=excluded.payload, fetched_at=excluded.fetched_at"
    ).bind(key, JSON.stringify(payload), Date.now()).run();
  } catch { /* cache is best-effort */ }
}

async function smsSecretGet(env, key) {
  try {
    const row = await env.DB.prepare("SELECT value FROM worker_secrets WHERE key=?1").bind(key).first();
    return row?.value || "";
  } catch { return ""; }
}
async function smsSecretSet(env, key, value) {
  try {
    await env.DB.prepare(
      "INSERT INTO worker_secrets(key, value, created_at) VALUES(?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value=excluded.value, created_at=excluded.created_at"
    ).bind(key, value, Date.now()).run();
  } catch { /* best-effort */ }
}
// Saved receive-sms.cc account (Eslam: «اعمل ميل واحفظه وسجل الدخول بيه
// في كل مره يطلب»). Credentials come from Cloudflare env secrets
// SMS_ACCOUNT_EMAIL / SMS_ACCOUNT_PASSWORD, or the D1 worker_secrets row
// 'sms_account' (JSON) set through the admin endpoint. Never in code/Git.
async function smsAccount(env) {
  if (env.SMS_ACCOUNT_EMAIL && env.SMS_ACCOUNT_PASSWORD) {
    return { email: env.SMS_ACCOUNT_EMAIL, password: env.SMS_ACCOUNT_PASSWORD };
  }
  try {
    const raw = await smsSecretGet(env, "sms_account");
    const parsed = raw ? JSON.parse(raw) : null;
    if (parsed?.email && parsed?.password) return parsed;
  } catch { /* ignore */ }
  return null;
}
function cookieHeaderFrom(res, jar = new Map()) {
  const setCookies = typeof res.headers.getSetCookie === "function"
    ? res.headers.getSetCookie()
    : [res.headers.get("set-cookie")].filter(Boolean);
  for (const sc of setCookies) {
    const pair = String(sc).split(";")[0];
    const eq = pair.indexOf("=");
    if (eq > 0) jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
  }
  return jar;
}
const jarToHeader = (jar) => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");

// Pick the form that actually contains a password input (the first form
// on the page may be search / Google). Exported for tests.
export function parseLoginForm(html) {
  const forms = String(html || "").match(/<form\b[^>]*>[\s\S]*?<\/form>/gi) || [];
  const formHtml = forms.find((f) => /type=["']password["']/i.test(f)) || forms[0] || "";
  const actionMatch = formHtml.match(/<form\b[^>]*action=["']([^"']*)["']/i);
  const methodMatch = formHtml.match(/<form\b[^>]*method=["']([^"']*)["']/i);
  const inputs = [];
  for (const input of formHtml.matchAll(/<input\b[^>]*>/gi)) {
    const tag = input[0];
    const name = (tag.match(/name=["']([^"']+)["']/i) || [])[1];
    if (!name) continue;
    inputs.push({
      name,
      type: ((tag.match(/type=["']([^"']+)["']/i) || [])[1] || "text").toLowerCase(),
      value: (tag.match(/value=["']([^"']*)["']/i) || [])[1] || "",
    });
  }
  return { action: actionMatch?.[1] || "", method: (methodMatch?.[1] || "post").toLowerCase(), inputs,
    hasPassword: inputs.some((i) => i.type === "password") };
}


// Accept whatever the admin can copy: a bare "name=value; ..." string, a
// full "Cookie: ..." header from DevTools Network tab, a Set-Cookie line
// with attributes, or a JSON export from a cookie extension. Returns a
// clean Cookie header value or "" if nothing usable. Exported for tests.
export function normalizeCookieInput(raw) {
  let text = String(raw || "").trim().slice(0, 8000);
  if (!text) return "";
  text = text.replace(/^cookie:\s*/i, "").replace(/^set-cookie:\s*/i, "");
  const pairs = new Map();
  const attrs = new Set(["expires","path","domain","secure","httponly","samesite","max-age","priority","partitioned"]);
  const add = (name, value) => {
    name = String(name || "").trim(); value = String(value ?? "").trim().replace(/^"|"$/g, "");
    if (/^[A-Za-z0-9_\-.]+$/.test(name) && value && !attrs.has(name.toLowerCase())) pairs.set(name, value);
  };
  if (text.startsWith("[") || text.startsWith("{")) {
    try {
      const parsed = JSON.parse(text);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of list) {
        if (item && typeof item === "object" && item.name) add(item.name, item.value);
        else if (item && typeof item === "object") for (const [k, v] of Object.entries(item)) add(k, v);
      }
    } catch { /* fall through to text parsing */ }
  }
  if (!pairs.size) {
    for (const part of text.split(/[;\n]/)) {
      const eq = part.indexOf("=");
      if (eq > 0) add(part.slice(0, eq), part.slice(eq + 1));
    }
  }
  return [...pairs.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
}

// Probe a session cookie against a known gated Finland number page.
// Returns "ok" (messages readable), "expired" (still gated), or
// "unknown" (network/blocked — cannot judge).
async function testSmsSession(env, cookie) {
  for (const number of ["3584573988999", "3584573998776"]) {
    try {
      const { status, html } = await fetchSmsSite(`/Finland-Phone-Number/${number}`, env, cookie);
      if (status === 404) continue;
      const messages = parseNumberMessages(html);
      if (!messages.length) continue;
      return hasGatedMessages(messages) ? "expired" : "ok";
    } catch { /* try next probe number */ }
  }
  return "unknown";
}
async function saveSessionHealth(env, status) {
  await smsSecretSet(env, "sms_session_health", JSON.stringify({ status, at: Date.now() }));
}

// Log in to receive-sms.cc with the saved account and cache the session
// cookie in worker_secrets. Tries the HTML form first, then JSON API
// shapes, following redirects manually so cookies from every hop are
// kept. Records status-only diagnostics in worker_secrets
// 'sms_login_debug' (never credentials) for the admin endpoint.
async function smsLogin(env, force = false) {
  const account = await smsAccount(env);
  const debug = { at: Date.now(), account: !!account, steps: [] };
  if (!account) { await smsSecretSet(env, "sms_login_debug", JSON.stringify(debug)); return ""; }
  // Cooldown: a failed login retried on every gated request hammers the
  // site and can get the worker blocked. One attempt per 10 minutes
  // unless forced (admin saving fresh credentials).
  if (!force) {
    try {
      const prev = JSON.parse(await smsSecretGet(env, "sms_login_debug") || "null");
      if (prev?.at && Date.now() - prev.at < 10 * 60_000 &&
          !(prev.new_cookies || []).length) return "";
    } catch { /* ignore */ }
  }
  const jar = new Map();
  // Full browser-like headers (Gemini/ChatGPT diagnosis: datacenter-IP
  // bot checks + fingerprinting are the likeliest login blockers; match
  // the manual browser request as closely as fetch allows, and resend
  // every GET cookie with the POST via the jar).
  const baseHeaders = { "user-agent": SMS_UA,
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "en-US,en;q=0.9", "origin": SMS_BASE,
    "sec-fetch-dest": "document", "sec-fetch-mode": "navigate",
    "sec-fetch-site": "same-origin", "sec-fetch-user": "?1",
    "upgrade-insecure-requests": "1" };
  const post = async (url, body, contentType) => {
    let current = url, method = "POST", payload = body;
    for (let hop = 0; hop < 5; hop++) {
      const res = await fetch(current, {
        method, signal: AbortSignal.timeout(15000), redirect: "manual",
        headers: { ...baseHeaders, "referer": SMS_BASE + "/auth/login",
          ...(payload ? { "content-type": contentType } : {}),
          ...(jar.size ? { cookie: jarToHeader(jar) } : {}) },
        body: payload || undefined,
      });
      cookieHeaderFrom(res, jar);
      const loc = res.headers.get("location");
      debug.steps.push(`${method} ${new URL(current).pathname} -> ${res.status}${loc ? " loc=" + loc.slice(0, 80) : ""} cookies=${jar.size}`);
      const bodyText = (await res.text().catch(() => "")).slice(0, 500_000);
      if (!loc || res.status < 300 || res.status >= 400) {
        const diag = parseLoginDiagnostic(bodyText, [account.email, account.password]);
        if (diag.title || diag.error || diag.captcha) {
          debug.post_diag = { path: new URL(current).pathname, status: res.status, ...diag };
        }
        return res.status;
      }
      current = new URL(loc, SMS_BASE).toString();
      if (new URL(current).hostname !== "receive-sms.cc" && !new URL(current).hostname.endsWith(".receive-sms.cc")) return res.status;
      method = "GET"; payload = null;
    }
    return 0;
  };
  try {
    const pageRes = await fetch(SMS_BASE + "/auth/login", {
      signal: AbortSignal.timeout(15000), headers: baseHeaders, redirect: "follow",
    });
    cookieHeaderFrom(pageRes, jar);
    const pageHtml = (await pageRes.text()).slice(0, 500_000);
    const form = parseLoginForm(pageHtml);
    debug.steps.push(`GET /auth/login -> ${pageRes.status} form=${form.hasPassword ? "password" : "none"} action=${form.action || "(self)"} inputs=${form.inputs.map((i) => i.name).join(",")}`);
    debug.page = {
      scripts: [...pageHtml.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => m[1]).slice(0, 12),
      captcha: /captcha|turnstile|hcaptcha|recaptcha/i.test(pageHtml),
      csrf_meta: /csrf/i.test(pageHtml),
    };
    const anonCookies = new Set(jar.keys());
    if (form.hasPassword) {
      let action = form.action || "/auth/login";
      if (!/^https?:\/\//i.test(action)) action = SMS_BASE + (action.startsWith("/") ? action : "/" + action);
      if (new URL(action).hostname === "receive-sms.cc" || new URL(action).hostname.endsWith(".receive-sms.cc")) {
        const fields = new URLSearchParams();
        for (const input of form.inputs) {
          if (input.type === "hidden") fields.set(input.name, input.value);
          else if (input.type === "password" || /pass/i.test(input.name)) fields.set(input.name, account.password);
          else if (input.type === "email" || /mail|user|login/i.test(input.name)) fields.set(input.name, account.email);
          else if (input.type === "checkbox") fields.set(input.name, input.value || "on");
        }
        if (![...fields.keys()].some((k) => /pass/i.test(k))) fields.set("password", account.password);
        if (![...fields.keys()].some((k) => /mail|user|login/i.test(k))) fields.set("email", account.email);
        await post(action, fields.toString(), "application/x-www-form-urlencoded");
      }
    }
    // Multipart shape (some PHP/Laravel forms reject urlencoded), only
    // if the urlencoded attempt produced no new cookie.
    if (form.hasPassword && ![...jar.keys()].some((k) => !anonCookies.has(k))) {
      let action = form.action || "/auth/login";
      if (!/^https?:\/\//i.test(action)) action = SMS_BASE + (action.startsWith("/") ? action : "/" + action);
      if (new URL(action).hostname === "receive-sms.cc" || new URL(action).hostname.endsWith(".receive-sms.cc")) {
        const fd = new FormData();
        for (const input of form.inputs) {
          if (input.type === "hidden") fd.set(input.name, input.value);
          else if (input.type === "password" || /pass/i.test(input.name)) fd.set(input.name, account.password);
          else if (input.type === "email" || /mail|user|login/i.test(input.name)) fd.set(input.name, account.email);
          else if (input.type === "checkbox") fd.set(input.name, input.value || "on");
        }
        const boundary = "----rdb" + Math.random().toString(16).slice(2);
        let payload = "";
        for (const [k, v] of fd.entries()) payload += `--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`;
        payload += `--${boundary}--\r\n`;
        await post(action, payload, `multipart/form-data; boundary=${boundary}`);
      }
    }
    // JSON API shapes, only if the form produced no new cookie.
    if (![...jar.keys()].some((k) => !anonCookies.has(k))) {
      for (const path of ["/api/auth/login", "/auth/login", "/api/login"]) {
        await post(SMS_BASE + path, JSON.stringify({ email: account.email, password: account.password }), "application/json");
        if ([...jar.keys()].some((k) => !anonCookies.has(k))) break;
      }
    }
    const cookie = jarToHeader(jar);
    debug.new_cookies = [...jar.keys()].filter((k) => !anonCookies.has(k));
    // Only overwrite the stored session on a genuinely new cookie, so a
    // failed auto-login never destroys a manually saved browser session.
    if (cookie && debug.new_cookies.length) {
      // A new cookie is not proof of login: verify it actually ungates
      // messages before claiming the session works.
      const health = await testSmsSession(env, cookie);
      debug.session_health = health;
      if (health !== "expired") {
        await smsSecretSet(env, "sms_session", cookie);
        await saveSessionHealth(env, health);
      }
      await smsSecretSet(env, "sms_login_debug", JSON.stringify(debug));
      return health === "expired" ? "" : cookie;
    }
    await smsSecretSet(env, "sms_login_debug", JSON.stringify(debug));
    return "";
  } catch (e) {
    debug.error = String(e?.message || e).slice(0, 200);
    await smsSecretSet(env, "sms_login_debug", JSON.stringify(debug)).catch(() => {});
    return "";
  }
}

async function fetchSmsSite(path, env = null, cookieOverride = null) {
  let res;
  try {
    res = await fetch(SMS_BASE + path, {
      signal: AbortSignal.timeout(15000),
      headers: {
        "user-agent": SMS_UA,
        "accept": "text/html,application/xhtml+xml",
        "accept-language": "en-US,en;q=0.9",
        ...((cookieOverride || (env ? await smsSecretGet(env, "sms_session") : ""))
          ? { cookie: cookieOverride || await smsSecretGet(env, "sms_session") } : {}),
      },
      redirect: "follow",
    });
  } catch {
    throw Object.assign(new Error("مش قادر أوصل لموقع الأرقام دلوقتي، حاول تاني بعد شوية"), { status: 502 });
  }
  try {
    const finalHost = new URL(res.url).hostname;
    if (finalHost !== "receive-sms.cc" && !finalHost.endsWith(".receive-sms.cc")) {
      throw Object.assign(new Error("موقع الأرقام حوّل الطلب لمكان غير متوقع"), { status: 502 });
    }
  } catch (e) { if (e.status) throw e; }
  let html = "";
  if (res.body) {
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > 2_000_000) { await reader.cancel().catch(() => {}); break; }
      html += decoder.decode(value, { stream: true });
    }
    html += decoder.decode();
  } else {
    html = (await res.text()).slice(0, 2_000_000);
  }
  if (isSiteBlocked(html, res.status)) {
    throw Object.assign(new Error("موقع الأرقام حاجب طلبات السيرفر مؤقتًا، حاول تاني بعد شوية"), { status: 502, blocked: true });
  }
  return { status: res.status, html };
}

// Read a response body with a hard byte cap while streaming, instead of
// buffering an unbounded page and slicing after the fact.
export async function readTextCapped(res, cap = 2_000_000) {
  if (!res.body || typeof res.body.getReader !== "function") {
    return (await res.text()).slice(0, cap);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let total = 0, out = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > cap) {
      out += decoder.decode(value.subarray(0, value.length - (total - cap)), { stream: true });
      await reader.cancel().catch(() => {});
      break;
    }
    out += decoder.decode(value, { stream: true });
  }
  return out + decoder.decode();
}

async function fetchAsmsPage(path) {
  const res = await fetch("https://asms.ai" + path, {
    signal: AbortSignal.timeout(15000),
    headers: { "user-agent": SMS_UA, "accept": "text/html", "accept-language": "en-US,en;q=0.9" },
    redirect: "follow",
  });
  const finalHost = new URL(res.url).hostname;
  if (finalHost !== "asms.ai" && !finalHost.endsWith(".asms.ai")) {
    throw Object.assign(new Error("موقع الأرقام البديل حوّل الطلب لمكان غير متوقع"), { status: 502 });
  }
  return { status: res.status, html: await readTextCapped(res), finalUrl: res.url };
}
async function fetchReadablePage(host, path) {
  const res = await fetch(`https://${host}` + path, {
    signal: AbortSignal.timeout(15000),
    headers: { "user-agent": SMS_UA, "accept": "text/html", "accept-language": "en-US,en;q=0.9" },
    redirect: "follow",
  });
  const finalHost = new URL(res.url).hostname;
  if (finalHost !== host && !finalHost.endsWith("." + host)) {
    throw Object.assign(new Error("مصدر الأرقام حوّل الطلب لمكان غير متوقع"), { status: 502 });
  }
  return { status: res.status, html: await readTextCapped(res) };
}

// tempsmsonline.com mirrors the same number pool receive-sms.cc gates
// behind login, with inboxes readable publicly (verified 2026-12-23 on
// gated Finland numbers incl. Uber codes). Parser exported for tests.
export function parseTsoMessages(html, now = Date.now()) {
  const messages = [];
  const blocks = String(html || "").split(/<div class="app-msg-card/).slice(1);
  for (const block of blocks) {
    const content = (block.match(/<div class="message-content[^"]*">([\s\S]*?)<\/div>/) || [])[1];
    if (!content) continue;
    const text = stripTags(content);
    if (!text) continue;
    const sender = stripTags((block.match(/href="\/messages\/[^"]*"[^>]*>([\s\S]*?)<\/a>/) || [])[1] || "") || "SMS";
    const timeRaw = (block.match(/data-sms-time="([^"]+)"/) || [])[1] || "";
    const ts = timeRaw ? Date.parse(timeRaw.replace(" ", "T") + "Z") || 0 : 0;
    const otp = (block.match(/copy-otp-btn[^>]*data-copy-value="([^"]+)"/) || [])[1] || "";
    messages.push({ sender, time: ts ? relativeTimeText(new Date(ts).toISOString(), now) : timeRaw,
      ts, text, code: otp || extractSmsCode(text) });
  }
  return messages;
}
async function fetchTsoMessages(number) {
  try {
    const { status, html } = await fetchReadablePage("tempsmsonline.com", `/number/${number}/`);
    if (status === 404) return null;
    const messages = parseTsoMessages(html);
    return messages.length ? messages : null;
  } catch { return null; }
}

async function fetchRsaMessages(number) {
  try {
    const { status, html } = await fetchReadablePage("receive-sms.app", `/number/${number}`);
    if (status === 404) return null;
    const messages = parseRsaMessages(html);
    return messages.length ? messages : null;
  } catch { return null; }
}
async function fetchFpnMessages(slug, number) {
  const cc = slug === "Canada" ? "ca" : "us";
  const local = number.startsWith("1") && number.length === 11 ? number.slice(1) : number;
  try {
    const { status, html } = await fetchReadablePage("freephonenum.com", `/${cc}/receive-sms/${local}`);
    if (status === 404) return null;
    const messages = parseFpnMessages(html);
    return messages.length ? messages : null;
  } catch { return null; }
}
async function fetchAsmsMessages(number) {
  try {
    const { status, html, finalUrl } = await fetchAsmsPage(`/number/${number}`);
    if (status === 404) return null;
    // US asms numbers redirect /number/<n> -> /united-states (no inbox
    // there); parsing that country page yielded 0 messages and the
    // number was wrongly declared gone. Treat redirect-away as miss so
    // other readable sources get their chance.
    if (finalUrl && !new URL(finalUrl).pathname.includes(`/number/${number}`)) return null;
    const messages = parseAsmsMessages(html);
    return messages.length ? messages : null;
  } catch { return null; }
}


// Try every readable source in parallel, first with messages wins.
// A single source missing a number (e.g. asms US redirect) must never
// declare it gone while another source has it.
// Resolve with the first non-null job result; null only when every job
// misses/fails. Waiting for all sources made the checker as slow as the
// slowest source even when a fast source already had the messages.
export function firstHit(jobs) {
  return new Promise((resolve) => {
    let pending = jobs.length;
    if (!pending) return resolve(null);
    for (const job of jobs) {
      Promise.resolve(job).then(
        (v) => { if (v) resolve(v); else if (--pending === 0) resolve(null); },
        () => { if (--pending === 0) resolve(null); }
      );
    }
  });
}
async function fetchReadableAny(slug, number, exclude = "") {
  const jobs = [];
  if (exclude !== "tso") jobs.push(fetchTsoMessages(number).then((m) => m && { messages: m, source: "tso" }));
  if (exclude !== "asms") jobs.push(fetchAsmsMessages(number).then((m) => m && { messages: m, source: "asms" }));
  if (exclude !== "rsa") jobs.push(fetchRsaMessages(number).then((m) => m && { messages: m, source: "rsa" }));
  if (exclude !== "fpn" && (slug === "US" || slug === "Canada")) {
    jobs.push(fetchFpnMessages(slug, number).then((m) => m && { messages: m, source: "fpn" }));
  }
  return firstHit(jobs);
}
// Health of every external numbers source, probed in parallel with a
// short timeout and cached in D1 for 5 minutes so the admin check is
// cheap and a dead source is visible instead of silently slowing calls.
const SOURCE_PROBES = [
  ["receive-sms.cc", "https://receive-sms.cc/"],
  ["tempsmsonline.com", "https://tempsmsonline.com/"],
  ["asms.ai", "https://asms.ai/"],
  ["receive-sms.app", "https://receive-sms.app/"],
  ["freephonenum.com", "https://freephonenum.com/"],
];
export async function probeSources(fetchImpl = fetch) {
  return Promise.all(SOURCE_PROBES.map(async ([name, url]) => {
    const started = Date.now();
    try {
      const res = await fetchImpl(url, {
        signal: AbortSignal.timeout(8000), redirect: "follow",
        headers: { "user-agent": SMS_UA, "accept": "text/html" },
      });
      const ok = res.status >= 200 && res.status < 400;
      return { source: name, ok, status: res.status, ms: Date.now() - started };
    } catch (e) {
      return { source: name, ok: false, status: 0, ms: Date.now() - started,
        error: String(e?.name || e).slice(0, 60) };
    }
  }));
}
const SOURCE_TAG_BY_HOST = { "receive-sms.cc": "receive", "tempsmsonline.com": "tso",
  "asms.ai": "asms", "receive-sms.app": "rsa", "freephonenum.com": "fpn" };
async function recordSourceHealth(env, tag, ok, detail = "") {
  await ensureDb(env);
  const prev = await env.DB.prepare("SELECT * FROM source_health WHERE source=?1").bind(tag).first().catch(() => null);
  const next = nextHealthState(prev, ok);
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO source_health(source,state,consec_fail,consec_ok,last_ok_at,last_fail_at,last_checked_at,detail)
     VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
     ON CONFLICT(source) DO UPDATE SET state=excluded.state,consec_fail=excluded.consec_fail,
       consec_ok=excluded.consec_ok,last_checked_at=excluded.last_checked_at,detail=excluded.detail,
       last_ok_at=CASE WHEN ?5>0 THEN ?5 ELSE source_health.last_ok_at END,
       last_fail_at=CASE WHEN ?6>0 THEN ?6 ELSE source_health.last_fail_at END`
  ).bind(tag, next.state, next.consec_fail, next.consec_ok, ok ? now : 0, ok ? 0 : now, now, String(detail).slice(0, 120)).run().catch(() => {});
  return next;
}
async function downSources(env) {
  await ensureDb(env);
  const rows = await env.DB.prepare("SELECT source FROM source_health WHERE state='down'").all().catch(() => ({ results: [] }));
  return new Set((rows.results || []).map((r) => r.source));
}
async function recordNumberVisibility(env, number, slug, source, ok, activity = "") {
  if (!number) return null;
  await ensureDb(env);
  const prev = await env.DB.prepare("SELECT * FROM number_visibility WHERE number=?1").bind(number).first().catch(() => null);
  const next = nextHealthState(prev ? { ...prev, state: prev.state === "hidden" ? "down" : prev.state } : null, ok);
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO number_visibility(number,country_slug,source,state,consec_fail,consec_ok,last_seen_at,last_ok_at,last_fail_at,last_checked_at,last_activity_text)
     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?7,?10)
     ON CONFLICT(number) DO UPDATE SET country_slug=CASE WHEN excluded.country_slug<>'' THEN excluded.country_slug ELSE number_visibility.country_slug END,
       source=CASE WHEN excluded.source<>'' THEN excluded.source ELSE number_visibility.source END,
       state=excluded.state,consec_fail=excluded.consec_fail,consec_ok=excluded.consec_ok,
       last_checked_at=excluded.last_checked_at,
       last_seen_at=CASE WHEN ?8>0 THEN ?8 ELSE number_visibility.last_seen_at END,
       last_ok_at=CASE WHEN ?8>0 THEN ?8 ELSE number_visibility.last_ok_at END,
       last_fail_at=CASE WHEN ?9>0 THEN ?9 ELSE number_visibility.last_fail_at END,
       last_activity_text=CASE WHEN excluded.last_activity_text<>'' THEN excluded.last_activity_text ELSE number_visibility.last_activity_text END`
  ).bind(number, slug || "", source || "", next.state === "down" ? "hidden" : next.state,
    next.consec_fail, next.consec_ok, now, ok ? now : 0, ok ? 0 : now, String(activity || "").slice(0, 80)).run().catch(() => {});
  return next;
}
async function hiddenNumbers(env, numbers) {
  if (!numbers?.length) return new Set();
  await ensureDb(env);
  const marks = numbers.map((_, i) => `?${i + 1}`).join(",");
  const rows = await env.DB.prepare(
    `SELECT number FROM number_visibility WHERE state='hidden' AND number IN (${marks})`
  ).bind(...numbers).all().catch(() => ({ results: [] }));
  return new Set((rows.results || []).map((r) => r.number));
}
// Periodic recheck: probe sources, and re-probe hidden numbers so one
// that works again returns by itself after 2 consecutive successes.
export async function runNumbersLifecycle(env) {
  await ensureDb(env);
  const sources = await probeSources();
  for (const x of sources) await recordSourceHealth(env, SOURCE_TAG_BY_HOST[x.source] || x.source, x.ok, `http ${x.status}`);
  const hidden = await env.DB.prepare(
    "SELECT number,country_slug,source FROM number_visibility WHERE state='hidden' ORDER BY last_checked_at ASC LIMIT 20"
  ).all().catch(() => ({ results: [] }));
  let revived = 0;
  for (const row of hidden.results || []) {
    const hit = await fetchReadableAny(row.country_slug || "US", row.number).catch(() => null);
    const next = await recordNumberVisibility(env, row.number, row.country_slug, hit?.source || row.source,
      !!hit, hit?.messages?.[0]?.time || "");
    if (next?.visible) revived++;
  }
  return { sources, hidden_checked: (hidden.results || []).length, revived };
}
async function numbersHealth(env, force = false) {
  const key = "health:sources";
  if (!force) {
    const cached = await smsCacheGet(env, key, 5 * 60_000);
    if (cached) return cached;
  }
  const sources = await probeSources();
  for (const x of sources) {
    const next = await recordSourceHealth(env, SOURCE_TAG_BY_HOST[x.source] || x.source, x.ok, `http ${x.status}`);
    x.state = next.state; x.visible = next.visible;
  }
  const result = { ok: sources.some((x) => x.ok), checked_at: Date.now(), sources };
  await smsCacheSet(env, key, result);
  return result;
}
// Daily maintenance: drop stale cache rows and enforce latest-10 per
// recipient even if a store path ever missed pruning. Never deletes
// addresses, users, or saved numbers.
export async function runCleanup(env) {
  await ensureDb(env);
  const cache = await env.DB.prepare("DELETE FROM number_checks WHERE fetched_at < ?1")
    .bind(Date.now() - 7 * 86400_000).run();
  const msgs = await env.DB.prepare(
    `DELETE FROM messages WHERE id IN (
       SELECT id FROM (
         SELECT id, ROW_NUMBER() OVER (PARTITION BY recipient ORDER BY received_at DESC, id DESC) AS rn
         FROM messages
       ) WHERE rn > ${MAX_PER_ADDRESS}
     )`
  ).run();
  return { cache_deleted: cache?.meta?.changes ?? null, messages_deleted: msgs?.meta?.changes ?? null };
}
async function fetchNumberPage(env, slug, number, page = 1, maxAgeMs = 30_000, source = "") {
  const key = `messages:v3:${source || "auto"}:${slug}:${number}:${page}`;
  const cached = await smsCacheGet(env, key, maxAgeMs);
  if (cached) return cached;
  if ((source === "rsa" || source === "fpn" || source === "asms") && page === 1) {
    const first = source === "rsa" ? await fetchRsaMessages(number)
      : source === "fpn" ? await fetchFpnMessages(slug, number)
      : await fetchAsmsMessages(number);
    const hit = first ? { messages: first, source } : await fetchReadableAny(slug, number, source);
    const result = hit
      ? { valid: true, messages: hit.messages, source: hit.source }
      : { valid: false, notFound: true, messages: [], error: "الرقم ده مش موجود على مصادر الأرقام المقروءة" };
    await smsCacheSet(env, key, result);
    await smsCacheSet(env, `check:${slug}:${number}`, { valid: result.valid, notFound: !!result.notFound });
    return result;
  }
  const path = page > 1
    ? `/${slug}-Phone-Number/${number}_${page}.html`
    : `/${slug}-Phone-Number/${number}`;
  let { status, html } = await fetchSmsSite(path, env);
  let messages = parseNumberMessages(html);
  if (hasGatedMessages(messages)) {
    // Message bodies now require a logged-in account. Log in with the
    // saved account (refreshing the session) and retry once.
    const cookie = await smsLogin(env);
    if (cookie) {
      ({ status, html } = await fetchSmsSite(path, env, cookie));
      messages = parseNumberMessages(html);
    }
  }
  let result;
  if (isNumberNotFound(html, status)) {
    // Not on receive-sms.cc may still be live on asms (saved asms numbers
    // reopen without a source tag): try it before declaring 404/blocking.
    const hit = page === 1 ? await fetchReadableAny(slug, number) : null;
    const fallback = hit?.messages || null;
    const fbSource = hit?.source || "asms";
    result = fallback
      ? { valid: true, messages: fallback, source: fbSource }
      : { valid: false, notFound: true, messages: [], error: "الرقم ده مش موجود على الموقع" };
  } else if (hasGatedMessages(messages)) {
    await saveSessionHealth(env, "expired").catch(() => {});
    // Still gated, fully or partially: merge readable messages from the
    // public fallback pool (any page — tempsmsonline has no pagination,
    // so its full list also covers older pages) with whatever the old
    // source already showed readable, and say plainly how many stayed
    // gated instead of pretending full coverage.
    const hit = await fetchReadableAny(slug, number);
    const merged = mergeReadableMessages(messages, hit?.messages || []);
    const stillGated = gatedCount(messages);
    if (merged.length) {
      result = { valid: true, messages: merged, source: hit?.source || "receive",
        gated_count: stillGated,
        ...(hit && merged.length <= (hit.messages || []).length ? {} : { merged: true }) };
    } else {
      result = { valid: true, gated: true, gated_count: stillGated,
        messages: messages.map((m) => ({
          ...m, code: "",
          text: "محتوى الرسالة محجوب من موقع الأرقام لحد ما يتسجل دخول بالحساب المحفوظ",
        })) };
    }
  } else {
    const titleOk = new RegExp(`\\+?${number}\\s+Receive SMS`, "i").test(html);
    result = { valid: titleOk || messages.length > 0, messages };
    if (!result.valid) result.error = "مش قادر أقرأ صفحة الرقم، يمكن شكل الموقع اتغير";
  }
  // Never cache a gated result: the next request should retry the login.
  if (!result.gated) await smsCacheSet(env, key, result);
  if (page === 1) await smsCacheSet(env, `check:${slug}:${number}`, { valid: result.valid, notFound: !!result.notFound });
  return result;
}

function messageHash(msg) {
  if (!msg) return "";
  let h = 0;
  const s = `${msg.sender}|${msg.time}|${msg.text}`;
  for (let i = 0; i < s.length; i++) h = ((h << 5) - h + s.charCodeAt(i)) | 0;
  return String(h);
}

async function translateTextArabic(source) {
  const chunks = [];
  let rest = cleanText(source).slice(0, 8000);
  while (rest.length > 450) {
    let cut = rest.lastIndexOf("\n", 450);
    if (cut < 200) cut = rest.lastIndexOf(" ", 450);
    if (cut < 200) cut = 450;
    chunks.push(rest.slice(0, cut));
    rest = rest.slice(cut).trimStart();
  }
  if (rest) chunks.push(rest);
  const parts = [];
  for (const chunk of chunks) {
    const apiUrl = "https://api.mymemory.translated.net/get?q="
      + encodeURIComponent(chunk) + "&langpair=en|ar";
    const res = await fetch(apiUrl, { signal: AbortSignal.timeout(15000) });
    if (!res.ok) throw new Error("translate http " + res.status);
    const data = await res.json();
    const translated = data?.responseData?.translatedText;
    if (!translated || String(data.responseStatus) !== "200") throw new Error("translate api error");
    parts.push(cleanText(translated));
  }
  return parts.join("\n\n");
}

// ---------- Web Push (RFC 8291/8292, no dependencies) ----------
// VAPID keys: env secrets win when set (VAPID_PUBLIC_KEY = base64url
// uncompressed P-256 point, VAPID_PRIVATE_KEY = base64url 32-byte scalar,
// VAPID_SUBJECT = mailto:...). Otherwise the worker generates its own pair
// on first use and stores it in the worker_secrets D1 table, so deploys
// never need the private key pasted anywhere. The private key is never
// returned by any API or written to logs; only the public key leaves here.
const vapidCache = new WeakMap(); // DB -> Promise<{publicKey, privateKey}>

function validVapidKeys(k) {
  try {
    return Boolean(k && typeof k.publicKey === "string" && typeof k.privateKey === "string"
      && b64urlDecode(k.publicKey).length === 65 && b64urlDecode(k.publicKey)[0] === 4
      && b64urlDecode(k.privateKey).length === 32);
  } catch { return false; }
}

async function generateVapidKeys() {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return { publicKey: b64url(pub), privateKey: jwk.d };
}

async function loadOrCreateVapidKeys(env) {
  const read = async () => {
    const row = await env.DB.prepare(
      "SELECT value FROM worker_secrets WHERE key='vapid_keys'").first();
    if (!row) return null;
    try {
      const parsed = JSON.parse(row.value);
      return validVapidKeys(parsed) ? { keys: parsed, raw: row.value } : { keys: null, raw: row.value };
    } catch { return { keys: null, raw: row.value }; }
  };
  const existing = await read();
  if (existing?.keys) return existing.keys;
  const fresh = await generateVapidKeys();
  const value = JSON.stringify(fresh);
  if (!existing) {
    // INSERT OR IGNORE + re-read: if another isolate raced us, its row
    // wins and we use that pair, so subscriptions never see two keys.
    await env.DB.prepare(
      "INSERT OR IGNORE INTO worker_secrets(key, value, created_at) VALUES('vapid_keys', ?1, ?2)"
    ).bind(value, Date.now()).run();
  } else {
    // Corrupt row: replace only if it is still the exact value we read.
    await env.DB.prepare(
      "UPDATE worker_secrets SET value=?1, created_at=?2 WHERE key='vapid_keys' AND value=?3"
    ).bind(value, Date.now(), existing.raw).run();
  }
  const stored = await read();
  if (stored?.keys) return stored.keys;
  throw new Error("vapid keys unavailable");
}

function getVapidKeys(env) {
  if (env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY) {
    return Promise.resolve({ publicKey: env.VAPID_PUBLIC_KEY, privateKey: env.VAPID_PRIVATE_KEY });
  }
  let p = vapidCache.get(env.DB);
  if (!p) {
    p = loadOrCreateVapidKeys(env);
    p.catch(() => { if (vapidCache.get(env.DB) === p) vapidCache.delete(env.DB); });
    vapidCache.set(env.DB, p);
  }
  return p;
}
function concatBytes(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
async function hmacBytes(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, dataBytes));
}
async function hkdfExpand(prk, info, length) {
  const out = [];
  let prev = new Uint8Array(0);
  for (let i = 1; out.reduce((n, p) => n + p.length, 0) < length; i++) {
    prev = await hmacBytes(prk, concatBytes(prev, info, new Uint8Array([i])));
    out.push(prev);
  }
  return concatBytes(...out).slice(0, length);
}
async function vapidJwt(env, keys, endpoint) {
  const pub = b64urlDecode(keys.publicKey);
  const jwk = {
    kty: "EC", crv: "P-256",
    x: b64url(pub.slice(1, 33)), y: b64url(pub.slice(33, 65)),
    d: keys.privateKey,
  };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const header = b64url(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payload = b64url(enc.encode(JSON.stringify({
    aud: new URL(endpoint).origin,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: env.VAPID_SUBJECT || "mailto:admin@outlooka.shop",
  })));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(`${header}.${payload}`));
  return `${header}.${payload}.${b64url(sig)}`;
}
// Encrypt payload for one subscription (aes128gcm content encoding).
export async function encryptPushPayload(sub, payloadText) {
  const uaPublic = b64urlDecode(sub.p256dh);
  const authSecret = b64urlDecode(sub.auth);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, eph.privateKey, 256));
  const prkKey = await hmacBytes(authSecret, shared);
  const keyInfo = concatBytes(enc.encode("WebPush: info"), new Uint8Array([0]), uaPublic, asPublic);
  const ikm = (await hmacBytes(prkKey, concatBytes(keyInfo, new Uint8Array([1])))).slice(0, 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk = await hmacBytes(salt, ikm);
  const cek = await hkdfExpand(prk, concatBytes(enc.encode("Content-Encoding: aes128gcm"), new Uint8Array([0])), 16);
  const nonce = await hkdfExpand(prk, concatBytes(enc.encode("Content-Encoding: nonce"), new Uint8Array([0])), 12);
  const aesKey = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  const plaintext = concatBytes(enc.encode(payloadText), new Uint8Array([2])); // padding delimiter
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, aesKey, plaintext));
  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096);
  return concatBytes(salt, rs, new Uint8Array([asPublic.length]), asPublic, cipher);
}
async function sendPush(env, keys, sub, payloadObj) {
  const body = await encryptPushPayload(sub, JSON.stringify(payloadObj));
  const res = await fetch(sub.endpoint, {
    method: "POST",
    headers: {
      "content-encoding": "aes128gcm",
      "content-type": "application/octet-stream",
      ttl: "3600",
      urgency: "high",
      authorization: `vapid t=${await vapidJwt(env, keys, sub.endpoint)}, k=${keys.publicKey}`,
    },
    body,
    signal: AbortSignal.timeout(5000),
  });
  return res.status;
}
// Notify the address owner only. Best-effort: never throws into mail flow.
async function notifyOwner(env, ownerId, payloadForSub) {
  if (ownerId == null) return { sent: 0 };
  let keys;
  try { keys = await getVapidKeys(env); } catch { return { sent: 0 }; }
  if (rateLimited("push:" + ownerId, 60, 3600_000)) return { sent: 0, limited: true };
  const owner = await env.DB.prepare("SELECT disabled FROM users WHERE id=?1").bind(ownerId).first();
  if (!owner || owner.disabled) return { sent: 0 };
  const rows = await env.DB.prepare(
    "SELECT id, endpoint, p256dh, auth, show_code FROM push_subscriptions WHERE user_id=?1"
  ).bind(ownerId).all();
  let sent = 0;
  for (const sub of rows.results || []) {
    try {
      const status = await sendPush(env, keys, sub, payloadForSub(sub));
      if (status === 404 || status === 410) {
        await env.DB.prepare("DELETE FROM push_subscriptions WHERE id=?1").bind(sub.id).run();
      } else if (status >= 200 && status < 300) {
        sent++;
        await env.DB.prepare("UPDATE push_subscriptions SET last_ok_at=?1 WHERE id=?2")
          .bind(Date.now(), sub.id).run().catch(() => {});
      }
    } catch { /* one dead device must not block the rest */ }
  }
  return { sent };
}
function newMailPayload(msg, recipient, showCode) {
  const sender = cleanText(msg.sender || "مرسل غير معروف").slice(0, 80);
  let body = `${sender}\nإلى: ${recipient}`;
  if (showCode && msg.code) body += `\nالكود: ${msg.code}`;
  return {
    title: "📩 رسالة جديدة — RDB",
    body,
    tag: "rdb-mail-" + recipient,
    url: "/?view=inbox" + (msg.id ? "&msg=" + msg.id : ""),
  };
}
function validPushSubscription(body) {
  const endpoint = String(body?.endpoint || "");
  const p256dh = String(body?.keys?.p256dh || "");
  const auth = String(body?.keys?.auth || "");
  try {
    const u = new URL(endpoint);
    if (u.protocol !== "https:" || endpoint.length > 1000) return null;
    if (b64urlDecode(p256dh).length !== 65 || b64urlDecode(auth).length < 16) return null;
  } catch { return null; }
  return { endpoint, p256dh, auth, showCode: body.show_code ? 1 : 0 };
}

// ---------- PWA assets ----------
const ICON_192_B64 = "iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAYAAABS3GwHAAAD7klEQVR42u3bMU4cQRhEYW9rJJwQEK5EQuSMG/ggzn0FQiJCruDcB+EGZEQkSHsFMhythJAtDfLsTP9d30uc7k7X66qxlt3ZxfnbFyCU5hGAAAABAAIABAAIABAAIABAAIAAwGBMlT/8/vHWCXbC4fqu5OfeVfktkLCTIk4AoSdDpACCT4RIAQSfCJECCD4RIgUQfGwtQhN+JM/f1RtA8NFTGzThR3IbNOFHsgRN+JEsQRN+JEvQhB/JEjThR7IETfiRLEETfiRL0IQfyRL4k0hE03q0Elgrb034kSyBCQQTyO2P1BbQANAAbn+ktoAGgAZw+yO1BTQANIDbH6ktoAGgAQACmD8InEEaABoAIABAAIAAXoAR8yKsAaABAAIABAAIABAAIABAAIAAAAEAAgAEAAgAlGca4Us8X944yQ24erkngODncnz+lUWYBB/JIpR7Bzj8+CVxziZTgOMD/vr9m7R1xvFMqkkwVX/grw9P0tfBOVSlTAP862bRBv2Fv1ILtMrhf38QROjr5q8iQQkB9r9/RtRxleDPec5zz4wAM3l9eJq190mw7d6fe04E+A8RlrqlsOytX/E/JEr+Fkgb9HXrVw1/WQE+2wYweYYUwCQyeeIFMInc+vECaIN1wz8Sw/1BzNwDIkHm5BleAJPI5IkXwCQyeQigDUweAmgDk4cAXpBNHgIkTyKThwCxk8jkIUBkG7j1CbB4G4x06ws/AYacRCYPASInkclDgNg2cOsTYBMJemgDtz4BIieRyUOA2Elk8hAgtg3c+gSIbAOThwCxL8gmDwFiJ5FbnwCRk8jkIUBsG5g8BBi6Ddz6BDCJPgTdLzgJEDuJTB4CmERufQKkSuDWJ4BJ5NYngDYQ/rWZPIJtJPjb9hd8DRAnwsd/QYBYCUAAgAAAAQACAAQACAAQACAAQACAAAABAAIABAAIABAAGE2Aq5d7p+WsNAAQK4AWcEYaAEgWQAs4myWZKj/o58sbqRP8PAGIIPgEMIvgJRggAEAAgAAAAQACAAQACAAQACAAQACAAAABAAKAAPM5XN95Yuiez+RUA0ADAAQACAAQwIswIl6ANQA0gEcAAphBCJw/GgAaYE3bgJ5ufw0ADbCFdUAPt78GgAbY0j5g6/xpAGgALYDE23/RBiABqoXfBIIJ1KOVwFo5az1/OODU+WoVPiRwqly1Sh8Wwl9GABKgQo5a5Q8P4e9eABKg59y0kb4MhL9bAUiAHnOyO7s4f9viS+4fb500Nr8gW9KXhfB30wDaAD1chF0IQATBJwARBJ8ARBB8ApBB6AlACmEnAHBi/EkkCAAQACAAQACAAAABAAIABACG5A+WYxxxAoN9MQAAAABJRU5ErkJggg==";
const ICON_512_B64 = "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAYAAAD0eNT6AAANVUlEQVR42u3cPW5U3baG0e1SSXbiwKElEiJn9MANIacLhESEdIGchrgHZI5IkNwFZyZAlixjoFx/a675jpFc6ep+OveUd635rLnrnJPTi/OHBQCIsvIRAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAABAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAA+7b2EfDU5fdPPgRo7O7dZx8Cy7Isy8npxfmDj8GABxAIAgDDHkAUCAAMfABBIAAw8AEEgQDA0AcQAwIAQx9ADAgADH0AMSAAMPgBIYAAwNAHxAACwOAHEAIIAIMfQAggAAx+ACGAADD4AYQAAsDgBxACvMLKR2D4AzhPbQDwoALYBggADH4AIdCRVwCGP4Bz1wYADyCAbYANAIY/gPNYAOBhA3Au9+AVgAcMoBWvBGwADH8A5zUCwMME4NzmkVcAHiCA1rwSsAEw/AGc5wgADwuAc10A4CEBcL4LAA8HAM55AeChAMB5LwA8DAA49wWAhwAA578A8McHwBwQAP7oAJgHAsAfGwBzQQD4IwNgPggAf1wAzAkB4I8KgHkhAPwxATA3BIA/IgDmhwAw/AEwRwQAAJAXAG7/AJgnYQFg+ANgroQFgOEPgPkSugEAAIICwO0fAHMmLAAMfwDMm7AAMPwBMHdCNwAAQFAAuP0DYP6EBYDhD4A5FLoBAACCAsDtHwDzyAYAAOgeAG7/AJhLYQFg+ANgPoVuAACAoABw+wfAnLIBAAC6B4DbPwDmlQ0AANA9ANz+AbAFsAEAALoHgNs/ALYANgAAQPcAcPsHwBbABgAAEAAAQLsAsP4HoIOq88wGAABsANQSACTMNRsAALABAAAEwADW/wB0VG2+2QAAgA0AACAAjsz6H4DOKs05GwAAsAEAAATAEVn/A5CgyryzAQAAGwAAQAAAAALgULz/ByBJhblnAwAANgAAgAAAAATAIXj/D0Ci0fPPBgAAbAAAAAEAAAgAAEAA7MwPAAFINnIO2gAAgA0AACAAAAABAAAIAABAAAAAAgAAEADP+e8AAIBx89AGAABsAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAgAAAAHa39hHw3I83H30I0Mzbn198CAgADHxI/54LAgSAAwEI/v4LAQGAwQ8IAQQABj8gBOjMfwrA8AdwVggAfKEBZ4YzQwDgiww4OxAAzOHu/VdfYEAEIAASh//j/wTYNQKcJwKAyZxdXy1n11c+CGCnc8SlQgAwye3/b19ggF0uECJAADDR8LcNALa99SMAmHz4+2ID2976dzlvEACoe6DRuSACBACT3f5fW/qA4S8CBACNhr9tALCPi4AIEACEHwJAxq1fBAgAmtz+bQPA8EcAED78HQyQMfgP8R23BRAATD78D31IAH1v/SJAAODAAAJu/SJAANDs9m8bACJ+W5ffPvjQBQDdvlwiAAz/f51Nhr8AoPEXTQTAHIP/2MMfAUDANsArAXDrX5Zlub+5NfwFACMj4P7m1jYADP6jD38EAAWMjAAhADm3fsNfACACbAMgbPjf39wa/gKAyhHglQBkDH4rfwQAZb6sXglAv9g2/Pta+wh6R8CIgXx2feXQAIMfGwBsAwDDHwFATASMOLjA8N/trDD8BQANI8APBGGuwe+HfggApv+SeyUAdaPZ8BcA2AbYBkDQ8LfyFwDYBtgGQIHBb+WPACDiEBAB4NaPAGBwBHglAG79CABsA1ofgpB26zf8EQDYBkDY8LfyRwBgGwAFBr+VPwIAEWAbgFu/Wz8CgLoR4JUAuPUjALANaH14wswRa/gjALANgKDhb+WPAMA2AAoMfit/BAAiwDYAt37Dn5LWPgJ2PXxGDOSz6yuHHwY/2ACQuA3wSgDDHwQABSLADwQx/Ht+xxAAYBsAix/6IQCg3GElAuj2jBn+CACmiwCvBDD85/wOIQBg2tuLVwLM/DwZ/AgAbANsA3DrBwGAbYBtAG79IAAQAbYBtHhWDH8EADER4JUAhr+VPwIA24CjH/BCgNHPhcGPAMA2wDYAt34QANgGiADc+kEAIALaDQHybv2GPwIANjgkbQPo9Le28kcAgG0ABQa/lT8IAGwDbAPc+g1/BADYBogAt/65wxUEACJg0uGBWz8IACh0sxIBhr9bPwIAbAMoPvj90A8EALYBtgFu/YY/CABsA0SA4T93gIIAgAIRIARqDH4rfxAABEeAbYBbv1s/CABsA2wD3Prd+kEAIAJsA9z6DX8QAEREgFcChv+szxAIAJj09uaVwNyfp8GPAADbANsAt34QAGAbYBvg1g8CAESAbUCLz8rwRwBASAR4JWD4j34WQABA2DbAK4Ean4vBjwAA2wDbgKBbv+EPv619BPB7IIwYyI//mqkDyeAHGwAoEQEpg9DwBwQAPBsSXgn0+vfqh34gAKD8bbH7DwT90A8EANgGhG0DrPxBAIBtQNg2wMofBACIgKBtgJU/CABoEQFeCbj1gwAA24DWt2m3fhAAgG1Ayf/fDH8QAGAbEDT8rfxBAEBsBFTZBlj5gwCA6AhIfCXg1g8CAFhyXgm49YMAAMK2AX7oBwIACNsGWPmDAACK3173Oayt/EEAABPdZPcxtK38oae1jwCON9hG/GL/8V/ztYPV4AcbACBsG2D4gwAAGg28Td7l+6EfCACg6a33pSHvh34gAICAG/DTYW/lD3n8CBCKhMDIHwga/GADAARuAwx/EACAQSlsQAAAIsC/DxAAgJuz4Q8CADBIu4ULCADAUHXrBwEAGLBu/SAAABHg1g8CAEi8cRv+IACAoAFs5Q8CAJh4G7DNP2fwgwAAGmwDXvPPGf4gAIDJI+Dp/+3//jkrfxAAwAQRsMlAd+sHAQAEbQM2/d+79YMAABpvA16KAIMfBADQaBuwyWA3/EEAAA0jAEAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAABAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAACAAAQAACAAAAABAClvP35xYcAOHsQAACAAAAABAAAIACa8C4OcOYgAAAAAaDIAZw1CAAAQAAocwBnjAAAAAQACh3A2SIA8EUFnCkIAHxhAWcJAgBfXMAZggDAFxhwdiAA8EUGnBkIAHyhAWcFY619BHlf7B9vPvowAINfACAEAIMfAYAQAAx+BAB5B4EgAAMfAYCDAoCG/KcAAEAAAAACAAAQAACAAAAABAAAIAAAAAEAAAgAAEAAAAACAAAQAACAAAAABAAAIAAAAAEAAAgAAEAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAYKYAuHv32acPQLxR89AGAABsAAAAAQAACAAAQAAAAAIAABAAAIAAeIn/LgAAko2cgzYAAGADAAAIAABAAAAAAmAv/BAQgESj558NAADYAAAAAgAAEACH4ncAACSpMPdsAADABgAAEAAAgAA4JL8DACBBlXlnAwAANgAAgAA4Mq8BAOis0pyzAQAAGwAAQAAM4DUAAB1Vm282AABgAwAACIBBvAYAoJOKc80GAABsANQSACTMMxsAALABAAAEwGBeAwAws8pzzAYAAGwA1BMAJMwvGwAAsAFQUQCQMLdsAADABkBNAUDCvLIBAAAbAFUFAAlzygYAAGwA1BUAJMynlQ8ZAPLmklcAABBo2gCwBQDAPLIBAABSAsAWAABzKHQDIAIAMH8CAwAACA0AWwAAzJ3QDYAIAMC8CQwAEQCAORMaAABAaADYAgBgvoRuAEQAAOZKYACIAADMk9AAAABCA8AWAABzJHQDIAIAMD8CA0AEAGBuhAaACADAvAgNABEAgDkRGgAiAADzITQARAAA5kLwfw+ACAAgeR6s/NEBMAcEgD8+AM5/AeAhAMC5LwA8DAA47wWAhwIA57wA8HAA4HwXAB4SAJzrAsDDAoDzvIyT04vzBx/Dv11+/+RDADD4bQA8RAA4twWAhwkA5/VkvALYglcCAAa/DYCHDADnsgDwsAHgPK7PK4A98EoAwOC3AfAQAuDctQGwDQDA4BcAQgAAg78ArwA8rADOUxsAbAMADH4BgBAAMPgFAEIAwOAXAAgBAINfACAEAAx+AYAYADD0BQBCADD4EQCIAcDQRwAgBgBDHwGAGAAMfQQAggAw8BEACALAwEcAIAoAwx4BgEAADHgEAADwp5WPAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAgAAAAAQAACAAAQAAAAAIAABAAAIAAAAAEAAAIAABAAAAAAgAAEAAAgAAAAAQAACAAAAABAAAIAABAAAAAB/YLedeg4DjVT3IAAAAASUVORK5CYII=";

const MANIFEST = {
  id: "/",
  name: "RDB Mail",
  short_name: "RDB",
  description: "RDB — صندوق بريد مؤقت خاص",
  lang: "ar",
  dir: "rtl",
  start_url: "/",
  scope: "/",
  display: "standalone",
  background_color: "#07110d",
  theme_color: "#07110d",
  shortcuts: [
    { name: "صندوق البريد", short_name: "البريد", url: "/?view=inbox" },
    { name: "الأرقام", short_name: "أرقام", url: "/?view=numbers" },
    { name: "عناويني", short_name: "عناويني", url: "/?view=addresses" },
  ],
  icons: [
    { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
    { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
    { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
  ],
};

const SERVICE_WORKER = `
const CACHE = "rdb-mail-v5";
const SHELL = ["/", "/manifest.webmanifest", "/icon-192.png", "/icon-512.png"];
self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => Promise.all(SHELL.map((u) => c.add(u).catch(() => {})))).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.pathname.startsWith("/api/")) return; // API: network only
  if (e.request.mode === "navigate") {
    e.respondWith(fetch(e.request).then((r) => {
      if (r.ok) {
        const copy = r.clone();
        caches.open(CACHE).then((c) => c.put("/", copy));
      }
      return r;
    }).catch(() => caches.match("/")));
    return;
  }
  e.respondWith(caches.match(e.request).then((hit) => hit || fetch(e.request)));
});
self.addEventListener("push", (e) => {
  let data = {};
  try { data = e.data ? e.data.json() : {}; } catch (err) { data = { body: e.data ? e.data.text() : "" }; }
  e.waitUntil(self.registration.showNotification(data.title || "RDB", {
    body: data.body || "وصلت رسالة جديدة",
    icon: "/icon-192.png", badge: "/icon-192.png",
    tag: data.tag || "rdb-mail", renotify: true,
    data: { url: data.url || "/?view=inbox" },
  }));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || "/";
  e.waitUntil(clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
    for (const c of list) { if ("focus" in c) { c.navigate(url); return c.focus(); } }
    return clients.openWindow(url);
  }));
});
`;

// ---------- UI (single page, Arabic RTL, no external assets) ----------
const UI = `<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>RDB Mail</title>
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" id="themeColorMeta" content="#07110d">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="RDB">
<link rel="apple-touch-icon" href="/icon-192.png">
<link rel="icon" type="image/png" href="/icon-192.png">
<style>
html[data-theme="green"][data-mode="dark"]{--bg:#07110d;--sidebar:#0a1a12;--surface:#0c1d15;--msg:#0a1811;--input:#06110c;--border:#1b4a34;--border2:#27634a;--text:#eafff3;--textSoft:#d8ffea;--muted:#9fc7b2;--accent:#20e38a;--onAccent:#032114;--soft:#123626;--grad:#0c2a1b}
html[data-theme="blue"][data-mode="dark"]{--bg:#060d16;--sidebar:#0a1624;--surface:#0c1c2e;--msg:#0a1826;--input:#050e18;--border:#1c3d5c;--border2:#2a5a86;--text:#e8f4ff;--textSoft:#d3e9ff;--muted:#9dbfd9;--accent:#38bdf8;--onAccent:#03263a;--soft:#12344d;--grad:#0c2a44}
html[data-theme="purple"][data-mode="dark"]{--bg:#0e0818;--sidebar:#180f2c;--surface:#1d1236;--msg:#170f2c;--input:#0c0616;--border:#3b2766;--border2:#553a8f;--text:#f2eaff;--textSoft:#e4d8ff;--muted:#bfa9dd;--accent:#a78bfa;--onAccent:#210a4a;--soft:#2c1c52;--grad:#2a1850}
html[data-theme="amber"][data-mode="dark"]{--bg:#140f04;--sidebar:#211806;--surface:#2b1f08;--msg:#241a06;--input:#120d03;--border:#5c4514;--border2:#85651f;--text:#fff6e0;--textSoft:#ffeec4;--muted:#d9c08f;--accent:#fbbf24;--onAccent:#3a2703;--soft:#4a360c;--grad:#3d2c08}
html[data-theme="rose"][data-mode="dark"]{--bg:#160709;--sidebar:#260c11;--surface:#331016;--msg:#2a0d13;--input:#140507;--border:#66232f;--border2:#8f3547;--text:#ffe9ec;--textSoft:#ffd6dc;--muted:#dda3ad;--accent:#fb7185;--onAccent:#42060f;--soft:#521824;--grad:#47141f}
html[data-theme="green"][data-mode="light"]{--bg:#eef7f1;--sidebar:#e2f1e7;--surface:#ffffff;--msg:#fbfefc;--input:#ffffff;--border:#c4e2d0;--border2:#9ccbb0;--text:#0b2e1d;--textSoft:#123d28;--muted:#527a64;--accent:#0a9d5c;--onAccent:#ffffff;--soft:#dcf2e5;--grad:#d8f3e3}
html[data-theme="blue"][data-mode="light"]{--bg:#edf4fb;--sidebar:#e0ecf7;--surface:#ffffff;--msg:#fbfdff;--input:#ffffff;--border:#c2d9ee;--border2:#93bade;--text:#0a2a42;--textSoft:#123a5c;--muted:#51748f;--accent:#0284c7;--onAccent:#ffffff;--soft:#d9ebfa;--grad:#d3e9fa}
html[data-theme="purple"][data-mode="light"]{--bg:#f3effc;--sidebar:#e9e1f9;--surface:#ffffff;--msg:#fdfbff;--input:#ffffff;--border:#d8c9f2;--border2:#b79fe4;--text:#2a1450;--textSoft:#3a1e6e;--muted:#6f5a96;--accent:#7c3aed;--onAccent:#ffffff;--soft:#e7ddfb;--grad:#e2d4fb}
html[data-theme="amber"][data-mode="light"]{--bg:#fbf5e6;--sidebar:#f6ecd2;--surface:#ffffff;--msg:#fffdf8;--input:#ffffff;--border:#ecd9a8;--border2:#d9ba72;--text:#3d2a04;--textSoft:#543a08;--muted:#8a6f3d;--accent:#d97706;--onAccent:#ffffff;--soft:#faecc9;--grad:#f8e5ba}
html[data-theme="rose"][data-mode="light"]{--bg:#fbf0f2;--sidebar:#f7e0e5;--surface:#ffffff;--msg:#fffbfc;--input:#ffffff;--border:#f0c6cf;--border2:#e29dab;--text:#420a16;--textSoft:#5c1220;--muted:#96606d;--accent:#e11d48;--onAccent:#ffffff;--soft:#fadde3;--grad:#f9d3dc}
:root{--dangerBg:#3a1414;--dangerText:#ffb4b4;--dangerBorder:#7a2b2b}
html[data-mode="light"]{--dangerBg:#fdecec;--dangerText:#b42318;--dangerBorder:#f0b4ae}
</style>
<script>
(function(){try{
var t=localStorage.getItem("rdb-theme"),m=localStorage.getItem("rdb-mode");
if(["green","blue","purple","amber","rose"].indexOf(t)<0)t="green";
if(m!=="dark"&&m!=="light")m=(window.matchMedia&&matchMedia("(prefers-color-scheme: light)").matches)?"light":"dark";
document.documentElement.setAttribute("data-theme",t);
document.documentElement.setAttribute("data-mode",m);
}catch(e){document.documentElement.setAttribute("data-theme","green");document.documentElement.setAttribute("data-mode","dark")}})();
</script>
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;background:var(--bg);color:var(--text)}
a{color:var(--accent)}.muted{color:var(--muted)}.hidden{display:none!important}
input,button,select{font:inherit;border-radius:12px;padding:11px 14px;border:1px solid var(--border2)}
input,select{background:var(--input);color:var(--text);min-width:0}
button{background:var(--accent);color:var(--onAccent);border:0;font-weight:700;cursor:pointer}
button.secondary{background:var(--soft);color:var(--textSoft);border:1px solid var(--border2)}
button.danger{background:var(--dangerBg);color:var(--dangerText);border:1px solid var(--dangerBorder)}
button.small{padding:6px 10px;font-size:13px;border-radius:9px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.card{background:var(--surface);border:1px solid var(--border);border-radius:18px;padding:18px;margin:14px 0}
.loginWrap{max-width:420px;margin:8vh auto;padding:16px}
.loginWrap h1{font-size:30px;margin:6px 0}.loginWrap input{width:100%;margin:6px 0}
.layout{display:flex;min-height:100vh}
.sidebar{width:230px;flex:0 0 230px;background:var(--sidebar);border-inline-end:1px solid var(--border);padding:20px 14px;display:flex;flex-direction:column;gap:6px;position:sticky;top:0;height:100vh}
.brand{font-size:22px;font-weight:900;margin-bottom:2px}.brandSub{color:var(--muted);font-size:13px;margin-bottom:18px}
.navBtn{background:transparent;color:var(--textSoft);border:0;text-align:right;padding:12px 14px;border-radius:12px;font-weight:600;width:100%}
.navBtn.active{background:var(--soft);color:var(--accent)}
.sideFoot{margin-top:auto;color:var(--muted);font-size:14px;line-height:1.9}
.main{flex:1;min-width:0;padding:22px 18px 60px;max-width:1100px;margin:auto;width:100%}
.main h1{margin:4px 0 14px;font-size:28px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:16px}
.stat .num{font-size:32px;font-weight:900;color:var(--accent)}.stat .lbl{color:var(--muted);margin-top:4px}
.address{direction:ltr;text-align:left;font-size:20px;font-weight:800;word-break:break-all;background:var(--input);border:1px dashed var(--accent);border-radius:14px;padding:14px;margin:12px 0}
.msg{border:1px solid var(--border);border-radius:16px;padding:14px;margin:10px 0;cursor:pointer;background:var(--msg)}.msg:hover{border-color:var(--accent)}
.msg.newest{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent) inset}
.msgTop{display:flex;justify-content:space-between;gap:10px;align-items:flex-start}
.newPill{background:var(--accent);color:var(--onAccent);border-radius:999px;padding:1px 10px;font-size:12.5px;font-weight:800;white-space:nowrap}
.preview{color:var(--muted);line-height:1.7;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;margin-top:6px}
.codeChip{display:flex;align-items:center;gap:12px;flex-wrap:wrap;background:var(--input);border:1px dashed var(--accent);border-radius:14px;padding:10px 14px;margin:10px 0}
.codeChip .codeNum{direction:ltr;font-size:30px;letter-spacing:5px;font-weight:900;color:var(--accent)}
.codeChip button{margin-inline-start:auto}
.quickGen{background:linear-gradient(135deg,var(--grad),var(--surface));border:1px solid var(--accent);border-radius:18px;padding:16px;margin:14px 0}
.quickGen .address{font-size:22px;text-align:center}
.relTime{color:var(--accent);font-weight:700}
.subject{font-weight:800;font-size:16px}.meta{color:var(--muted);font-size:13.5px;line-height:1.8;word-break:break-word}
.pill{display:inline-block;background:var(--soft);border:1px solid var(--border2);border-radius:999px;padding:1px 9px;margin:2px;font-size:13px}
.code{direction:ltr;font-size:30px;letter-spacing:5px;font-weight:900;color:var(--accent);margin:8px 0}
.groupHead{margin:20px 0 4px;font-size:17px;color:var(--accent)}
pre{white-space:pre-wrap;word-break:break-word;line-height:1.8;background:var(--input);border-radius:14px;padding:14px;max-height:55vh;overflow:auto}
table{width:100%;border-collapse:collapse}td,th{padding:10px 6px;border-top:1px solid var(--border);text-align:right;vertical-align:middle}
.ltr{direction:ltr;text-align:left;unicode-bidi:embed}
.toast{position:fixed;bottom:18px;inset-inline:0;margin:auto;width:fit-content;max-width:92vw;background:var(--soft);color:var(--text);border:1px solid var(--accent);border-radius:12px;padding:11px 18px;z-index:50}
@media(max-width:760px){
 .layout{flex-direction:column}
 .sidebar{width:100%;flex:none;height:auto;position:static;flex-direction:row;flex-wrap:wrap;align-items:center;padding:12px}
 .brandSub{display:none}.brand{margin:0 6px 0 0;font-size:18px}
 .navBtn{width:auto;padding:9px 11px}.sideFoot{margin:0}
 .main{padding:14px 12px 50px}.address{font-size:17px}
 td,th{font-size:14px}
}

.themeRow{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.swatch{width:34px;height:34px;border-radius:50%;padding:0;border:2px solid transparent;cursor:pointer}
.swatch.active{border-color:var(--text);box-shadow:0 0 0 2px var(--bg),0 0 0 4px var(--text)}
.swatch[data-theme-pick="green"]{background:#20e38a}.swatch[data-theme-pick="blue"]{background:#38bdf8}
.swatch[data-theme-pick="purple"]{background:#a78bfa}.swatch[data-theme-pick="amber"]{background:#fbbf24}
.swatch[data-theme-pick="rose"]{background:#fb7185}
.themeName{font-size:13px;color:var(--muted)}
.numGrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px}
.numCard{background:var(--msg);border:1px solid var(--border);border-radius:16px;padding:14px}
.numCard.hasNew{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent) inset}
.numBig{direction:ltr;text-align:left;font-size:22px;font-weight:900;letter-spacing:1px;word-break:break-all}
.countryCard{cursor:pointer;text-align:right;width:100%}
.numTab.active{background:var(--accent);color:var(--onAccent)}
.smsMsg{border:1px solid var(--border);border-radius:14px;padding:12px;margin:10px 0;background:var(--msg)}
.smsText{line-height:1.8;word-break:break-word;white-space:pre-wrap}

/* ===== redesign: mobile-first, bottom nav, sheet ===== */
html{-webkit-text-size-adjust:100%}
body{overscroll-behavior-y:none}
button{min-height:44px}button.small{min-height:38px}
button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.main{max-width:860px}
.topbar{position:sticky;top:0;z-index:30;display:flex;gap:8px;align-items:center;
 padding:10px 0 calc(10px);margin:-6px 0 8px;
 background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
.topBrand{font-weight:900;font-size:19px;white-space:nowrap}
.addrChip{flex:1;min-width:0;background:var(--input);color:var(--text);border:1px dashed var(--accent);
 border-radius:999px;padding:9px 14px;font-weight:700;direction:ltr;text-align:center;
 white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.genBtn{border-radius:999px;padding:10px 16px;white-space:nowrap}
.waitBtn{border-radius:999px;padding:10px 12px;white-space:nowrap}
.acctBtn{border-radius:999px;padding:10px 12px;white-space:nowrap;font-size:17px;line-height:1}
.logoutBtn{width:100%;padding:15px;font-size:17px;border-radius:16px}
.navIco{display:inline}
.navBadge{background:#e11d48;color:#fff;border-radius:999px;font-size:11px;font-weight:900;
 padding:0 7px;margin-inline-start:5px;vertical-align:2px}
.stats{grid-template-columns:repeat(3,1fr);gap:8px}
.stat{padding:12px;text-align:center}.stat .num{font-size:24px}.stat .lbl{font-size:12.5px}
.latestCode{background:linear-gradient(135deg,var(--grad),var(--surface));border:1.5px solid var(--accent);
 border-radius:20px;padding:16px;margin:12px 0;cursor:pointer}
.latestCode .codeNum{direction:ltr;font-size:42px;letter-spacing:7px;font-weight:900;color:var(--accent);text-align:center;margin:6px 0}
.latestCode .row{justify-content:center}
.filterRow{display:flex;gap:8px;margin:10px 0;flex-wrap:wrap}
.chip{background:var(--soft);color:var(--textSoft);border:1px solid var(--border2);border-radius:999px;padding:8px 16px;min-height:40px}
.chip.active{background:var(--accent);color:var(--onAccent);border-color:var(--accent)}
.waitBanner{border:1.5px dashed var(--accent);border-radius:16px;padding:14px;margin:10px 0;text-align:center;background:var(--soft)}
.waitBanner .codeNum{direction:ltr;font-size:38px;letter-spacing:6px;font-weight:900;color:var(--accent)}
.pulse{animation:pulse 1.2s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.45}}
.msg{display:flex;gap:12px;align-items:flex-start;border-radius:18px;padding:14px}
.avatar{flex:0 0 44px;width:44px;height:44px;border-radius:50%;background:var(--soft);color:var(--accent);
 display:flex;align-items:center;justify-content:center;font-weight:900;font-size:18px;border:1px solid var(--border2)}
.msgBody{flex:1;min-width:0}
.codeChip{cursor:pointer}.codeChip .codeNum{font-size:34px}
.tableWrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
.sheetOverlay{position:fixed;inset:0;z-index:60;background:rgba(0,0,0,.55);
 opacity:0;pointer-events:none;transition:opacity .22s ease}
.sheetOverlay.open{opacity:1;pointer-events:auto}
.sheet{position:absolute;inset-inline:0;bottom:0;max-height:90dvh;overflow-y:auto;-webkit-overflow-scrolling:touch;
 background:var(--surface);border:1px solid var(--border);border-bottom:0;border-radius:24px 24px 0 0;
 padding:10px 18px calc(20px + env(safe-area-inset-bottom));
 transform:translateY(105%);transition:transform .26s cubic-bezier(.32,.72,.24,1)}
.sheetOverlay.open .sheet{transform:translateY(0)}
.sheetHandle{width:44px;height:5px;border-radius:99px;background:var(--border2);margin:2px auto 10px}
.sheetClose{position:sticky;top:0;float:left;z-index:2;width:40px;height:40px;min-height:40px;border-radius:50%;
 background:var(--soft);color:var(--text);border:1px solid var(--border2);font-size:17px;padding:0}
.sheet h2{margin:4px 0 8px;font-size:20px;line-height:1.5;word-break:break-word}
.sheet pre{max-height:none}
.toast{z-index:80;bottom:calc(18px + env(safe-area-inset-bottom))}
@media(min-width:761px){
 .sheet{inset-inline:auto;left:50%;right:auto;bottom:auto;top:50%;width:min(640px,94vw);
  border-radius:24px;border-bottom:1px solid var(--border);
  transform:translate(-50%,-46%);opacity:0;transition:transform .22s ease,opacity .22s ease}
 .sheetOverlay.open .sheet{transform:translate(-50%,-50%);opacity:1}
 .topBrand{display:none}
}
@media(max-width:760px){
 .layout{flex-direction:column}
 .sidebar{position:fixed;inset-inline:0;bottom:0;top:auto;z-index:40;width:100%;height:auto;
  flex-direction:row;flex-wrap:nowrap;align-items:stretch;gap:2px;
  padding:6px 6px calc(6px + env(safe-area-inset-bottom));
  border-inline-end:0;border-top:1px solid var(--border);
  background:color-mix(in srgb,var(--sidebar) 92%,transparent);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
 .sidebar .brand,.sidebar .brandSub,.sidebar .sideFoot{display:none}
 .navBtn{flex:1;width:auto;display:flex;flex-direction:column;align-items:center;gap:1px;
  padding:7px 2px;font-size:11.5px;border-radius:12px;text-align:center;min-height:52px}
 .navIco{font-size:20px;line-height:1.15}
 .main{padding:10px 12px calc(96px + env(safe-area-inset-bottom))}
 .main h1{font-size:23px}
 .toast{bottom:calc(86px + env(safe-area-inset-bottom))}
 .codeChip .codeNum{font-size:30px;letter-spacing:4px}
 .numGrid{grid-template-columns:1fr}
 .card{padding:14px;border-radius:16px}
}
@media(prefers-reduced-motion:reduce){
 .sheet,.sheetOverlay{transition:none}.pulse{animation:none}
}

/* ===== iOS-style glass / soft 3D layer ===== */
body{position:relative}
body::before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;
 background:
  radial-gradient(560px 380px at 85% -60px,color-mix(in srgb,var(--accent) 26%,transparent),transparent 65%),
  radial-gradient(520px 420px at -120px 32%,color-mix(in srgb,var(--accent) 15%,transparent),transparent 65%),
  radial-gradient(640px 460px at 110% 92%,color-mix(in srgb,var(--accent) 12%,transparent),transparent 65%),
  var(--bg)}
.card,.stat,.numCard,.smsMsg,.quickGen,.latestCode,.waitBanner{
 border-radius:24px;
 background:linear-gradient(160deg,color-mix(in srgb,var(--surface) 82%,transparent),color-mix(in srgb,var(--surface) 58%,transparent));
 backdrop-filter:blur(16px) saturate(1.5);-webkit-backdrop-filter:blur(16px) saturate(1.5);
 border:1px solid color-mix(in srgb,var(--border2) 55%,transparent);
 box-shadow:0 14px 34px rgba(0,0,0,.28),inset 0 1px 0 rgba(255,255,255,.14)}
html[data-mode="light"] .card,html[data-mode="light"] .stat,html[data-mode="light"] .numCard,
html[data-mode="light"] .smsMsg,html[data-mode="light"] .quickGen,
html[data-mode="light"] .latestCode,html[data-mode="light"] .waitBanner{
 box-shadow:0 14px 30px rgba(20,40,30,.13),inset 0 1px 0 rgba(255,255,255,.75)}
.msg{border-radius:22px;
 background:linear-gradient(160deg,color-mix(in srgb,var(--msg) 85%,transparent),color-mix(in srgb,var(--msg) 60%,transparent));
 backdrop-filter:blur(14px) saturate(1.4);-webkit-backdrop-filter:blur(14px) saturate(1.4);
 border:1px solid color-mix(in srgb,var(--border2) 50%,transparent);
 box-shadow:0 10px 26px rgba(0,0,0,.24),inset 0 1px 0 rgba(255,255,255,.12);
 transition:transform .18s cubic-bezier(.22,1.36,.36,1),border-color .18s ease,box-shadow .18s ease}
.msg:active{transform:scale(.978)}
.msg.newest{border-color:var(--accent);
 box-shadow:0 12px 30px color-mix(in srgb,var(--accent) 30%,transparent),inset 0 1px 0 rgba(255,255,255,.16)}
.avatar{background:linear-gradient(145deg,var(--accent),color-mix(in srgb,var(--accent) 45%,var(--soft)));
 color:var(--onAccent);border:0;
 box-shadow:0 6px 14px color-mix(in srgb,var(--accent) 45%,transparent),inset 0 1px 0 rgba(255,255,255,.45)}
button{border-radius:16px;
 background:linear-gradient(180deg,color-mix(in srgb,var(--accent) 88%,#fff),var(--accent));
 box-shadow:0 8px 18px color-mix(in srgb,var(--accent) 38%,transparent),inset 0 1px 0 rgba(255,255,255,.4);
 transition:transform .15s cubic-bezier(.22,1.36,.36,1),box-shadow .15s ease,opacity .15s ease}
button:active{transform:scale(.96);box-shadow:0 3px 8px color-mix(in srgb,var(--accent) 30%,transparent)}
button.secondary{background:linear-gradient(180deg,color-mix(in srgb,var(--soft) 85%,#fff 6%),var(--soft));
 box-shadow:0 5px 13px rgba(0,0,0,.20),inset 0 1px 0 rgba(255,255,255,.14)}
button.danger{box-shadow:0 5px 13px rgba(0,0,0,.20),inset 0 1px 0 rgba(255,255,255,.10)}
button:disabled{opacity:.45;box-shadow:none}
input,select{border-radius:16px;
 background:color-mix(in srgb,var(--input) 80%,transparent);
 box-shadow:inset 0 2px 6px rgba(0,0,0,.22),inset 0 -1px 0 rgba(255,255,255,.07)}
.chip{border-radius:999px;box-shadow:0 4px 11px rgba(0,0,0,.18),inset 0 1px 0 rgba(255,255,255,.13)}
.chip.active{box-shadow:0 7px 16px color-mix(in srgb,var(--accent) 42%,transparent),inset 0 1px 0 rgba(255,255,255,.4)}
.codeChip{border-radius:18px;border-style:solid;
 background:linear-gradient(160deg,color-mix(in srgb,var(--accent) 16%,var(--input)),var(--input));
 box-shadow:inset 0 2px 8px rgba(0,0,0,.25),0 6px 16px color-mix(in srgb,var(--accent) 22%,transparent)}
.latestCode{border:1.5px solid var(--accent)}
.latestCode .codeNum{text-shadow:0 4px 18px color-mix(in srgb,var(--accent) 55%,transparent)}
.topbar{background:color-mix(in srgb,var(--bg) 62%,transparent);
 backdrop-filter:blur(20px) saturate(1.6);-webkit-backdrop-filter:blur(20px) saturate(1.6);
 border-bottom:1px solid color-mix(in srgb,var(--border2) 35%,transparent)}
.addrChip{box-shadow:inset 0 2px 7px rgba(0,0,0,.25),0 5px 13px rgba(0,0,0,.18)}
.sidebar{background:color-mix(in srgb,var(--sidebar) 68%,transparent);
 backdrop-filter:blur(20px) saturate(1.6);-webkit-backdrop-filter:blur(20px) saturate(1.6)}
.navBtn{transition:transform .15s cubic-bezier(.22,1.36,.36,1),background .15s ease,color .15s ease}
.navBtn:active{transform:scale(.93)}
.navBtn.active{background:linear-gradient(180deg,color-mix(in srgb,var(--soft) 85%,#fff 8%),var(--soft));
 box-shadow:inset 0 1px 0 rgba(255,255,255,.16),0 5px 13px rgba(0,0,0,.20)}
.sheet{background:linear-gradient(170deg,color-mix(in srgb,var(--surface) 88%,transparent),color-mix(in srgb,var(--surface) 72%,transparent));
 backdrop-filter:blur(24px) saturate(1.6);-webkit-backdrop-filter:blur(24px) saturate(1.6);
 border-radius:30px 30px 0 0;
 box-shadow:0 -18px 50px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.18);
 transition:transform .42s cubic-bezier(.22,1.25,.36,1)}
.sheetOverlay{background:rgba(0,0,0,.45);backdrop-filter:blur(3px);-webkit-backdrop-filter:blur(3px)}
.sheetClose{box-shadow:0 5px 13px rgba(0,0,0,.25),inset 0 1px 0 rgba(255,255,255,.16)}
.toast{border-radius:18px;
 background:color-mix(in srgb,var(--soft) 82%,transparent);
 backdrop-filter:blur(18px) saturate(1.5);-webkit-backdrop-filter:blur(18px) saturate(1.5);
 box-shadow:0 14px 34px rgba(0,0,0,.35),inset 0 1px 0 rgba(255,255,255,.16)}
.swatch{box-shadow:0 6px 14px rgba(0,0,0,.30),inset 0 2px 3px rgba(255,255,255,.55),inset 0 -3px 6px rgba(0,0,0,.25)}
.pill{box-shadow:inset 0 1px 0 rgba(255,255,255,.12)}
@media(min-width:761px){.sheet{border-radius:30px}}
@media(prefers-reduced-motion:reduce){
 .msg,button,.navBtn,.sheet{transition:none}
 .msg:active,button:active,.navBtn:active{transform:none}
}
</style></head><body>

<section id="loginView" class="loginWrap hidden">
  <div class="muted">⚡ بريدك المؤقت الخاص</div>
  <h1>RDB</h1>
  <div class="card">
    <h2 style="margin-top:0">تسجيل الدخول</h2>
    <form onsubmit="event.preventDefault();doLogin()">
    <input id="loginUser" placeholder="اسم المستخدم" autocomplete="username" dir="ltr" style="text-align:left">
    <input id="loginPass" type="password" placeholder="كلمة السر" autocomplete="current-password">
    <button type="submit" style="width:100%;margin-top:8px">دخول</button>
    </form>
    <p id="loginError" class="muted"></p>
  </div>
  <div class="card" id="installCardLogin"></div>
  <div class="card"><h2 style="margin-top:0">🎨 المظهر</h2><div class="themeRow" role="group" aria-label="لون الموقع">
          <button class="swatch" data-theme-pick="green" title="أخضر" aria-label="أخضر" onclick="setTheme('green')"></button>
          <button class="swatch" data-theme-pick="blue" title="أزرق" aria-label="أزرق" onclick="setTheme('blue')"></button>
          <button class="swatch" data-theme-pick="purple" title="بنفسجي" aria-label="بنفسجي" onclick="setTheme('purple')"></button>
          <button class="swatch" data-theme-pick="amber" title="ذهبي" aria-label="ذهبي" onclick="setTheme('amber')"></button>
          <button class="swatch" data-theme-pick="rose" title="وردي" aria-label="وردي" onclick="setTheme('rose')"></button>
          <button class="secondary small modeBtn" onclick="toggleMode()">🌙 الوضع الليلي</button>
        </div></div>
</section>

<div id="appView" class="layout hidden">
  <aside class="sidebar">
    <div><div class="brand">⚡ RDB</div><div class="brandSub">RDB Mail — بريد مؤقت خاص</div></div>
    <button class="navBtn" data-view="dashboard" onclick="showView('dashboard')"><span class="navIco">🏠</span><span>الرئيسية</span></button>
    <button class="navBtn" data-view="inbox" onclick="showView('inbox')"><span class="navIco">📥</span><span>البريد<span class="navBadge hidden" id="inboxBadge">0</span></span></button>
    <button class="navBtn" data-view="addresses" onclick="showView('addresses')"><span class="navIco">✉️</span><span>عناويني</span></button>
    <button class="navBtn" data-view="numbers" onclick="showView('numbers')"><span class="navIco">📱</span><span>أرقام</span></button>
    <button class="navBtn hidden" id="usersNav" data-view="users" onclick="showView('users')"><span class="navIco">👥</span><span>المستخدمون</span></button>
    <button class="navBtn" data-view="settings" onclick="showView('settings')"><span class="navIco">⚙️</span><span>الإعدادات</span></button>
    <div class="sideFoot">
      <div class="themeRow" role="group" aria-label="لون الموقع">
          <button class="swatch" data-theme-pick="green" title="أخضر" aria-label="أخضر" onclick="setTheme('green')"></button>
          <button class="swatch" data-theme-pick="blue" title="أزرق" aria-label="أزرق" onclick="setTheme('blue')"></button>
          <button class="swatch" data-theme-pick="purple" title="بنفسجي" aria-label="بنفسجي" onclick="setTheme('purple')"></button>
          <button class="swatch" data-theme-pick="amber" title="ذهبي" aria-label="ذهبي" onclick="setTheme('amber')"></button>
          <button class="swatch" data-theme-pick="rose" title="وردي" aria-label="وردي" onclick="setTheme('rose')"></button>
          <button class="secondary small modeBtn" onclick="toggleMode()">🌙 الوضع الليلي</button>
        </div>
      <div id="whoami" style="margin-top:8px"></div>
      <button class="secondary small" onclick="doLogout()">تسجيل خروج</button>
    </div>
  </aside>

  <main class="main">
    <header class="topbar">
      <span class="topBrand">⚡ RDB</span>
      <button class="addrChip" id="topAddr" onclick="copyCurrentAddr()" title="اضغط للنسخ">—</button>
      <button class="secondary waitBtn" onclick="startWaiting()" title="انتظار كود للعنوان الحالي">⏳</button>
      <button class="genBtn" onclick="generateAddr()">🎲 توليد</button>
      <button class="secondary acctBtn" id="acctBtn" onclick="showView('settings')" title="الحساب وتسجيل الخروج" aria-label="الحساب وتسجيل الخروج">👤</button>
    </header>
    <section id="view-dashboard" class="view">
      <h1>الرئيسية</h1>
      <div id="latestCodeCard"></div>
      <div class="stats" id="stats"></div>
      <div class="card" id="installCard"></div>
      <div class="card"><h2 style="margin-top:0">أحدث الرسائل</h2><div id="recent"></div></div>
    </section>

    <section id="view-inbox" class="view hidden">
      <h1>البريد</h1>
      <div id="waitBanner"></div>
      <div class="filterRow" role="group" aria-label="فلترة الرسائل">
        <button class="chip active" data-filter="all" onclick="setInboxFilter('all')">الكل</button>
        <button class="chip" data-filter="code" onclick="setInboxFilter('code')">🔑 فيها كود</button>
        <button class="chip" data-filter="new" onclick="setInboxFilter('new')">✨ جديد</button>
      </div>
      <div class="card">
        <div class="row">
          <input id="searchQ" placeholder="بحث في العنوان أو المرسل أو النص…" style="flex:2" oninput="debouncedInbox()">
          <select id="addrFilter" onchange="loadInbox()"><option value="">كل العناوين</option></select>
          <select id="userFilter" class="hidden" onchange="loadInbox()"><option value="">كل المستخدمين</option></select>
          <button class="secondary" onclick="loadInbox()">تحديث</button>
        </div>
        <p class="muted" id="inboxStatus">بيتحدث تلقائيًا كل 5 ثوانٍ. آخر 10 رسائل فقط لكل عنوان.</p>
        <div id="messages"></div>
    <div id="loadMoreRow" class="row hidden" style="justify-content:center;margin:14px 0"><button class="secondary" onclick="loadMoreMessages()">تحميل المزيد من الرسائل القديمة</button></div>
      </div>
    </section>

    <section id="view-addresses" class="view hidden">
      <h1>عناويني</h1>
      <div class="card">
        <h2 style="margin-top:0">عنوان جديد</h2>
        <div id="currentAddr" class="address">—</div>
        <div class="row">
          <button onclick="generateAddr()">🎲 توليد تلقائي (اسم أمريكي + رقم)</button>
          <button class="secondary" onclick="copyText(currentAddr)">نسخ العنوان</button>
        </div>
        <div class="row" style="margin-top:12px">
          <input id="customName" placeholder="اسم من عندك، مثال: shop2026" dir="ltr" style="text-align:left;flex:1">
          <button class="secondary" onclick="customAddr()">إنشاء بالاسم ده</button>
        </div>
        <p class="muted" id="quotaLabel"></p>
      </div>
      <div class="card"><h2 style="margin-top:0">كل العناوين</h2><div id="addrList"></div></div>
    </section>


    <section id="view-numbers" class="view hidden">
      <h1>📱 أرقام</h1>
      <div class="row" style="margin-bottom:10px">
        <button class="secondary small numTab" data-numtab="browse" onclick="showNumTab('browse')">🌍 تصفح</button>
        <button class="secondary small numTab" data-numtab="generate" onclick="showNumTab('generate')">🎲 توليد</button>
        <button class="secondary small numTab" data-numtab="saved" onclick="showNumTab('saved')">⭐ المحفوظة</button>
        <button class="secondary small numTab" data-numtab="blocked" onclick="showNumTab('blocked')">🚫 المحظورة</button>
        <button class="secondary small" id="soundBtn" onclick="toggleSound()">🔔 الصوت شغال</button>
      </div>
      <div class="row" style="margin-bottom:6px">
        <button class="secondary small numSource" data-source="readable" onclick="setNumSource('readable')">✅ كل الأرقام المقروءة</button>
        <button class="secondary small numSource" data-source="receive" onclick="setNumSource('receive')">المصدر القديم</button>
        <span class="muted" id="numSourceNote"></span>
      </div>
      <div class="card" style="padding:12px">
        <div class="row">
          <input id="numberSearch" dir="ltr" inputmode="tel" autocomplete="off"
            placeholder="+358 45 739 88999 أو جزء من الرقم"
            style="text-align:left;flex:1;min-width:0"
            onkeydown="if(event.key==='Enter')searchNumber()">
          <button onclick="searchNumber()">🔍 ابحث</button>
          <button class="secondary hidden" id="numberSearchClear" onclick="clearNumberSearch()">✕</button>
        </div>
        <div id="numberSearchResults" class="numGrid" style="margin-top:12px"></div>
      </div>
      <p class="muted" id="numbersStatus"></p>
      <div class="card hidden" id="smsSessionCard">
        <h2 style="margin-top:0">🔐 جلسة المصدر القديم (للأدمن)</h2>
        <p class="muted" id="smsSessionInfo"></p>
        <p class="muted" style="line-height:1.9">إزاي تجيب الكوكي مرة واحدة:<br>
        1️⃣ افتح receive-sms.cc من متصفح كمبيوتر وسجّل دخول بحسابنا.<br>
        2️⃣ دوس F12 ثم Network، حدّث الصفحة، ودوس على أول طلب.<br>
        3️⃣ من Request Headers انسخ سطر <b dir="ltr">cookie:</b> كله والصقه هنا.<br>
        أو من Application ثم Cookies انسخ كل الكوكيز. بعد الحفظ هجرّبها فورًا وأقولك شغالة ولا منتهية.</p>
        <div class="row"><input id="smsSessionCookie" dir="ltr" style="text-align:left;flex:2" placeholder="name=value; name2=value2" autocomplete="off">
        <button class="secondary" onclick="saveSmsSession()">حفظ الجلسة</button></div>
      </div>
      <div id="recentNumbers"></div>

      <div id="numtab-browse" class="numPane">
        <div class="card" id="countriesCard">
          <h2 style="margin-top:0">البلاد</h2>
          <input id="countrySearch" placeholder="ابحث عن بلد…" style="width:100%" oninput="renderCountries()">
          <div id="countriesGrid" class="numGrid" style="margin-top:12px"></div>
        </div>
        <div class="card hidden" id="browseCard">
          <div class="row"><button class="secondary small" onclick="backToCountries()">→ البلاد</button>
          <h2 style="margin:0" id="browseTitle">الأرقام</h2></div>
          <div class="row" style="margin:10px 0">
            <button class="secondary small" onclick="checkNumbers(numState.browseNumbers,this)">🔍 افحص أرقام الصفحة دي</button>
            <select id="checkFilter" onchange="numState.checkFilter=this.value;renderBrowseNumbers();renderSavedNumbers()">
              <option value="all">كل الحالات</option><option value="active">✅ شغال بس</option>
              <option value="slow">🟡 هادي</option><option value="quiet">💤 ساكت</option>
              <option value="gone">❌ مش موجود</option><option value="gated">🔒 محجوب</option><option value="unknown">⚠️ ما كملش</option>
            </select>
          </div>
          <div id="browseNumbers" class="numGrid"></div>
          <div class="row" style="margin-top:12px">
            <button class="secondary small" onclick="browsePage(-1)">السابق</button>
            <span id="browsePageLabel" class="muted"></span>
            <button class="secondary small" onclick="browsePage(1)">التالي</button>
          </div>
        </div>
      </div>

      <div id="numtab-generate" class="numPane hidden">
        <div class="card">
          <h2 style="margin-top:0">🎲 توليد أرقام</h2>
          <p class="muted">بنغيّر آخر 3 أرقام من الرقم الأساسي ونتأكد إن الرقم موجود فعلًا. اللي يطلع إيرور بيروح المحظورة تلقائيًا.</p>
          <div class="row">
            <input id="genBase" value="12543207595" dir="ltr" style="text-align:left;flex:2" inputmode="numeric">
            <input id="genSlug" value="US" dir="ltr" style="text-align:left;width:90px" title="كود البلد">
            <input id="genCount" type="number" min="1" max="20" value="10" style="width:90px" title="العدد">
            <button id="genBtn" onclick="generateNumbers()">توليد وفحص</button>
          </div>
        </div>
        <div id="genResults" class="numGrid"></div>
      </div>

      <div id="numtab-saved" class="numPane hidden">
        <div class="row"><button class="secondary small" onclick="refreshSavedNumbers(true)">🔄 فحص الرسائل الجديدة</button>
        <button class="secondary small" onclick="checkNumbers(numState.saved,this)">🔍 افحص المحفوظة كلها</button></div>
        <div id="savedNumbers" class="numGrid" style="margin-top:10px"></div>
      </div>

      <div id="numtab-blocked" class="numPane hidden">
        <div id="blockedNumbers" class="numGrid"></div>
      </div>

    </section>

    <section id="view-users" class="view hidden">
      <h1>المستخدمون</h1>
      <div class="card">
        <h2 style="margin-top:0">إضافة مستخدم</h2>
        <div class="row">
          <input id="newUsername" placeholder="اسم المستخدم" dir="ltr" style="text-align:left">
          <input id="newPassword" type="password" placeholder="كلمة السر" autocomplete="new-password">
          <input id="newQuota" type="number" min="1" max="10000" value="50" style="width:110px" title="الحد الأقصى للعناوين">
          <button onclick="createUser()">إضافة</button>
        </div>
        <p class="muted">الرقم هو الحد الأقصى لعناوين المستخدم. كل مستخدم يشوف بريده بس، والأدمن يشوف الكل مصنفًا.</p>
      </div>
      <div class="card"><div id="usersList"></div></div>
    </section>

    <section id="view-settings" class="view hidden">
      <h1>الإعدادات</h1>
      <div class="card">
        <h2 style="margin-top:0">👤 الحساب</h2>
        <p style="font-size:18px;margin:6px 0">أنت داخل دلوقتي باسم: <b id="settingsWhoami">—</b></p>
        <p class="muted">عايز تغيّر المستخدم؟ سجّل خروج وبعدين ادخل باليوزر التاني.</p>
        <button class="danger logoutBtn" onclick="doLogout()">🚪 تسجيل خروج</button>
      </div>
      <div class="card">
        <h2 style="margin-top:0">🎨 المظهر</h2>
        <p class="muted">اختار لون من الخمسة، وبدّل بين الوضع الليلي والنهاري. اختيارك بيتحفظ على جهازك.</p>
        <div class="themeRow" role="group" aria-label="لون الموقع">
          <button class="swatch" data-theme-pick="green" title="أخضر" aria-label="أخضر" onclick="setTheme('green')"></button>
          <button class="swatch" data-theme-pick="blue" title="أزرق" aria-label="أزرق" onclick="setTheme('blue')"></button>
          <button class="swatch" data-theme-pick="purple" title="بنفسجي" aria-label="بنفسجي" onclick="setTheme('purple')"></button>
          <button class="swatch" data-theme-pick="amber" title="ذهبي" aria-label="ذهبي" onclick="setTheme('amber')"></button>
          <button class="swatch" data-theme-pick="rose" title="وردي" aria-label="وردي" onclick="setTheme('rose')"></button>
          <button class="secondary small modeBtn" onclick="toggleMode()">🌙 الوضع الليلي</button>
        </div>
        <p class="themeName" id="themeNameLabel"></p>
        <div class="row" style="margin-top:10px">
          <span>🔔 تنبيه صوت واهتزاز عند وصول رسالة:</span>
          <button id="mailSoundBtn" class="secondary small" onclick="toggleMailSound()">…</button>
        </div>
      </div>
      <div class="card">
        <h2 style="margin-top:0">تغيير كلمة السر</h2>
        <div class="row">
          <input id="curPass" type="password" placeholder="كلمة السر الحالية" autocomplete="current-password">
          <input id="newPass" type="password" placeholder="كلمة السر الجديدة" autocomplete="new-password">
          <button onclick="changePassword()">حفظ</button>
        </div>
      </div>
      <div class="card">
        <h2 style="margin-top:0">البريد</h2>
        <p class="muted">الاحتفاظ بآخر <b>10</b> رسائل لكل عنوان، والأقدم يتمسح تلقائيًا.</p>
        <div id="forwardRow" class="row hidden">
          <span>إرسال نسخة من كل رسالة إلى Gmail:</span>
          <button id="forwardBtn" class="secondary" onclick="toggleForward()">…</button>
        </div>
      </div>
      <div class="card">
        <h2 style="margin-top:0">🔔 إشعارات الرسائل الجديدة</h2>
        <p class="muted">يوصلك إشعار على موبايلك أول ما تيجي رسالة جديدة، حتى والموقع مقفول.
        على الآيفون لازم تضيف الموقع للشاشة الرئيسية الأول (مشاركة ⬆️ ← إضافة إلى الشاشة الرئيسية)، وبعدين تفتحه من الأيقونة وتفعّل من هنا.</p>
        <p id="pushStatus" class="muted">بيتحقق من حالة الإشعارات…</p>
        <div class="row">
          <button id="pushBtn" onclick="togglePush()">تفعيل الإشعارات</button>
          <button id="pushTestBtn" class="secondary hidden" onclick="testPush()">إرسال إشعار تجريبي</button>
        </div>
        <div class="row" style="margin-top:12px">
          <span>إظهار الكود في الإشعار نفسه:</span>
          <button id="pushCodeBtn" class="secondary small" onclick="togglePushCode()">مقفول</button>
        </div>
        <p class="muted" style="font-size:12.5px">مقفول افتراضيًا عشان الكود ما يظهرش على شاشة القفل قدام أي حد. الإشعار هيقولك المرسل والعنوان، والكود تشوفه لما تفتح الرسالة.</p>
      </div>
      <div class="card" id="installCardSettings"></div>
    </section>
  </main>
</div>

<div id="sheetOverlay" class="sheetOverlay" onclick="if(event.target===this)closeSheet()">
  <div class="sheet" id="sheet" role="dialog" aria-modal="true">
    <div class="sheetHandle"></div>
    <button class="sheetClose" onclick="closeSheet()" aria-label="قفل">✕</button>
    <div id="sheetContent"></div>
  </div>
</div>
<div id="toast" class="toast hidden"></div>

<script>
var me=null, currentAddr="", usersCache=[], forwardEnabled=true, deferredInstall=null, searchTimer=null;
var currentView="dashboard", viewScroll={}, sheetScrollY=0, sheetIsOpen=false;
var inboxFilter="all", inboxMessages=[], inboxSig="", inboxSeq=0, inboxLimit=100, inboxHasMore=false;
var knownMaxId=null, seenIds=new Set(), newBadgeCount=0;
var waitingAddr="", waitStartId=0, waitDoneCode="", appEntered=false;
var $=function(id){return document.getElementById(id)};
var THEME_NAMES={green:"أخضر",blue:"أزرق",purple:"بنفسجي",amber:"ذهبي",rose:"وردي"};
var THEME_BG={dark:{green:"#07110d",blue:"#060d16",purple:"#0e0818",amber:"#140f04",rose:"#160709"},
light:{green:"#eef7f1",blue:"#edf4fb",purple:"#f3effc",amber:"#fbf5e6",rose:"#fbf0f2"}};
function currentTheme(){return document.documentElement.getAttribute("data-theme")||"green"}
function currentMode(){return document.documentElement.getAttribute("data-mode")||"dark"}
function applyTheme(){
  var t=currentTheme(),m=currentMode();
  var meta=$("themeColorMeta"); if(meta)meta.setAttribute("content",(THEME_BG[m]||{})[t]||"#07110d");
  var sw=document.querySelectorAll("[data-theme-pick]");
  for(var i=0;i<sw.length;i++)sw[i].classList.toggle("active",sw[i].getAttribute("data-theme-pick")===t);
  var mb=document.querySelectorAll(".modeBtn");
  for(var j=0;j<mb.length;j++)mb[j].textContent=(m==="dark"?"☀️ الوضع النهاري":"🌙 الوضع الليلي");
  var lbl=$("themeNameLabel");
  if(lbl)lbl.textContent="الحالي: "+(THEME_NAMES[t]||t)+" — "+(m==="dark"?"ليلي":"نهاري");
}
function setTheme(t){
  if(!THEME_NAMES[t])return;
  document.documentElement.setAttribute("data-theme",t);
  try{localStorage.setItem("rdb-theme",t)}catch(e){}
  applyTheme();
}
function toggleMode(){
  var m=currentMode()==="dark"?"light":"dark";
  document.documentElement.setAttribute("data-mode",m);
  try{localStorage.setItem("rdb-mode",m)}catch(e){}
  applyTheme();
}


// ---------- sheet (message opens in place, page never moves) ----------
function openSheet(html){
  var ov=$("sheetOverlay");
  if(!sheetIsOpen){
    sheetScrollY=window.scrollY||0;
    document.body.style.position="fixed";
    document.body.style.top=(-sheetScrollY)+"px";
    document.body.style.width="100%";
    sheetIsOpen=true;
  }
  if(html!==undefined)$("sheetContent").innerHTML=html;
  $("sheet").scrollTop=0;
  ov.classList.add("open");
}
function closeSheet(){
  if(!sheetIsOpen)return;
  sheetIsOpen=false;
  $("sheetOverlay").classList.remove("open");
  document.body.style.position="";document.body.style.top="";document.body.style.width="";
  window.scrollTo(0,sheetScrollY);
  if(numState&&numState.msgTimer){clearInterval(numState.msgTimer);numState.msgTimer=null}
}
document.addEventListener("keydown",function(e){if(e.key==="Escape")closeSheet()});

// ---------- seen / new / arrival alerts ----------
function seenKey(){return "rdb-seen-"+(me?me.id:"0")}
function loadSeen(){
  try{seenIds=new Set(JSON.parse(localStorage.getItem(seenKey())||"[]"))}catch(e){seenIds=new Set()}
}
function saveSeen(){
  try{localStorage.setItem(seenKey(),JSON.stringify([...seenIds].slice(-500)))}catch(e){}
}
function isNewMsg(m){
  return !seenIds.has(m.id)&&(Date.now()-m.received_at)<15*60000;
}
function markSeen(id){seenIds.add(id);saveSeen();updateBadge()}
function updateBadge(){
  var b=$("inboxBadge");if(!b)return;
  b.textContent=newBadgeCount;
  b.classList.toggle("hidden",!newBadgeCount);
}
function mailSoundOn(){try{return localStorage.getItem("rdb-mail-sound")!=="0"}catch(e){return true}}
function renderMailSoundBtn(){
  var b=$("mailSoundBtn");if(b)b.textContent=mailSoundOn()?"شغال — اضغط للإيقاف":"مقفول — اضغط للتشغيل";
}
function toggleMailSound(){
  try{localStorage.setItem("rdb-mail-sound",mailSoundOn()?"0":"1")}catch(e){}
  renderMailSoundBtn();if(mailSoundOn())beepMail();
}
function beepMail(){
  if(!mailSoundOn())return;
  try{
    if(!numState.audio)numState.audio=new (window.AudioContext||window.webkitAudioContext)();
    var ctx=numState.audio;if(ctx.state==="suspended")ctx.resume();
    [1046,1318].forEach(function(freq,i){
      var o=ctx.createOscillator(),g=ctx.createGain();
      o.frequency.value=freq;o.type="sine";
      g.gain.setValueAtTime(0.001,ctx.currentTime+i*0.16);
      g.gain.exponentialRampToValueAtTime(0.25,ctx.currentTime+i*0.16+0.03);
      g.gain.exponentialRampToValueAtTime(0.001,ctx.currentTime+i*0.16+0.15);
      o.connect(g);g.connect(ctx.destination);
      o.start(ctx.currentTime+i*0.16);o.stop(ctx.currentTime+i*0.16+0.16);
    });
  }catch(e){}
}
function noteIncoming(messages){
  if(!messages)return;
  if(!messages.length){if(knownMaxId===null)knownMaxId=0;return}
  var maxId=Math.max.apply(null,messages.map(function(m){return m.id}));
  if(knownMaxId===null){knownMaxId=maxId;return}
  if(maxId<=knownMaxId)return;
  var fresh=messages.filter(function(m){return m.id>knownMaxId});
  knownMaxId=maxId;
  if(!fresh.length)return;
  newBadgeCount+=fresh.length;updateBadge();
  beepMail();
  try{if(navigator.vibrate)navigator.vibrate([200,100,200])}catch(e){}
  var f=fresh[0];
  toast("📩 رسالة جديدة"+(f.code?" — الكود "+f.code:""));
  if(waitingAddr){
    var hit=fresh.find(function(m){return m.recipient===waitingAddr&&m.code});
    if(hit){waitDoneCode=hit.code;waitingAddr="";renderWaitBanner();copyText(hit.code)}
  }
  if(currentView==="dashboard")loadDashboard();
}

// ---------- waiting-for-code mode ----------
function startWaiting(addr){
  addr=addr||currentAddr;
  if(!addr){toast("ولّد عنوان الأول 🎲");return}
  waitingAddr=addr;waitDoneCode="";waitStartId=knownMaxId||0;
  showView("inbox");
  loadAddrFilter().then(function(){$("addrFilter").value=addr;loadInbox()});
  renderWaitBanner();
  toast("⏳ مستني كود على "+addr);
}
function stopWaiting(){waitingAddr="";waitDoneCode="";renderWaitBanner()}
function renderWaitBanner(){
  var el=$("waitBanner");if(!el)return;
  if(waitDoneCode){
    el.innerHTML='<div class="waitBanner">✅ <b>الكود وصل واتنسخ</b>'
      +'<div class="codeNum">'+esc(waitDoneCode)+'</div>'
      +'<div class="row" style="justify-content:center">'
      +'<button data-code="'+esc(waitDoneCode)+'" onclick="copyCode(event,this.dataset.code)">📋 نسخ الكود</button>'
      +'<button class="secondary" onclick="stopWaiting()">تمام</button></div></div>';
  }else if(waitingAddr){
    el.innerHTML='<div class="waitBanner"><span class="pulse">⏳</span> <b>مستني كود على</b> '
      +'<span class="ltr">'+esc(waitingAddr)+'</span>'
      +'<div class="muted">أول ما يوصل هتسمع صوت والكود هيتنسخ لوحده</div>'
      +'<button class="secondary small" style="margin-top:8px" onclick="stopWaiting()">إلغاء الانتظار</button></div>';
  }else el.innerHTML="";
}
function copyCurrentAddr(){
  if(currentAddr)copyText(currentAddr);else generateAddr();
}

function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]})}
function toast(t){var el=$("toast");el.textContent=t;el.classList.remove("hidden");setTimeout(function(){el.classList.add("hidden")},2600)}
async function api(path,options){
  options=options||{};
  var r=await fetch(path,Object.assign({headers:{"content-type":"application/json"}},options));
  var d=await r.json().catch(function(){return {}});
  if(!r.ok)throw new Error(d.error||"حصل خطأ");
  return d;
}
function fmtDate(ts){return new Date(ts).toLocaleString("ar-EG")}
function relTime(ts){
  var diff=Math.max(0,Date.now()-ts), min=Math.floor(diff/60000);
  if(min<1)return "الآن";
  if(min===1)return "منذ دقيقة";
  if(min===2)return "منذ دقيقتين";
  if(min<60)return "منذ "+min+" دقيقة";
  var h=Math.floor(min/60);
  if(h===1)return "منذ ساعة";
  if(h===2)return "منذ ساعتين";
  if(h<24)return "منذ "+h+" ساعة";
  var d=Math.floor(h/24);
  if(d===1)return "منذ يوم";
  if(d===2)return "منذ يومين";
  return "منذ "+d+" يوم";
}
function copyCode(ev,code){
  if(ev){ev.stopPropagation();ev.preventDefault()}
  copyText(code);
}
function codeChipHtml(code){
  if(!code)return "";
  return '<div class="codeChip" data-code="'+esc(code)+'" onclick="copyCode(event,this.dataset.code)"><span class="muted">كود التحقق</span>'
    +'<span class="codeNum">'+esc(code)+'</span>'
    +'<button data-code="'+esc(code)+'" onclick="copyCode(event,this.dataset.code)">📋 نسخ الكود</button></div>';
}
function senderInitial(sender){
  var t=String(sender||"؟").replace(/<[^>]*>/g,"").trim();
  return (t.charAt(0)||"؟").toUpperCase();
}
function msgHtml(m,showOwner,isNewest){
  var fresh=isNewMsg(m);
  return '<article class="msg'+(isNewest?" newest":"")+'" onclick="openMessage('+m.id+')">'
    +'<div class="avatar">'+esc(senderInitial(m.sender))+'</div>'
    +'<div class="msgBody"><div class="msgTop"><div class="subject">'+esc(m.subject)+'</div>'
    +(fresh?'<span class="newPill">جديد</span>':(isNewest?'<span class="newPill">الأحدث</span>':""))+'</div>'
    +'<div class="meta">'+esc(m.sender)
    +'<br><span class="ltr">'+esc(m.recipient)+'</span>'
    +(m.recipient_label?' <span class="pill">🏷️ '+esc(m.recipient_label)+'</span>':"")
    +(showOwner?' <span class="pill">👤 '+esc(m.owner_username||"غير مصنفة")+'</span>':"")
    +' · <span class="relTime">'+relTime(m.received_at)+'</span></div>'
    +codeChipHtml(m.code)
    +(m.preview?'<div class="preview">'+esc(m.preview)+'</div>':"")
    +'</div></article>';
}

async function boot(){
  applyTheme();
  renderInstall();
  try{
    var d=await api("/api/me"); me=d.user; enterApp();
  }catch(e){
    $("loginView").classList.remove("hidden");
  }
}
function enterApp(){
  $("loginView").classList.add("hidden");
  $("appView").classList.remove("hidden");
  $("whoami").textContent="👤 "+me.username+(me.role==="admin"?" (أدمن)":"");
  $("settingsWhoami").textContent=me.username+(me.role==="admin"?" (أدمن)":"");
  $("acctBtn").title="الحساب: "+me.username+" — تسجيل الخروج من الإعدادات";
  if(me.role==="admin"){$("usersNav").classList.remove("hidden");$("userFilter").classList.remove("hidden");$("forwardRow").classList.remove("hidden")}
  renderInstall();renderMailSoundBtn();loadSeen();updateBadge();
  var startView="dashboard", startMsg=0;
  try{
    var params=new URLSearchParams(location.search);
    var v=params.get("view");
    if(["dashboard","inbox","addresses","numbers","settings"].includes(v))startView=v;
    if(v==="users"&&me.role==="admin")startView=v;
    startMsg=Number(params.get("msg"))||0;
    if(startMsg)startView="inbox";
  }catch(e){}
  showView(startView);
  if(startMsg)openMessage(startMsg);
  if(appEntered)return;
  appEntered=true;
  setInterval(function(){
    if(document.visibilityState!=="visible"||sheetIsOpen)return;
    if(currentView==="inbox")loadInbox(true);
    else if(currentView==="dashboard")loadDashboard(true);
    else pollNewMail();
  },5000);
  document.addEventListener("visibilitychange",function(){
    if(document.visibilityState!=="visible"||sheetIsOpen)return;
    if(currentView==="inbox")loadInbox(true);
    else pollNewMail();
  });
}
async function pollNewMail(){
  try{
    var d=await api("/api/dashboard");
    noteIncoming(d.recent||[]);
  }catch(e){}
}
async function doLogin(){
  try{
    var d=await api("/api/login",{method:"POST",body:JSON.stringify({username:$("loginUser").value.trim(),password:$("loginPass").value})});
    me=d.user; enterApp();
  }catch(e){$("loginError").textContent=e.message}
}
async function doLogout(){
  try{await api("/api/logout",{method:"POST",body:"{}"})}catch(e){}
  try{
    Object.keys(localStorage).forEach(function(k){
      if(k.indexOf("rdb-recent-numbers")===0||k.indexOf("rdb-seen-")===0)localStorage.removeItem(k);
    });
  }catch(e){}
  location.reload();
}

function showView(name){
  viewScroll[currentView]=window.scrollY||0;
  currentView=name;
  if(name==="inbox"){newBadgeCount=0;updateBadge()}
  var views=document.querySelectorAll(".view");
  for(var i=0;i<views.length;i++)views[i].classList.add("hidden");
  $("view-"+name).classList.remove("hidden");
  var btns=document.querySelectorAll(".navBtn");
  for(var j=0;j<btns.length;j++)btns[j].classList.toggle("active",btns[j].getAttribute("data-view")===name);
  if(name==="dashboard")loadDashboard();
  if(name==="inbox"){loadAddrFilter();if(me.role==="admin")loadUserFilter();loadInbox()}
  if(name==="addresses")loadAddresses();
  if(name==="numbers")loadNumbers();
  if(name==="users")loadUsers();
  if(name==="settings")loadSettings();
  window.scrollTo(0,viewScroll[name]||0);
}

async function loadDashboard(quiet){
  try{
    var d=await api("/api/dashboard"), s=d.stats, cards=[];
    noteIncoming(d.recent||[]);
    var withCode=(d.recent||[]).find(function(m){return m.code});
    $("latestCodeCard").innerHTML=withCode
      ?'<div class="latestCode" onclick="openMessage('+withCode.id+')">'
       +'<div class="muted" style="text-align:center">🔑 أحدث كود وصل · '+esc(withCode.sender)+' · '+relTime(withCode.received_at)+'</div>'
       +'<div class="codeNum">'+esc(withCode.code)+'</div>'
       +'<div class="row"><button data-code="'+esc(withCode.code)+'" onclick="copyCode(event,this.dataset.code)">📋 نسخ الكود</button>'
       +'<span class="muted">اضغط على الكارت لفتح الرسالة</span></div></div>'
      :"";
    cards.push(["عناويني",s.my_addresses],["رسائلي",s.my_messages],["رسائل اليوم",s.messages_today]);
    if(me.role==="admin")cards.push(["المستخدمون",s.total_users],["كل العناوين",s.total_addresses],["كل الرسائل",s.total_messages]);
    $("stats").innerHTML=cards.map(function(c){return '<div class="stat"><div class="num">'+c[1]+'</div><div class="lbl">'+c[0]+'</div></div>'}).join("");
    if(d.latest_address&&!currentAddr){currentAddr=d.latest_address;renderLatestAddr()}
    $("recent").innerHTML=d.recent.length?d.recent.map(function(m,i){return msgHtml(m,me.role==="admin",i===0)}).join(""):'<p class="muted">لسه مفيش رسائل.</p>';
  }catch(e){if(!quiet)toast(e.message)}
}

function debouncedInbox(){clearTimeout(searchTimer);searchTimer=setTimeout(function(){loadInbox()},350)}
async function loadAddrFilter(){
  try{
    var d=await api("/api/addresses"), sel=$("addrFilter"), cur=sel.value;
    sel.innerHTML='<option value="">كل العناوين</option>'+d.addresses.map(function(a){
      return '<option value="'+esc(a.address)+'">'+(a.label?"🏷️ "+esc(a.label)+" · ":"")+esc(a.address)+(me.role==="admin"?" — "+esc(a.owner_username||"غير مصنفة"):"")+'</option>';
    }).join("");
    sel.value=cur;
  }catch(e){}
}
async function loadUserFilter(){
  try{
    var d=await api("/api/users"); usersCache=d.users;
    var sel=$("userFilter"), cur=sel.value;
    sel.innerHTML='<option value="">كل المستخدمين</option><option value="unassigned">غير مصنفة</option>'
      +d.users.map(function(u){return '<option value="'+u.id+'">'+esc(u.username)+'</option>'}).join("");
    sel.value=cur;
  }catch(e){}
}
function setInboxFilter(f){
  inboxFilter=f;
  document.querySelectorAll("[data-filter]").forEach(function(b){
    b.classList.toggle("active",b.getAttribute("data-filter")===f);
  });
  inboxSig="";renderInboxList();
}
function renderInboxList(){
  var list=inboxMessages;
  if(inboxFilter==="code")list=list.filter(function(m){return m.code});
  if(inboxFilter==="new")list=list.filter(isNewMsg);
  if(!list.length){
    $("messages").innerHTML='<p class="muted">'
      +(inboxFilter==="code"?"مفيش رسائل فيها كود.":inboxFilter==="new"?"مفيش رسائل جديدة.":"مفيش رسائل مطابقة. ولّد عنوانًا من فوق وابعت له رسالة وهتظهر هنا.")
      +'</p>';
    return;
  }
  if(me.role==="admin"&&!$("userFilter").value){
    var groups={}, order=[];
    list.forEach(function(m){
      var k=m.owner_username||"غير مصنفة";
      if(!groups[k]){groups[k]=[];order.push(k)}
      groups[k].push(m);
    });
    $("messages").innerHTML=order.map(function(k){
      return '<h3 class="groupHead">👤 '+esc(k)+' ('+groups[k].length+')</h3>'
        +groups[k].map(function(m){return msgHtml(m,false,m.id===inboxMessages[0].id)}).join("");
    }).join("");
  }else{
    $("messages").innerHTML=list.map(function(m){
      return msgHtml(m,me.role==="admin",m.id===(inboxMessages[0]&&inboxMessages[0].id));
    }).join("");
  }
}
async function loadInbox(quiet){
  var seq=++inboxSeq;
  try{
    var q=[];
    if($("searchQ").value.trim())q.push("q="+encodeURIComponent($("searchQ").value.trim()));
    if($("addrFilter").value)q.push("address="+encodeURIComponent($("addrFilter").value));
    if(me.role==="admin"&&$("userFilter").value)q.push("user_id="+encodeURIComponent($("userFilter").value));
    q.push("limit="+inboxLimit);
    var d=await api("/api/messages?"+q.join("&"));
    if(seq!==inboxSeq)return; // a newer request already won
    noteIncoming(d.messages||[]);
    $("inboxStatus").textContent="آخر تحديث: "+new Date().toLocaleTimeString("ar-EG")+" — بيتحدث تلقائيًا، وآخر 10 رسائل فقط لكل عنوان.";
    var sig=(d.messages||[]).map(function(m){return m.id+":"+(m.code||"")}).join(",")+"|"+inboxFilter;
    inboxMessages=d.messages||[];
    inboxHasMore=!!d.has_more;
    $("loadMoreRow").classList.toggle("hidden",!inboxHasMore);
    if(sig===inboxSig&&quiet)return; // unchanged: don't touch the list/scroll
    inboxSig=sig;
    renderInboxList();
  }catch(e){if(!quiet)toast(e.message)}
}
function loadMoreMessages(){inboxLimit=Math.min(inboxLimit+100,500);inboxSig="";loadInbox()}
var currentMsg=null, showingTranslation=false;
async function openMessage(id){
  markSeen(id);
  openSheet('<p class="muted" style="padding:26px 0;text-align:center">بيفتح الرسالة…</p>');
  try{
    var d=await api("/api/messages/"+id);
    currentMsg=d.message; showingTranslation=false;
    renderDetail();
  }catch(e){
    $("sheetContent").innerHTML='<p class="muted">'+esc(e.message)+'</p>';
  }
}
function renderDetail(){
  var m=currentMsg; if(!m)return;
  var sheet=$("sheet"), keepScroll=sheet.scrollTop;
  var hasTr=!!m.translated_text;
  $("sheetContent").innerHTML='<h2>'+esc(m.subject)+'</h2>'
    +'<div class="meta">من: '+esc(m.sender)+'<br>إلى: <span class="ltr">'+esc(m.recipient)+'</span>'
    +(m.recipient_label?' <span class="pill">🏷️ '+esc(m.recipient_label)+'</span>':"")
    +(me.role==="admin"?' <span class="pill">👤 '+esc(m.owner_username||"غير مصنفة")+'</span>':"")
    +'<br><span class="relTime">'+relTime(m.received_at)+'</span> · '+fmtDate(m.received_at)+'</div>'
    +codeChipHtml(m.code)
    +'<div class="row" style="margin:10px 0">'
    +(hasTr
      ?'<button class="secondary" onclick="toggleTranslation()">'+(showingTranslation?"عرض الأصل":"عرض الترجمة العربية")+'</button>'
      :'<button class="secondary" id="translateBtn" onclick="translateMsg()">🌐 ترجمة للعربي</button>')
    +'<button class="danger" onclick="deleteMessage('+m.id+')">حذف الرسالة</button></div>'
    +'<p class="muted" style="font-size:12.5px">الترجمة بتتبعت لخدمة ترجمة خارجية، فمتترجمش رسالة فيها بيانات حساسة إلا لو محتاج.</p>'
    +(showingTranslation&&hasTr
      ?'<p class="muted">الترجمة العربية:</p><pre>'+esc(m.translated_text)+'</pre>'
      :'<pre>'+esc(m.body_text||"(لا يوجد نص)")+'</pre>');
  sheet.scrollTop=keepScroll;
}
function toggleTranslation(){showingTranslation=!showingTranslation;renderDetail()}
async function translateMsg(){
  if(!currentMsg)return;
  var btn=$("translateBtn");
  if(btn){btn.disabled=true;btn.textContent="بيترجم…"}
  try{
    var d=await api("/api/messages/"+currentMsg.id+"/translate",{method:"POST",body:"{}"});
    currentMsg.translated_text=d.translated_text;
    showingTranslation=true;
    renderDetail();
    toast("اتترجمت ✅");
  }catch(e){toast(e.message);renderDetail()}
}

async function deleteMessage(id){
  try{
    await api("/api/messages/"+id,{method:"DELETE"});
    closeSheet();inboxSig="";
    if(currentView==="inbox")loadInbox();else loadDashboard();
    toast("اتحذفت الرسالة");
  }catch(e){toast(e.message)}
}

async function copyText(t){
  if(!t)return;
  try{await navigator.clipboard.writeText(t);toast("اتنسخ ✅")}catch(e){toast(t)}
}
function renderLatestAddr(){
  ["currentAddr","topAddr"].forEach(function(id){
    var el=$(id); if(el)el.textContent=currentAddr||"ولّد عنوان 🎲";
  });
}
async function generateAddr(){
  try{
    var d=await api("/api/addresses/generate",{method:"POST",body:"{}"});
    currentAddr=d.address;renderLatestAddr();
    if(!$("view-addresses").classList.contains("hidden"))loadAddresses();
    loadAddrFilter();
    try{
      await navigator.clipboard.writeText(currentAddr);
      toast("اتولد واتنسخ ✅ "+currentAddr);
    }catch(e){toast("اتولد عنوان جديد: "+currentAddr)}
  }catch(e){toast(e.message)}
}
async function customAddr(){
  var name=$("customName").value.trim(); if(!name)return;
  try{
    var d=await api("/api/addresses",{method:"POST",body:JSON.stringify({address:name})});
    currentAddr=d.address;renderLatestAddr();loadAddresses();toast("اتعمل العنوان");
  }catch(e){toast(e.message)}
}
async function loadAddresses(){
  try{
    var d=await api("/api/addresses");
    var mine=d.addresses.filter(function(a){return a.owner_id===me.id}).length;
    $("quotaLabel").textContent=me.role==="admin"?"الأدمن بلا حد أقصى للعناوين.":("عناوينك: "+mine+" من "+me.quota);
    if(!d.addresses.length){$("addrList").innerHTML='<p class="muted">لسه مفيش عناوين. ولّد واحدًا من فوق.</p>';return}
    $("addrList").innerHTML='<div class="tableWrap"><table><tr><th>العنوان</th>'+(me.role==="admin"?"<th>صاحبه</th>":"")+'<th>الرسائل</th><th></th></tr>'
      +d.addresses.map(function(a){
        return '<tr><td><span class="ltr">'+esc(a.address)+'</span>'
          +(a.label?'<br><span class="pill">🏷️ '+esc(a.label)+'</span>':"")+'</td>'
          +(me.role==="admin"?"<td>"+esc(a.owner_username||"غير مصنفة")+"</td>":"")
          +'<td>'+a.count+'</td><td><div class="row">'
          +'<button class="secondary small" data-addr="'+esc(a.address)+'" onclick="copyText(this.dataset.addr)">نسخ</button>'
          +'<button class="secondary small" data-addr="'+esc(a.address)+'" onclick="openAddrInbox(this.dataset.addr)">الرسائل</button>'
          +'<button class="secondary small" data-addr="'+esc(a.address)+'" data-label="'+esc(a.label||"")+'" onclick="labelAddr(this.dataset.addr,this.dataset.label)">🏷️ تسمية</button>'
          +'<button class="secondary small" data-addr="'+esc(a.address)+'" onclick="startWaiting(this.dataset.addr)">⏳ انتظار كود</button>'
          +'<button class="danger small" data-addr="'+esc(a.address)+'" onclick="deleteAddr(this.dataset.addr)">حذف</button>'
          +'</div></td></tr>';
      }).join("")+'</table></div>';
  }catch(e){toast(e.message)}
}
async function openAddrInbox(addr){
  showView("inbox");
  await loadAddrFilter();
  $("addrFilter").value=addr;inboxSig="";loadInbox();
}
async function labelAddr(addr,cur){
  var label=prompt("اسم الخدمة للعنوان ده (مثال: أوبر، أمازون) — فاضي للإلغاء",cur||"");
  if(label===null)return;
  try{
    await api("/api/addresses/"+encodeURIComponent(addr),{method:"PATCH",body:JSON.stringify({label:label.trim()})});
    loadAddresses();loadAddrFilter();toast("اتحفظ الاسم 🏷️");
  }catch(e){toast(e.message)}
}
async function deleteAddr(addr){
  if(!confirm("حذف العنوان ورسائله؟ "+addr))return;
  try{await api("/api/addresses/"+encodeURIComponent(addr),{method:"DELETE"});loadAddresses();toast("اتحذف العنوان")}
  catch(e){toast(e.message)}
}

async function loadUsers(){
  try{
    var d=await api("/api/users"); usersCache=d.users;
    $("usersList").innerHTML='<div class="tableWrap"><table><tr><th>المستخدم</th><th>الدور</th><th>العناوين</th><th>الرسائل</th><th>الحالة</th><th></th></tr>'
      +d.users.map(function(u){
        return '<tr><td class="ltr">'+esc(u.username)+'</td><td>'+(u.role==="admin"?"أدمن":"مستخدم")+'</td>'
          +'<td>'+u.address_count+(u.role==="admin"?"":" / "+u.quota)+'</td><td>'+u.message_count+'</td>'
          +'<td>'+(u.disabled?"معطّل":"شغال")+'</td><td><div class="row">'
          +(u.role!=="admin"
            ?'<button class="secondary small" onclick="toggleUser('+u.id+','+(u.disabled?0:1)+')">'+(u.disabled?"تفعيل":"تعطيل")+'</button>'
             +'<button class="secondary small" onclick="resetPw('+u.id+',\\''+esc(u.username)+'\\')">كلمة سر جديدة</button>'
             +'<button class="secondary small" onclick="setQuota('+u.id+','+u.quota+')">الحد الأقصى</button>'
             +'<button class="danger small" onclick="deleteUser('+u.id+',\\''+esc(u.username)+'\\')">حذف</button>'
            :"")
          +'</div></td></tr>';
      }).join("")+'</table></div>';
  }catch(e){toast(e.message)}
}
async function createUser(){
  try{
    await api("/api/users",{method:"POST",body:JSON.stringify({
      username:$("newUsername").value.trim(),
      password:$("newPassword").value,
      quota:Number($("newQuota").value)||50
    })});
    $("newUsername").value="";$("newPassword").value="";
    loadUsers();toast("اتضاف المستخدم");
  }catch(e){toast(e.message)}
}
async function toggleUser(id,disabled){
  try{await api("/api/users/"+id,{method:"PATCH",body:JSON.stringify({disabled:!!disabled})});loadUsers()}
  catch(e){toast(e.message)}
}
var pendingResetId=null;
function resetPw(id,name){
  pendingResetId=id;
  openSheet('<h2>كلمة سر جديدة</h2><p class="muted">للمستخدم <span class="ltr">'+esc(name)+'</span> — جلسته القديمة هتتقفل.</p>'
    +'<input id="resetPwInput" type="password" placeholder="كلمة السر الجديدة" autocomplete="new-password" style="width:100%">'
    +'<div class="row" style="margin-top:12px"><button onclick="submitResetPw()">حفظ</button>'
    +'<button class="secondary" onclick="closeSheet()">إلغاء</button></div>');
}
async function submitResetPw(){
  var pw=$("resetPwInput").value;
  if(!pw||pw.length<10){toast("كلمة السر لازم 10 حروف على الأقل");return}
  try{
    await api("/api/users/"+pendingResetId+"/reset-password",{method:"POST",body:JSON.stringify({password:pw})});
    closeSheet();toast("اتغيرت كلمة السر");
  }catch(e){toast(e.message)}
}
async function setQuota(id,cur){
  var q=prompt("الحد الأقصى للعناوين",cur);
  if(q===null)return;
  try{await api("/api/users/"+id,{method:"PATCH",body:JSON.stringify({quota:Number(q)})});loadUsers()}
  catch(e){toast(e.message)}
}
async function deleteUser(id,name){
  if(!confirm("حذف المستخدم "+name+"؟ رسائله وعناوينه هتفضل عند الأدمن كغير مصنفة."))return;
  try{await api("/api/users/"+id,{method:"DELETE"});loadUsers();toast("اتحذف المستخدم")}
  catch(e){toast(e.message)}
}

async function loadSettings(){
  renderMailSoundBtn();
  renderPushState();
  try{
    var d=await api("/api/settings");
    forwardEnabled=d.forward_enabled;
    $("forwardBtn").textContent=forwardEnabled?"شغالة — اضغط للإيقاف":"موقوفة — اضغط للتشغيل";
  }catch(e){}
  renderInstall();
}
async function toggleForward(){
  try{
    var d=await api("/api/settings",{method:"PATCH",body:JSON.stringify({forward_enabled:!forwardEnabled})});
    forwardEnabled=d.forward_enabled;loadSettings();toast("اتحفظ الإعداد");
  }catch(e){toast(e.message)}
}
async function changePassword(){
  try{
    await api("/api/change-password",{method:"POST",body:JSON.stringify({
      current_password:$("curPass").value,new_password:$("newPass").value
    })});
    $("curPass").value="";$("newPass").value="";toast("اتغيرت كلمة السر ✅");
  }catch(e){toast(e.message)}
}



// ---------- Web Push UI ----------
var pushSub=null, pushShowCode=false, pushBusy=false;
function pushSupported(){
  return "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
}
function urlB64ToBytes(str){
  var pad="=".repeat((4-str.length%4)%4);
  var b64=(str+pad).replace(/-/g,"+").replace(/_/g,"/");
  var raw=atob(b64), out=new Uint8Array(raw.length);
  for(var i=0;i<raw.length;i++)out[i]=raw.charCodeAt(i);
  return out;
}
async function currentPushSub(){
  if(!pushSupported())return null;
  var reg=await navigator.serviceWorker.ready;
  return reg.pushManager.getSubscription();
}
async function renderPushState(){
  var st=$("pushStatus"), btn=$("pushBtn"), test=$("pushTestBtn"), codeBtn=$("pushCodeBtn");
  if(!st)return;
  codeBtn.textContent=pushShowCode?"شغال — اضغط للإيقاف":"مقفول — اضغط للتشغيل";
  if(!pushSupported()){
    st.textContent=isIos()&&!isStandalone()
      ?"على الآيفون الإشعارات بتشتغل بس بعد ما تضيف الموقع للشاشة الرئيسية وتفتحه من الأيقونة."
      :"المتصفح ده مش بيدعم الإشعارات.";
    btn.disabled=true; test.classList.add("hidden"); return;
  }
  if(Notification.permission==="denied"){
    st.textContent="الإشعارات مرفوضة من إعدادات المتصفح/الموبايل. فعّلها من إعدادات الإشعارات لـ RDB وبعدين ارجع هنا.";
    btn.disabled=true; test.classList.add("hidden"); return;
  }
  btn.disabled=false;
  try{
    pushSub=await currentPushSub();
    if(pushSub){
      // Re-sync with server (heals account switch / lost row).
      await api("/api/push/subscribe",{method:"POST",body:JSON.stringify(
        Object.assign({},pushSub.toJSON(),{show_code:pushShowCode}))}).catch(function(){});
      st.textContent="الإشعارات شغالة على الجهاز ده ✅";
      btn.textContent="إيقاف الإشعارات على الجهاز ده";
      test.classList.remove("hidden");
    }else{
      st.textContent="الإشعارات مقفولة على الجهاز ده.";
      btn.textContent="تفعيل الإشعارات";
      test.classList.add("hidden");
    }
  }catch(e){ st.textContent="مش قادر أتحقق من حالة الإشعارات دلوقتي."; }
}
async function togglePush(){
  if(pushBusy)return; pushBusy=true;
  try{
    if(pushSub){
      var endpoint=pushSub.endpoint;
      await pushSub.unsubscribe().catch(function(){});
      await api("/api/push/unsubscribe",{method:"POST",body:JSON.stringify({endpoint:endpoint})}).catch(function(){});
      pushSub=null; toast("اتقفلت الإشعارات على الجهاز ده");
    }else{
      var cfg=await api("/api/push/config");
      if(!cfg.enabled){toast("الإشعارات لسه مش مفعّلة على السيرفر");return}
      var perm=await Notification.requestPermission();
      if(perm!=="granted"){toast("لازم توافق على الإشعارات عشان تشتغل");return}
      var reg=await navigator.serviceWorker.ready;
      pushSub=await reg.pushManager.subscribe({
        userVisibleOnly:true,
        applicationServerKey:urlB64ToBytes(cfg.public_key)
      });
      await api("/api/push/subscribe",{method:"POST",body:JSON.stringify(
        Object.assign({},pushSub.toJSON(),{show_code:pushShowCode}))});
      toast("الإشعارات اشتغلت ✅");
    }
  }catch(e){ toast(e.message||"حصلت مشكلة في تفعيل الإشعارات"); }
  pushBusy=false;
  renderPushState();
}
async function togglePushCode(){
  pushShowCode=!pushShowCode;
  try{localStorage.setItem("rdb-push-show-code",pushShowCode?"1":"0")}catch(e){}
  if(pushSub){
    await api("/api/push/subscribe",{method:"PATCH",body:JSON.stringify(
      {endpoint:pushSub.endpoint,show_code:pushShowCode})}).catch(function(){});
  }
  renderPushState();
  toast(pushShowCode?"الكود هيظهر في الإشعار":"الكود مش هيظهر في الإشعار");
}
async function testPush(){
  try{
    var d=await api("/api/push/test",{method:"POST",body:"{}"});
    toast(d.sent?"اتبعت إشعار تجريبي، بص على موبايلك 🔔":"مفيش جهاز مشترك لسه");
  }catch(e){toast(e.message)}
}
try{pushShowCode=localStorage.getItem("rdb-push-show-code")==="1"}catch(e){}

// ---------- Numbers UI ----------
var numState={tab:"browse",source:"readable",checks:{},browseNumbers:[],checkFilter:"all",countries:[],browseSlug:"",browseName:"",browsePage:1,candidates:[],saved:[],blocked:[],current:null,messages:[],msgTimer:null,pollTimer:null,audio:null,translations:{}};
function soundOn(){try{return localStorage.getItem("rdb-num-sound")!=="0"}catch(e){return true}}
function renderSoundBtn(){var b=$("soundBtn");if(b)b.textContent=soundOn()?"🔔 الصوت شغال":"🔕 الصوت مقفول"}
function toggleSound(){try{localStorage.setItem("rdb-num-sound",soundOn()?"0":"1")}catch(e){}renderSoundBtn();if(soundOn())beep()}
function beep(){
  if(!soundOn())return;
  try{
    if(!numState.audio)numState.audio=new (window.AudioContext||window.webkitAudioContext)();
    var ctx=numState.audio; if(ctx.state==="suspended")ctx.resume();
    [880,1174].forEach(function(freq,i){
      var o=ctx.createOscillator(),g=ctx.createGain();
      o.frequency.value=freq;o.type="sine";
      g.gain.setValueAtTime(0.001,ctx.currentTime+i*0.16);
      g.gain.exponentialRampToValueAtTime(0.25,ctx.currentTime+i*0.16+0.03);
      g.gain.exponentialRampToValueAtTime(0.001,ctx.currentTime+i*0.16+0.15);
      o.connect(g);g.connect(ctx.destination);
      o.start(ctx.currentTime+i*0.16);o.stop(ctx.currentTime+i*0.16+0.16);
    });
  }catch(e){}
}
document.addEventListener("pointerdown",function initAudio(){
  try{if(!numState.audio&&window.AudioContext)numState.audio=new AudioContext()}catch(e){}
},{once:true});

function flagFor(slug){
  var map={US:"🇺🇸",UK:"🇬🇧",Belgium:"🇧🇪",HongKong:"🇭🇰",Canada:"🇨🇦",Germany:"🇩🇪",France:"🇫🇷",Spain:"🇪🇸",Italy:"🇮🇹",Netherlands:"🇳🇱",Poland:"🇵🇱",Romania:"🇷🇴",Russia:"🇷🇺",Ukraine:"🇺🇦",India:"🇮🇳",Indonesia:"🇮🇩",Philippines:"🇵🇭",Vietnam:"🇻🇳",Thailand:"🇹🇭",Malaysia:"🇲🇾",Singapore:"🇸🇬",Japan:"🇯🇵",Korea:"🇰🇷",China:"🇨🇳",Australia:"🇦🇺",Brazil:"🇧🇷",Mexico:"🇲🇽",Egypt:"🇪🇬",SaudiArabia:"🇸🇦",UAE:"🇦🇪",Turkey:"🇹🇷",Sweden:"🇸🇪",Norway:"🇳🇴",Finland:"🇫🇮",Denmark:"🇩🇰",Austria:"🇦🇹",Switzerland:"🇨🇭",Portugal:"🇵🇹",Greece:"🇬🇷",Czech:"🇨🇿",Hungary:"🇭🇺",Ireland:"🇮🇪",Israel:"🇮🇱",SouthAfrica:"🇿🇦",Nigeria:"🇳🇬",Kenya:"🇰🇪",Pakistan:"🇵🇰",Bangladesh:"🇧🇩"};
  return map[slug]||"🌍";
}
function numStatus(t){var el=$("numbersStatus");if(el)el.textContent=t||""}
async function searchNumber(){
  var q=$("numberSearch").value.trim();
  var box=$("numberSearchResults");
  if(q.replace(/\D/g,"").length<3){toast("اكتب 3 أرقام على الأقل من الرقم");return}
  $("numberSearchClear").classList.remove("hidden");
  box.innerHTML='<p class="muted">بيدور على الرقم في كل المصادر…</p>';
  try{
    var d=await api("/api/numbers/search?q="+encodeURIComponent(q));
    var list=d.results||[];
    if(!list.length){
      box.innerHTML='<p class="muted">مش لاقي الرقم ده في أي مصدر. اتأكد من الرقم أو جرّب جزء تاني منه.</p>';
      return;
    }
    box.innerHTML=list.map(numberCardHtml).join("");
    var exact=list.find(function(n){return n.exact});
    if(exact&&list.length===1){
      openNumber(exact.number,exact.country_slug,exact.country_name,exact.source||"");
    }else{
      numStatus("لقيت "+list.length+" رقم مطابق، اختر اللي عايزه");
    }
  }catch(e){box.innerHTML='<p class="muted">'+esc(e.message)+'</p>';toast(e.message)}
}
function clearNumberSearch(){
  $("numberSearch").value="";$("numberSearchResults").innerHTML="";
  $("numberSearchClear").classList.add("hidden");numStatus("");
}
function showNumTab(tab){
  numState.tab=tab;
  document.querySelectorAll(".numPane").forEach(function(el){el.classList.add("hidden")});
  $("numtab-"+tab).classList.remove("hidden");
  document.querySelectorAll(".numTab").forEach(function(b){b.classList.toggle("active",b.getAttribute("data-numtab")===tab)});
  if(tab==="saved"||tab==="blocked")loadSavedNumbers();
}
async function loadNumbers(){
  renderSoundBtn();showNumTab(numState.tab||"browse");renderRecentNumbers();loadSmsSessionInfo();
  if(!numState.countries.length)loadCountries();
  loadSavedNumbers();
  if(!numState.pollTimer){
    numState.pollTimer=setInterval(function(){
      if(document.visibilityState==="visible"&&!$("view-numbers").classList.contains("hidden"))refreshSavedNumbers(false);
    },20000);
  }
}
async function saveSmsSession(){
  var v=$("smsSessionCookie").value.trim();
  if(!v){toast("الصق الكوكي الأول");return}
  try{
    var d=await api("/api/numbers/session",{method:"POST",body:JSON.stringify({cookie:v})});
    $("smsSessionCookie").value="";toast(d.message||"اتحفظت الجلسة ✅");
    loadSmsSessionInfo();
  }catch(e){toast(e.message)}
}
async function loadSmsSessionInfo(){
  if(!me||me.role!=="admin")return;
  $("smsSessionCard").classList.remove("hidden");
  try{
    var d=await api("/api/numbers/account");
    var h=d.session_health;
    var htxt=h?(" آخر فحص: "+(h.status==="ok"?"✅ شغالة":h.status==="expired"?"⚠️ منتهية أو محجوبة، الصق كوكي جديد":"مش متأكد")+" ("+new Date(h.at).toLocaleString("ar-EG")+")"):"";
    $("smsSessionInfo").textContent=(d.manual_session_at
      ?"فيه جلسة يدوية محفوظة من "+new Date(d.manual_session_at).toLocaleString("ar-EG")+"."
      :"لسه مفيش جلسة يدوية محفوظة.")+htxt;
  }catch(e){}
}
function renderNumSource(){
  document.querySelectorAll(".numSource").forEach(function(b){
    b.classList.toggle("active",b.getAttribute("data-source")===numState.source)});
  $("numSourceNote").textContent=numState.source==="readable"
    ?"أرقام من كذا مصدر مدمجة، رسائلها بتتقرأ على طول من غير حساب، والبلاد الفاضية مخفية"
    :"رسائلها ممكن تكون محجوبة لحد تسجيل الدخول";
}
function setNumSource(source){
  if(numState.source===source)return;
  numState.source=source;numState.countries=[];renderNumSource();
  backToCountries();loadCountries();
}
async function loadCountries(){
  renderNumSource();
  numStatus("بيجيب البلاد…");
  try{
    var d=await api("/api/numbers/countries?source="+numState.source);
    numState.countries=d.countries||[];renderCountries();numStatus("");
  }catch(e){numStatus(e.message);toast(e.message)}
}
function renderCountries(){
  var q=($("countrySearch").value||"").trim().toLowerCase();
  var list=numState.countries.filter(function(c){return !q||c.name.toLowerCase().includes(q)||c.slug.toLowerCase().includes(q)});
  $("countriesGrid").innerHTML=list.length?list.map(function(c){
    return '<button class="numCard countryCard" data-slug="'+esc(c.slug)+'" data-name="'+esc(c.name)+'" onclick="browseCountry(this.dataset.slug,this.dataset.name,1)">'
      +'<div style="font-size:26px">'+flagFor(c.slug)+'</div><b>'+esc(c.name)+'</b>'
      +'<div class="muted">'+(c.count!=null?c.count+" رقم":"")+'</div></button>';
  }).join(""):'<p class="muted">مفيش بلاد مطابقة.</p>';
}
function backToCountries(){
  $("browseCard").classList.add("hidden");
  $("countriesCard").classList.remove("hidden");
}
async function browseCountry(slug,name,page){
  numState.browseSlug=slug;numState.browseName=name||slug;numState.browsePage=page||1;
  $("countriesCard").classList.add("hidden");
  $("browseCard").classList.remove("hidden");
  $("browseTitle").textContent=flagFor(slug)+" أرقام "+numState.browseName;
  $("browsePageLabel").textContent="صفحة "+numState.browsePage;
  $("browseNumbers").innerHTML='<p class="muted">بيجيب الأرقام…</p>';
  try{
    var d=await api("/api/numbers/browse?slug="+encodeURIComponent(slug)+"&page="+numState.browsePage+"&source="+numState.source);
    numState.browseNumbers=(d.numbers||[]).map(function(n){
      return {number:n.number,country_slug:slug,country_name:numState.browseName,source:n.source||"",
        last_message_at_text:n.last_message_at_text,message_count:n.message_count}});
    renderBrowseNumbers();
  }catch(e){$("browseNumbers").innerHTML='<p class="muted">'+esc(e.message)+'</p>'}
}
function renderBrowseNumbers(){
  var list=numState.browseNumbers.filter(function(n){
    if(numState.checkFilter==="all")return true;
    var c=numState.checks[n.country_slug+":"+n.number];
    return c&&c.status===numState.checkFilter;
  });
  $("browseNumbers").innerHTML=list.length?list.map(numberCardHtml).join("")
    :'<p class="muted">مفيش أرقام مطابقة. افحص الأول عشان تظهر الحالات.</p>';
}
function browsePage(delta){
  var next=Math.max(1,numState.browsePage+delta);
  browseCountry(numState.browseSlug,numState.browseName,next);
}
function savedRecordFor(number,slug){
  return numState.saved.concat(numState.blocked).find(function(r){
    return r.number===number&&r.country_slug===slug&&(me.role!=="admin"||r.owner_id===me.id);
  });
}
function checkLineHtml(n,rec){
  var c=numState.checks[n.country_slug+":"+n.number];
  if(c)return '<div class="meta" style="margin-top:6px">'+esc(c.label)
    +(c.from_cache?" · من الكاش":"")+' · اتفحص '+new Date(c.checked_at).toLocaleString("ar-EG")+'</div>'
    +(c.uber_label?'<div class="meta" style="margin-top:2px">'+esc(c.uber_label)+'</div>':"");
  var src=(rec&&rec.check_status)?rec:(n.check_status?n:null);
  if(src&&src.check_at)return '<div class="meta" style="margin-top:6px">'
    +esc(src.check_detail||src.check_status)+' · آخر فحص '
    +new Date(Number(src.check_at)).toLocaleString("ar-EG")+'</div>'
    +((src.uber_detail||src.uber_label)?'<div class="meta" style="margin-top:2px">'+esc(src.uber_detail||src.uber_label)+'</div>':"");
  return "";
}
async function checkNumbers(list,btn){
  list=(list||[]).slice();
  if(!list.length){toast("مفيش أرقام للفحص");return}
  var label=btn?btn.textContent:"";
  if(btn){btn.disabled=true;btn.textContent="بيفحص…"}
  var done=0,counts={};
  var renderProgress=function(){
    var pct=Math.round(done/list.length*100);
    numStatus("الفحص: "+done+"/"+list.length+" ("+pct+"%) — ✅"+(counts.active||0)
      +" 🟡"+(counts.slow||0)+" 💤"+(counts.quiet||0)+" ❌"+(counts.gone||0)
      +" 🚗علامة حظر Uber: "+(counts.uber_risk||0));
  };
  renderProgress();
  try{
    for(var i=0;i<list.length;i+=5){
      var batch=list.slice(i,i+5);
      var d=await api("/api/numbers/check",{method:"POST",body:JSON.stringify({
        force:list.length===1,
        numbers:batch.map(function(n){return {number:n.number,slug:n.country_slug,source:n.source||""}})})});
      (d.results||[]).forEach(function(r){
        numState.checks[r.country_slug+":"+r.number]=r;
        counts[r.status]=(counts[r.status]||0)+1;
        if(r.uber_status==="uber_risk")counts.uber_risk=(counts.uber_risk||0)+1;
      });
      done+=batch.length;renderProgress();
      renderBrowseNumbers();renderSavedNumbers();
    }
    numStatus("خلص الفحص ✅ "+list.length+" رقم: شغال "+(counts.active||0)
      +"، هادي "+(counts.slow||0)+"، ساكت "+(counts.quiet||0)
      +"، مش موجود "+(counts.gone||0)+"، وعلامة حظر Uber على "+(counts.uber_risk||0)
      +". النتائج اتحفظت بتاريخها على الكروت، وفحص Uber من سجل الرسائل بس من غير ما نبعت أي كود.");
    loadSavedNumbers();
  }catch(e){numStatus(e.message);toast(e.message)}
  if(btn){btn.disabled=false;btn.textContent=label||"🔍 افحص تاني"}
}
function numberCardHtml(n){
  var rec=n.id?n:savedRecordFor(n.number,n.country_slug);
  var status=rec?rec.status:"";
  var label=(rec&&rec.label)||n.label||"";
  var chk=numState.checks[n.country_slug+":"+n.number];
  var code=(chk&&chk.latest_code)||(rec&&rec.latest_code)||n.latest_code||"";
  var hasNew=!!(rec&&rec._hasNew);
  var attrs=' data-number="'+esc(n.number)+'" data-slug="'+esc(n.country_slug)+'" data-name="'+esc(n.country_name||"")+'" data-source="'+esc(n.source||"")+'" data-id="'+(rec?rec.id:"")+'"';
  return '<article class="numCard'+(hasNew?" hasNew":"")+'">'
    +'<div class="row" style="justify-content:space-between"><span>'+flagFor(n.country_slug)+' '+esc(n.country_name||n.country_slug)+'</span>'
    +(hasNew?'<span class="newPill">رسالة جديدة</span>':"")
    +(status?'<span class="pill">'+esc({saved:"محفوظ",used:"استخدمته",blocked:"محظور"}[status]||status)+'</span>':"")
    +(me.role==="admin"&&rec&&rec.owner_username?'<span class="pill">👤 '+esc(rec.owner_username)+'</span>':"")
    +'</div>'
    +(label?'<div style="font-weight:800;margin-top:6px">🏷️ '+esc(label)+'</div>':"")
    +'<div class="numBig" style="margin:8px 0">+'+esc(n.number)+'</div>'
    +'<div class="meta">'+esc(n.last_message_at_text||(rec&&rec.last_message_at_text)||"")
    +(n.message_count!=null?" · "+n.message_count+" رسالة":"")+'</div>'
    +checkLineHtml(n,rec)
    +codeChipHtml(code)
    +'<div class="row" style="margin-top:10px">'
    +'<button class="small"'+attrs+' onclick="openNumber(this.dataset.number,this.dataset.slug,this.dataset.name,this.dataset.source)">فتح الرسائل</button>'
    +'<button class="secondary small" data-number="'+esc(n.number)+'" onclick="copyText(this.dataset.number)">📋 نسخ الرقم</button>'
    +'<button class="secondary small"'+attrs+' onclick="checkNumbers([{number:this.dataset.number,country_slug:this.dataset.slug,source:this.dataset.source}],this)">🔍 افحص</button>'
    +(status!=="blocked"
      ?'<button class="secondary small"'+attrs+' onclick="saveNumber(this.dataset)">'+(rec?"تسمية":"حفظ / تسمية")+'</button>'
       +'<button class="secondary small"'+attrs+' data-status="used" onclick="setNumberStatus(this.dataset,this.dataset.status)">استخدمته</button>'
       +'<button class="danger small"'+attrs+' data-status="blocked" onclick="setNumberStatus(this.dataset,this.dataset.status)">حظر</button>'
      :'<button class="secondary small"'+attrs+' data-status="saved" onclick="setNumberStatus(this.dataset,this.dataset.status)">إلغاء الحظر</button>')
    +(rec?'<button class="danger small" data-id="'+rec.id+'" onclick="deleteSavedNumber(this.dataset.id)">حذف</button>':"")
    +'</div></article>';
}
async function generateNumbers(){
  var btn=$("genBtn");btn.disabled=true;btn.textContent="بيولد ويفحص…";
  numStatus("بنفحص الأرقام واحد واحد، استنى شوية…");
  try{
    var d=await api("/api/numbers/generate",{method:"POST",body:JSON.stringify({
      base:$("genBase").value.trim(),slug:$("genSlug").value.trim()||"US",
      count:Number($("genCount").value)||10})});
    numState.candidates=d.candidates||[];
    $("genResults").innerHTML=numState.candidates.length?numState.candidates.map(function(n){
      return numberCardHtml({number:n.number,country_slug:n.country_slug,country_name:n.country_name,
        latest_code:n.latest_code,last_message_at_text:n.last_message_at_text});
    }).join(""):'<p class="muted">مفيش أرقام صالحة في المحاولة دي، جرّب تاني.</p>';
    numStatus("اتفحص "+d.checked+" رقم: "+numState.candidates.length+" شغال، و"+d.blocked+" راح المحظورة.");
    loadSavedNumbers();
  }catch(e){numStatus(e.message);toast(e.message)}
  btn.disabled=false;btn.textContent="توليد وفحص";
}
async function loadSavedNumbers(){
  try{
    var d=await api("/api/numbers/saved");
    var all=d.numbers||[];
    var prevNew={};
    numState.saved.forEach(function(r){if(r._hasNew)prevNew[r.id]=true});
    numState.saved=all.filter(function(r){return r.status!=="blocked"});
    numState.saved.forEach(function(r){if(prevNew[r.id])r._hasNew=true});
    numState.blocked=all.filter(function(r){return r.status==="blocked"});
    renderSavedNumbers();
  }catch(e){toast(e.message)}
}
function renderSavedNumbers(){
  var rank={active:0,slow:1,quiet:2,gated:3,unknown:4,gone:5};
  var sorted=numState.saved.slice().sort(function(a,b){
    var ca=numState.checks[a.country_slug+":"+a.number],cb=numState.checks[b.country_slug+":"+b.number];
    var ra=rank[(ca&&ca.status)||a.check_status]??9,rb=rank[(cb&&cb.status)||b.check_status]??9;
    return ra-rb;
  }).filter(function(r){
    if(numState.checkFilter==="all")return true;
    var c=numState.checks[r.country_slug+":"+r.number];
    return ((c&&c.status)||r.check_status)===numState.checkFilter;
  });
  var group=function(list){
    if(me.role!=="admin")return list.map(numberCardHtml).join("");
    var groups={},order=[];
    list.forEach(function(r){var k=r.owner_username||"غير مصنفة";if(!groups[k]){groups[k]=[];order.push(k)}groups[k].push(r)});
    return order.map(function(k){
      return '<h3 class="groupHead" style="grid-column:1/-1">👤 '+esc(k)+' ('+groups[k].length+')</h3>'+groups[k].map(numberCardHtml).join("");
    }).join("");
  };
  $("savedNumbers").innerHTML=sorted.length?group(sorted)
    :'<p class="muted">لسه مفيش أرقام محفوظة. ولّد أو تصفح واحفظ اللي يعجبك.</p>';
  $("blockedNumbers").innerHTML=numState.blocked.length?group(numState.blocked)
    :'<p class="muted">مفيش أرقام محظورة.</p>';
}
async function saveNumber(ds){
  var label=prompt("اسم للرقم ده (اختياري، مثال: أوبر 1)");
  if(label===null)return;
  try{
    await api("/api/numbers/saved",{method:"POST",body:JSON.stringify({
      number:ds.number,slug:ds.slug,country_name:ds.name,label:label,status:"saved",source:ds.source||""})});
    toast("اتحفظ الرقم ⭐");loadSavedNumbers();
  }catch(e){toast(e.message)}
}
async function setNumberStatus(ds,status){
  try{
    if(ds.id){
      await api("/api/numbers/saved/"+ds.id,{method:"PATCH",body:JSON.stringify({status:status})});
    }else{
      await api("/api/numbers/saved",{method:"POST",body:JSON.stringify({
        number:ds.number,slug:ds.slug,country_name:ds.name,status:status,source:ds.source||""})});
    }
    toast(status==="blocked"?"اتحظر الرقم 🚫":status==="used"?"اتعلم كمستخدم ✅":"اتحفظ الرقم ⭐");
    loadSavedNumbers();
  }catch(e){toast(e.message)}
}
async function deleteSavedNumber(id){
  if(!confirm("حذف الرقم ده من المحفوظة؟"))return;
  try{await api("/api/numbers/saved/"+id,{method:"DELETE"});loadSavedNumbers();toast("اتحذف")}
  catch(e){toast(e.message)}
}
function recentNumbersKey(){return "rdb-recent-numbers-"+(me?me.id:"0")}
function recentNumbersList(){
  try{return JSON.parse(localStorage.getItem(recentNumbersKey())||"[]")}catch(e){return[]}
}
function pushRecentNumber(number,slug,name,source){
  var list=recentNumbersList().filter(function(r){return !(r.number===number&&r.slug===slug)});
  list.unshift({number:number,slug:slug,name:name||slug,source:source||""});
  try{localStorage.setItem(recentNumbersKey(),JSON.stringify(list.slice(0,8)))}catch(e){}
  renderRecentNumbers();
}
function renderRecentNumbers(){
  var el=$("recentNumbers");if(!el)return;
  var list=recentNumbersList();
  el.innerHTML=list.length?'<div class="row" style="margin:8px 0"><span class="muted">آخر أرقام فتحتها:</span>'
    +list.map(function(r){
      return '<button class="secondary small" data-number="'+esc(r.number)+'" data-slug="'+esc(r.slug)+'" data-name="'+esc(r.name)+'" data-source="'+esc(r.source||"")+'" onclick="openNumber(this.dataset.number,this.dataset.slug,this.dataset.name,this.dataset.source)">'+flagFor(r.slug)+' <span class="ltr">+'+esc(r.number)+'</span></button>';
    }).join("")+'</div>':"";
}
async function openNumber(number,slug,name,source){
  numState.current={number:number,slug:slug,name:name||slug,page:1,source:source||""};
  openSheet('<p class="muted" style="padding:26px 0;text-align:center">بيجيب رسائل الرقم…</p>');
  numState.translations={};
  pushRecentNumber(number,slug,name,source);
  var rec=savedRecordFor(number,slug);
  if(rec)rec._hasNew=false;
  renderSavedNumbers();
  await loadNumberMessages();
  if(numState.msgTimer)clearInterval(numState.msgTimer);
  numState.msgTimer=setInterval(function(){
    if(document.visibilityState==="visible"&&sheetIsOpen)loadNumberMessages(true);
  },15000);
}
function closeNumber(){closeSheet()}
async function loadNumberMessages(quiet){
  var cur=numState.current;if(!cur)return;
  var box=$("sheetContent");
  if(!quiet&&!numState.messages.length)box.innerHTML='<p class="muted">بيجيب رسائل +'+esc(cur.number)+'…</p>';
  try{
    var d=await api("/api/numbers/messages?slug="+encodeURIComponent(cur.slug)
      +"&number="+encodeURIComponent(cur.number)+"&page="+cur.page
      +(cur.source?"&source="+encodeURIComponent(cur.source):""));
    var prevFirst=numState.messages.length?numState.messages[0].text+"|"+numState.messages[0].sender:"";
    numState.messages=d.messages||[];
    var first=numState.messages.length?numState.messages[0].text+"|"+numState.messages[0].sender:"";
    if(quiet&&prevFirst&&first&&first!==prevFirst){
      beep();toast("📩 رسالة جديدة على +"+cur.number);
    }
    renderNumberDetail();
  }catch(e){
    box.innerHTML='<div class="row"><button class="secondary small" onclick="closeNumber()">← رجوع</button></div>'
      +'<h2 class="ltr" style="text-align:left">+'+esc(cur.number)+'</h2><p class="muted">'+esc(e.message)+'</p>';
    if(!quiet)toast(e.message);
  }
}
function renderNumberDetail(){
  var cur=numState.current;
  var attrs=' data-number="'+esc(cur.number)+'" data-slug="'+esc(cur.slug)+'" data-name="'+esc(cur.name)+'"';
  var sheet=$("sheet"), keepScroll=sheet.scrollTop;
  $("sheetContent").innerHTML=
    '<div class="row"><button class="secondary small" onclick="loadNumberMessages()">🔄 تحديث</button>'
    +'<span class="muted">بيتحدث كل 15 ثانية</span></div>'
    +'<h2 style="margin:10px 0 2px">'+flagFor(cur.slug)+' <span class="ltr">+'+esc(cur.number)+'</span></h2>'
    +'<div class="row"><button class="secondary small" data-number="'+esc(cur.number)+'" onclick="copyText(this.dataset.number)">📋 نسخ الرقم</button>'
    +'<button class="secondary small"'+attrs+' onclick="saveNumber(this.dataset)">⭐ حفظ / تسمية</button>'
    +'<button class="secondary small"'+attrs+' data-status="used" onclick="setNumberStatus(this.dataset,this.dataset.status)">استخدمته</button>'
    +'<button class="danger small"'+attrs+' data-status="blocked" onclick="setNumberStatus(this.dataset,this.dataset.status)">حظر</button></div>'
    +(numState.messages.length?numState.messages.map(function(m,i){
      var tr=numState.translations[m.sender+"|"+m.text];
      return '<article class="smsMsg"><div class="meta">من: <span class="ltr">'+esc(m.sender)+'</span>'
        +(m.time?' · '+esc(m.time):"")+'</div>'
        +codeChipHtml(m.code)
        +'<div class="smsText">'+esc(tr?tr.text:m.text)+'</div>'
        +'<div class="row" style="margin-top:8px"><button class="secondary small" data-idx="'+i+'" onclick="translateSms(this.dataset.idx)">'
        +(tr?"عرض الأصل":"🌐 ترجمة للعربي")+'</button></div></article>';
    }).join(""):'<p class="muted">لسه مفيش رسائل على الرقم ده.</p>')
    +'<div class="row" style="margin-top:12px">'
    +'<button class="secondary small" onclick="numberMsgPage(-1)">السابق</button>'
    +'<span class="muted">صفحة '+cur.page+'</span>'
    +'<button class="secondary small" onclick="numberMsgPage(1)">التالي</button></div>';
  sheet.scrollTop=keepScroll;
}
function numberMsgPage(delta){
  numState.current.page=Math.max(1,numState.current.page+delta);
  numState.translations={};loadNumberMessages();
}
async function translateSms(idx){
  idx=Number(idx);
  var m=numState.messages[idx];if(!m)return;
  var key=m.sender+"|"+m.text;
  if(numState.translations[key]){delete numState.translations[key];renderNumberDetail();return}
  toast("بيترجم…");
  try{
    var d=await api("/api/numbers/translate",{method:"POST",body:JSON.stringify({text:m.text})});
    numState.translations[key]={text:d.translated_text};
    renderNumberDetail();
  }catch(e){toast(e.message)}
}
async function refreshSavedNumbers(manual){
  try{
    var d=await api("/api/numbers/refresh",{method:"POST",body:"{}"});
    var fresh=(d.numbers||[]).filter(function(r){return r.has_new});
    if(fresh.length){
      beep();
      fresh.forEach(function(r){toast("📩 رسالة جديدة على +"+r.number+(r.latest_code?" — الكود "+r.latest_code:""))});
    }else if(manual){toast("مفيش رسائل جديدة")}
    await loadSavedNumbers();
    fresh.forEach(function(r){
      var rec=numState.saved.find(function(x){return x.id===r.id});
      if(rec)rec._hasNew=true;
    });
    if(fresh.length)renderSavedNumbers();
  }catch(e){if(manual)toast(e.message)}
}

// PWA install
window.addEventListener("beforeinstallprompt",function(e){
  e.preventDefault();deferredInstall=e;renderInstall();
});
function isIos(){return /iphone|ipad|ipod/i.test(navigator.userAgent)}
function isStandalone(){return window.matchMedia("(display-mode: standalone)").matches||navigator.standalone===true}
function installHtml(){
  if(isStandalone())return '<h2 style="margin-top:0">📱 التطبيق</h2><p class="muted">الصفحة مثبّتة كتطبيق على جهازك ✅</p>';
  if(deferredInstall)return '<h2 style="margin-top:0">📱 ثبّت التطبيق</h2><p class="muted">ثبّت الصفحة كتطبيق على موبايلك عشان تفتحها من الأيقونة على طول.</p><button onclick="installApp()">تثبيت التطبيق</button>';
  if(isIos())return '<h2 style="margin-top:0">📱 ثبّت التطبيق على آيفون</h2><p class="muted">افتح الصفحة في Safari، اضغط زر المشاركة ⬆️، وبعدين «إضافة إلى الشاشة الرئيسية». هتظهر أيقونة تفتح البريد كتطبيق.</p>';
  return '<h2 style="margin-top:0">📱 ثبّت التطبيق</h2><p class="muted">من قائمة المتصفح اختر «تثبيت التطبيق» أو «إضافة إلى الشاشة الرئيسية» عشان تفتح البريد من أيقونة زي أي تطبيق.</p>';
}
function renderInstall(){
  var html=installHtml();
  ["installCard","installCardLogin","installCardSettings"].forEach(function(id){
    var el=$(id); if(el)el.innerHTML=html;
  });
}
async function installApp(){
  if(!deferredInstall)return;
  deferredInstall.prompt();
  await deferredInstall.userChoice;
  deferredInstall=null;renderInstall();
}
if("serviceWorker" in navigator){
  navigator.serviceWorker.register("/sw.js").catch(function(){});
}
boot();
</script></body></html>`;

// ---------- API ----------
function publicUser(u) {
  return { id: u.id, username: u.username, role: u.role, quota: u.quota };
}

async function handleLogin(request, env) {
  if (!env.SESSION_SECRET) return json({ error: "إعدادات السيرفر ناقصة، كلم الأدمن" }, 500);
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  if (rateLimited("login:" + ip, 30, 5 * 60_000)) {
    return json({ error: "محاولات كتير، استنى شوية وحاول تاني" }, 429);
  }
  const rawBody = await request.json().catch(() => ({}));
  const body = rawBody && typeof rawBody === "object" && !Array.isArray(rawBody) ? rawBody : {};
  const username = normalizeUsername(body.username);
  const password = String(body.password || "");
  if (!username || !password) return json({ error: "اكتب اسم المستخدم وكلمة السر" }, 400);
  const user = await env.DB.prepare("SELECT * FROM users WHERE username=?1").bind(username).first();
  if (!user) {
    // Spend the same PBKDF2 time so timing doesn't reveal valid usernames.
    await hashPassword(password, "AAAAAAAAAAAAAAAAAAAAAA", PBKDF2_ITERATIONS).catch(() => {});
    return json({ error: "اسم المستخدم أو كلمة السر غلط" }, 401);
  }
  const failKey = "loginfail:" + ip + ":" + username;
  if (loginFailures(failKey, LOCK_MS).length >= MAX_FAILED_LOGINS) {
    return json({ error: "محاولات غلط كتير من الشبكة دي، استنى شوية وحاول تاني" }, 429);
  }
  if (user.locked_until && user.locked_until > Date.now()) {
    const mins = Math.ceil((user.locked_until - Date.now()) / 60_000);
    return json({ error: `الحساب مقفول مؤقتًا بسبب محاولات غلط كتير، حاول بعد ${mins} دقيقة` }, 429);
  }
  const ok = await verifyPassword(password, user);
  if (!ok) {
    loginFailures(failKey, LOCK_MS).push(Date.now());
    const row = await env.DB.prepare(
      "UPDATE users SET failed_attempts=failed_attempts+1 WHERE id=?1 RETURNING failed_attempts"
    ).bind(user.id).first().catch(() => null);
    const failed = Number(row?.failed_attempts || (user.failed_attempts || 0) + 1);
    // Admins are exempt from the account-wide DB lock: anyone could
    // otherwise lock the admin out by failing logins on purpose. The
    // IP+username throttle above still slows guessing down.
    if (failed >= MAX_FAILED_LOGINS && user.role !== "admin") {
      await env.DB.prepare("UPDATE users SET failed_attempts=0, locked_until=?1 WHERE id=?2")
        .bind(Date.now() + LOCK_MS, user.id).run();
    }
    return json({ error: "اسم المستخدم أو كلمة السر غلط" }, 401);
  }
  if (user.disabled) return json({ error: "الحساب ده معطّل، كلم الأدمن" }, 403);
  rateBuckets.delete(failKey);
  await env.DB.prepare("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?1").bind(user.id).run();
  const session = await makeSession(env, user);
  return json({ ok: true, user: publicUser(user) }, 200, {
    "set-cookie": sessionCookie(session, SESSION_DAYS * 86400),
  });
}

async function countAddresses(env, userId) {
  const row = await env.DB.prepare("SELECT COUNT(*) AS c FROM addresses WHERE owner_id=?1").bind(userId).first();
  return Number(row?.c || 0);
}

async function checkQuota(env, user) {
  if (user.role === "admin") return true;
  return (await countAddresses(env, user.id)) < (user.quota ?? DEFAULT_QUOTA);
}

const RESERVED_LOCALS = new Set(["admin","postmaster","abuse","root","support","security","webmaster","hostmaster","noreply","no-reply","mailer-daemon","info","contact"]);
async function createAddressFor(env, user, address) {
  if (RESERVED_LOCALS.has(address.split("@")[0]) && user.role !== "admin") {
    return { error: "الاسم ده محجوز، اختار اسم تاني", status: 400 };
  }
  const existing = await env.DB.prepare("SELECT address, owner_id FROM addresses WHERE address=?1").bind(address).first();
  if (existing) {
    if (existing.owner_id === user.id || user.role === "admin") return { address, existing: true };
    if (existing.owner_id != null) return { error: "العنوان ده مستخدم بالفعل، اختار اسم تاني", status: 409 };
    // Unassigned (mail arrived before anyone created it): claimable, but the
    // old unassigned mail is wiped so nobody inherits someone else's codes.
    if (!(await checkQuota(env, user))) {
      return { error: "وصلت للحد الأقصى لعناوينك، كلم الأدمن يزوده أو احذف عنوان قديم", status: 403 };
    }
    await env.DB.prepare("DELETE FROM messages WHERE recipient=?1 AND owner_id IS NULL").bind(address).run();
    await env.DB.prepare("UPDATE addresses SET owner_id=?1, last_used_at=?2 WHERE address=?3 AND owner_id IS NULL")
      .bind(user.id, Date.now(), address).run();
    return { address, claimed: true };
  }
  if (!(await checkQuota(env, user))) {
    return { error: "وصلت للحد الأقصى لعناوينك، كلم الأدمن يزوده أو احذف عنوان قديم", status: 403 };
  }
  const now = Date.now();
  try {
    await env.DB.prepare(
      "INSERT INTO addresses(address, created_at, last_used_at, owner_id) VALUES(?1, ?2, ?2, ?3)"
    ).bind(address, now, user.id).run();
  } catch {
    return { error: "العنوان ده مستخدم بالفعل، اختار اسم تاني", status: 409 };
  }
  return { address };
}

async function handleApi(request, env, url) {
  await ensureDb(env);

  if (url.pathname === "/api/health" && request.method === "GET") {
    try {
      await env.DB.prepare("SELECT 1 AS ok").first();
      return json({ ok: true, time: Date.now() });
    } catch {
      return json({ ok: false, time: Date.now() }, 503);
    }
  }
  if (url.pathname === "/api/login" && request.method === "POST") return handleLogin(request, env);

  const user = await sessionUser(request, env);
  if (!user) return json({ error: "سجل دخول الأول" }, 401);
  const isAdmin = user.role === "admin";
  const rawBody = ["POST", "PATCH", "PUT"].includes(request.method)
    ? await request.json().catch(() => ({}))
    : {};
  const body = rawBody && typeof rawBody === "object" && !Array.isArray(rawBody) ? rawBody : {};

  if (url.pathname === "/api/me") return json({ ok: true, domain: DOMAIN, user: publicUser(user) });
  if (url.pathname === "/api/logout" && request.method === "POST") {
    return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
  }

  if (url.pathname === "/api/dashboard" && request.method === "GET") {
    const dayStart = new Date(); dayStart.setUTCHours(0, 0, 0, 0);
    const one = async (sql, ...binds) => {
      const row = await env.DB.prepare(sql).bind(...binds).first();
      return Number(row?.c || 0);
    };
    const stats = {
      my_addresses: await one("SELECT COUNT(*) AS c FROM addresses WHERE owner_id=?1", user.id),
      my_messages: isAdmin
        ? await one("SELECT COUNT(*) AS c FROM messages")
        : await one("SELECT COUNT(*) AS c FROM messages WHERE owner_id=?1", user.id),
      messages_today: isAdmin
        ? await one("SELECT COUNT(*) AS c FROM messages WHERE received_at>=?1", dayStart.getTime())
        : await one("SELECT COUNT(*) AS c FROM messages WHERE owner_id=?1 AND received_at>=?2", user.id, dayStart.getTime()),
    };
    if (isAdmin) {
      stats.total_users = await one("SELECT COUNT(*) AS c FROM users");
      stats.total_addresses = await one("SELECT COUNT(*) AS c FROM addresses");
      stats.total_messages = await one("SELECT COUNT(*) AS c FROM messages");
    }
    const recentStmt = isAdmin
      ? env.DB.prepare(
          `SELECT m.id, m.recipient, m.sender, m.subject, m.code, m.received_at, m.owner_id,
                  u.username AS owner_username, a.label AS recipient_label, substr(m.body_text,1,1000) AS _body, substr(m.body_text,1,300) AS preview, m.code_scan_done
           FROM messages m LEFT JOIN users u ON u.id=m.owner_id LEFT JOIN addresses a ON a.address=m.recipient
           ORDER BY m.received_at DESC, m.id DESC LIMIT 5`
        )
      : env.DB.prepare(
          `SELECT m.id, m.recipient, m.sender, m.subject, m.code, m.received_at, m.owner_id,
                  u.username AS owner_username, a.label AS recipient_label, substr(m.body_text,1,1000) AS _body, substr(m.body_text,1,300) AS preview, m.code_scan_done
           FROM messages m LEFT JOIN users u ON u.id=m.owner_id LEFT JOIN addresses a ON a.address=m.recipient
           WHERE m.owner_id=?1 ORDER BY m.received_at DESC, m.id DESC LIMIT 5`
        ).bind(user.id);
    const recentRows = (await recentStmt.all()).results || [];
    for (const m of recentRows) await backfillCode(env, m);
    const latestRow = await env.DB.prepare(
      "SELECT address FROM addresses WHERE owner_id=?1 ORDER BY created_at DESC, last_used_at DESC LIMIT 1"
    ).bind(user.id).first();
    return json({ stats, recent: recentRows, latest_address: latestRow ? latestRow.address : "" });
  }

  // Addresses
  if (url.pathname === "/api/addresses" && request.method === "GET") {
    const stmt = isAdmin
      ? env.DB.prepare(
          `SELECT a.address, a.owner_id, a.label, a.last_used_at, u.username AS owner_username, COUNT(m.id) AS count
           FROM addresses a LEFT JOIN users u ON u.id=a.owner_id
           LEFT JOIN messages m ON m.recipient=a.address AND m.owner_id IS a.owner_id
           GROUP BY a.address ORDER BY a.last_used_at DESC LIMIT 500`
        )
      : env.DB.prepare(
          `SELECT a.address, a.owner_id, a.label, a.last_used_at, u.username AS owner_username, COUNT(m.id) AS count
           FROM addresses a LEFT JOIN users u ON u.id=a.owner_id
           LEFT JOIN messages m ON m.recipient=a.address AND m.owner_id=a.owner_id
           WHERE a.owner_id=?1 GROUP BY a.address ORDER BY a.last_used_at DESC LIMIT 500`
        ).bind(user.id);
    const rows = await stmt.all();
    return json({ addresses: rows.results || [] });
  }

  if ((url.pathname === "/api/addresses/generate" || url.pathname === "/api/generate") && request.method === "POST") {
    if (!(await checkQuota(env, user))) {
      return json({ error: "وصلت للحد الأقصى لعناوينك، كلم الأدمن يزوده أو احذف عنوان قديم" }, 403);
    }
    for (let attempt = 0; attempt < 30; attempt++) {
      const address = `${randomLocal()}@${DOMAIN}`;
      const taken = await env.DB.prepare("SELECT address FROM addresses WHERE address=?1").bind(address).first();
      if (taken) continue;
      const now = Date.now();
      try {
        await env.DB.prepare(
          "INSERT INTO addresses(address, created_at, last_used_at, owner_id) VALUES(?1, ?2, ?2, ?3)"
        ).bind(address, now, user.id).run();
        return json({ address });
      } catch { /* collision, retry */ }
    }
    return json({ error: "معرفناش نولد عنوان فريد، حاول تاني" }, 500);
  }

  if ((url.pathname === "/api/addresses" || url.pathname === "/api/address") && request.method === "POST") {
    const address = normalizeAddress(body.address);
    if (!address) return json({ error: "العنوان غير صحيح، لازم ينتهي بـ @outlooka.shop" }, 400);
    const result = await createAddressFor(env, user, address);
    if (result.error) return json({ error: result.error }, result.status);
    return json({ address: result.address });
  }

  const addrMatch = url.pathname.match(/^\/api\/addresses\/(.+)$/);
  if (addrMatch && request.method === "PATCH") {
    let address = ""; try { address = normalizeAddress(decodeURIComponent(addrMatch[1])); } catch { address = ""; }
    if (!address) return json({ error: "العنوان غير صحيح" }, 400);
    const row = await env.DB.prepare("SELECT owner_id FROM addresses WHERE address=?1").bind(address).first();
    if (!row) return json({ error: "العنوان مش موجود" }, 404);
    if (!isAdmin && row.owner_id !== user.id) return json({ error: "العنوان مش موجود" }, 404);
    const label = String(body.label || "").trim().slice(0, 60);
    await env.DB.prepare("UPDATE addresses SET label=?1 WHERE address=?2").bind(label, address).run();
    return json({ ok: true, address, label });
  }
  if (addrMatch && request.method === "DELETE") {
    let address = ""; try { address = normalizeAddress(decodeURIComponent(addrMatch[1])); } catch { address = ""; }
    if (!address) return json({ error: "العنوان غير صحيح" }, 400);
    const row = await env.DB.prepare("SELECT owner_id FROM addresses WHERE address=?1").bind(address).first();
    if (!row) return json({ error: "العنوان مش موجود" }, 404);
    if (!isAdmin && row.owner_id !== user.id) return json({ error: "العنوان مش موجود" }, 404);
    if (isAdmin) {
      await env.DB.prepare("DELETE FROM messages WHERE recipient=?1").bind(address).run();
    } else {
      await env.DB.prepare("DELETE FROM messages WHERE recipient=?1 AND owner_id=?2").bind(address, user.id).run();
    }
    await env.DB.prepare("DELETE FROM addresses WHERE address=?1").bind(address).run();
    return json({ ok: true });
  }

  // Messages
  if (url.pathname === "/api/messages" && request.method === "GET") {
    const where = [];
    const binds = [];
    if (!isAdmin) {
      where.push("m.owner_id=?");
      binds.push(user.id);
    } else if (url.searchParams.get("user_id")) {
      const uid = url.searchParams.get("user_id");
      if (uid === "unassigned") where.push("m.owner_id IS NULL");
      else if (/^\d+$/.test(uid)) { where.push("m.owner_id=?"); binds.push(Number(uid)); }
    }
    const address = normalizeAddress(url.searchParams.get("address") || "");
    if (address) { where.push("m.recipient=?"); binds.push(address); }
    const q = (url.searchParams.get("q") || "").trim();
    if (q) {
      where.push("(m.subject LIKE ? OR m.sender LIKE ? OR m.recipient LIKE ? OR m.body_text LIKE ?)");
      const like = `%${q.replaceAll("%", "").replaceAll("_", "")}%`;
      binds.push(like, like, like, like);
    }
    let limit = Math.floor(Number(url.searchParams.get("limit")) || 100);
    limit = Math.max(1, Math.min(limit, 500));
    const sql =
      `SELECT m.id, m.recipient, m.sender, m.subject, m.code, m.received_at, m.owner_id,
              u.username AS owner_username, a.label AS recipient_label, substr(m.body_text,1,1000) AS _body, substr(m.body_text,1,300) AS preview, m.code_scan_done
       FROM messages m LEFT JOIN users u ON u.id=m.owner_id LEFT JOIN addresses a ON a.address=m.recipient
       ${where.length ? "WHERE " + where.join(" AND ") : ""}
       ORDER BY m.received_at DESC, m.id DESC LIMIT ${limit + 1}`;
    const rows = await env.DB.prepare(sql).bind(...binds).all();
    const allRows = rows.results || [];
    const hasMore = allRows.length > limit;
    const messages = allRows.slice(0, limit);
    for (const m of messages) await backfillCode(env, m);
    const groups = {};
    for (const m of messages) {
      const key = m.owner_username || "unassigned";
      groups[key] = (groups[key] || 0) + 1;
    }
    return json({ messages, groups, has_more: hasMore });
  }

  const messageMatch = url.pathname.match(/^\/api\/messages\/(\d+)$/);
  if (messageMatch && (request.method === "GET" || request.method === "DELETE")) {
    const id = Number(messageMatch[1]);
    const message = await env.DB.prepare(
      `SELECT m.*, u.username AS owner_username, a.label AS recipient_label FROM messages m
       LEFT JOIN users u ON u.id=m.owner_id LEFT JOIN addresses a ON a.address=m.recipient WHERE m.id=?1`
    ).bind(id).first();
    if (!message || (!isAdmin && message.owner_id !== user.id)) {
      return json({ error: "الرسالة مش موجودة" }, 404);
    }
    if (request.method === "DELETE") {
      await env.DB.prepare("DELETE FROM messages WHERE id=?1").bind(id).run();
      return json({ ok: true });
    }
    delete message.body_html;
    message.body_text = cleanText(message.body_text);
    await backfillCode(env, message);
    return json({ message });
  }

  // Translate a message to Arabic (MyMemory free API, cached in DB)
  const translateMatch = url.pathname.match(/^\/api\/messages\/(\d+)\/translate$/);
  if (translateMatch && request.method === "POST") {
    if (rateLimited("translate:" + user.id, 20, 60_000)) return json({ error: "استنى شوية قبل ترجمة تانية" }, 429);
    const id = Number(translateMatch[1]);
    const message = await env.DB.prepare("SELECT * FROM messages WHERE id=?1").bind(id).first();
    if (!message || (!isAdmin && message.owner_id !== user.id)) {
      return json({ error: "الرسالة مش موجودة" }, 404);
    }
    if (message.translated_text) {
      return json({ ok: true, translated_text: message.translated_text, cached: true });
    }
    const source = cleanText(`${message.subject}\n\n${message.body_text || ""}`).slice(0, 8000);
    if (!source) return json({ error: "مفيش نص يترجم في الرسالة دي" }, 400);
    // Chunk on whitespace boundaries, ~450 chars per MyMemory request.
    const chunks = [];
    let rest = source;
    while (rest.length > 450) {
      let cut = rest.lastIndexOf("\n", 450);
      if (cut < 200) cut = rest.lastIndexOf(" ", 450);
      if (cut < 200) cut = 450;
      chunks.push(rest.slice(0, cut));
      rest = rest.slice(cut).trimStart();
    }
    if (rest) chunks.push(rest);
    try {
      const parts = [];
      for (const chunk of chunks) {
        const apiUrl = "https://api.mymemory.translated.net/get?q="
          + encodeURIComponent(chunk) + "&langpair=en|ar";
        const res = await fetch(apiUrl, { signal: AbortSignal.timeout(15000) });
        if (!res.ok) throw new Error("translate http " + res.status);
        const data = await res.json();
        const translated = data?.responseData?.translatedText;
        if (!translated || String(data.responseStatus) !== "200") {
          throw new Error("translate api error");
        }
        parts.push(cleanText(translated));
      }
      const translatedText = parts.join("\n\n");
      try {
        await env.DB.prepare("UPDATE messages SET translated_text=?1 WHERE id=?2")
          .bind(translatedText, id).run();
      } catch { /* return translation even if caching fails */ }
      return json({ ok: true, translated_text: translatedText, cached: false });
    } catch {
      return json({ error: "الترجمة مش متاحة دلوقتي، حاول تاني بعد شوية" }, 502);
    }
  }


  // Numbers (receive-sms.cc)
  if (url.pathname.startsWith("/api/numbers/")) {
    try {
      if (url.pathname === "/api/numbers/account" && request.method === "POST") {
        if (!isAdmin) return json({ error: "للأدمن بس" }, 403);
        const email = String(body.email || "").trim().slice(0, 200);
        const password = String(body.password || "").slice(0, 200);
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || password.length < 6) {
          return json({ error: "إيميل أو كلمة سر غير صحيحة" }, 400);
        }
        await smsSecretSet(env, "sms_account", JSON.stringify({ email, password }));
        await smsSecretSet(env, "sms_session", "");
        const cookie = await smsLogin(env, true);
        return json({ saved: true, login_attempted: !!cookie });
      }
      if (url.pathname === "/api/numbers/session" && request.method === "POST") {
        // Manual browser-session fallback for the old source: admin logs
        // in to receive-sms.cc in a real browser (where login works),
        // pastes the session cookie here once, worker reuses it until
        // it expires. Stored only in D1 worker_secrets, never returned.
        if (!isAdmin) return json({ error: "للأدمن بس" }, 403);
        const cookie = normalizeCookieInput(body.cookie);
        if (!cookie) {
          return json({ error: "شكل الكوكي مش صح، الصقه زي ما هو من المتصفح (name=value; name2=value2) أو سطر Cookie كامل" }, 400);
        }
        await smsSecretSet(env, "sms_session", cookie);
        await smsSecretSet(env, "sms_session_manual_at", String(Date.now()));
        const health = await testSmsSession(env, cookie);
        await saveSessionHealth(env, health);
        return json({ saved: true, health,
          message: health === "ok" ? "الجلسة شغالة ✅ رسائل المصدر القديم بقت مقروءة"
            : health === "expired" ? "الجلسة اتحفظت بس لسه محجوبة، يمكن الكوكي ناقص أو منتهي أو مربوط بجهازك، جرّب تنسخ سطر Cookie كامل"
            : "الجلسة اتحفظت، ما قدرتش أتحقق منها دلوقتي، جرّب رقم من المصدر القديم" });
      }
      if (url.pathname === "/api/numbers/health" && request.method === "GET") {
        if (!isAdmin) return json({ error: "للأدمن بس" }, 403);
        return json(await numbersHealth(env, url.searchParams.get("force") === "1"));
      }
      if (url.pathname === "/api/numbers/account" && request.method === "GET") {
        if (!isAdmin) return json({ error: "للأدمن بس" }, 403);
        const account = await smsAccount(env);
        let loginDebug = null;
        try { loginDebug = JSON.parse(await smsSecretGet(env, "sms_login_debug") || "null"); } catch { /* ignore */ }
        const manualAt = Number(await smsSecretGet(env, "sms_session_manual_at")) || 0;
        let sessionHealth = null;
        try { sessionHealth = JSON.parse(await smsSecretGet(env, "sms_session_health") || "null"); } catch { /* ignore */ }
        return json({ configured: !!account, email: account?.email || null,
          source: env.SMS_ACCOUNT_EMAIL ? "env" : (account ? "d1" : null), login_debug: loginDebug,
          manual_session_at: manualAt || null,
          session_health: sessionHealth,
          has_session: !!(await smsSecretGet(env, "sms_session")) });
      }

      if (url.pathname === "/api/numbers/countries" && request.method === "GET") {
        const source = url.searchParams.get("source") === "receive" ? "receive" : "readable";
        const cacheKey = source === "readable" ? "countries:readable:v4" : "countries";
        const cached = await smsCacheGet(env, cacheKey, 6 * 3600_000);
        if (cached) return json({ countries: cached, cached: true, source });
        let countries;
        if (source === "readable") {
          // Merge every readable source; a source failing must not sink
          // the rest. Empty countries are hidden inside the parsers.
          const down = await downSources(env);
          const tracked = async (tag, job) => {
            try { const out = await job; await recordSourceHealth(env, tag, out.length > 0); return down.has(tag) ? [] : out; }
            catch { await recordSourceHealth(env, tag, false); return []; }
          };
          const lists = await Promise.all([
            tracked("asms", fetchAsmsPage("/free-phone-numbers").then((r) => parseAsmsCountries(r.html))),
            tracked("rsa", fetchReadablePage("receive-sms.app", "/country").then((r) => parseRsaCountries(r.html))),
            down.has("fpn") ? Promise.resolve([]) : Promise.resolve([
              { slug: "US", name: "United States", count: 10, source: "fpn" },
              { slug: "Canada", name: "Canada", count: 5, source: "fpn" },
            ]),
          ]);
          countries = mergeCountries(lists);
        } else {
          const { html } = await fetchSmsSite("/Countries/", env);
          countries = parseCountries(html).filter((c) => c.count > 0);
        }
        if (!countries.length) return json({ error: "مش قادر أقرأ قائمة البلاد، يمكن شكل الموقع اتغير" }, 502);
        await smsCacheSet(env, cacheKey, countries);
        return json({ countries, cached: false, source });
      }

      if (url.pathname === "/api/numbers/search" && request.method === "GET") {
        // Search by full or partial number across saved numbers, cached
        // browse lists from every source, and — for a full number — a
        // live probe of the readable sources + the old source.
        if (rateLimited("numsearch:" + user.id, 30, 60_000)) return json({ error: "استنى شوية قبل البحث التاني" }, 429);
        const q = normalizePhoneQuery(url.searchParams.get("q"));
        if (q.length < 3) return json({ error: "اكتب 3 أرقام على الأقل من الرقم" }, 400);
        const byNumber = new Map();
        const add = (r) => {
          const cur = byNumber.get(r.number);
          if (!cur || (r.saved && !cur.saved)) byNumber.set(r.number, { ...cur, ...r });
        };
        // 1) Saved (own, or everyone's for admin) — includes check/Uber state.
        const savedRows = await env.DB.prepare(
          `SELECT s.*, u.username AS owner_username FROM saved_numbers s
           LEFT JOIN users u ON u.id=s.owner_id
           WHERE s.number LIKE ?1 ${isAdmin ? "" : "AND s.owner_id=?2"}
           ORDER BY s.updated_at DESC LIMIT 50`
        ).bind(`%${q}%`, ...(isAdmin ? [] : [user.id])).all().catch(() => ({ results: [] }));
        for (const r of savedRows.results || []) {
          add({ ...r, saved: true, exact: r.number === q });
        }
        // 2) Cached browse lists (all sources/countries seen recently).
        const cacheRows = await env.DB.prepare(
          "SELECT cache_key, payload FROM number_checks WHERE cache_key LIKE 'browse:%' ORDER BY fetched_at DESC LIMIT 200"
        ).all().catch(() => ({ results: [] }));
        for (const row of cacheRows.results || []) {
          let list = [];
          try { list = JSON.parse(row.payload); } catch { continue; }
          const slugFromKey = String(row.cache_key).split(":").slice(-2, -1)[0] || "";
          for (const n of Array.isArray(list) ? list : []) {
            if (n?.number && n.number.includes(q)) {
              add({ number: n.number, country_slug: n.country_slug || slugFromKey,
                country_name: n.country_name || n.country_slug || slugFromKey,
                source: n.source || "", last_message_at_text: n.last_message_at_text || "",
                message_count: n.message_count ?? null, exact: n.number === q });
            }
          }
        }
        // 3) Full number: probe every source live, even if not listed.
        let exact = byNumber.get(q) || null;
        if (q.length >= 7 && !exact?.saved) {
          const guess = exact?.country_slug
            ? { slug: exact.country_slug, name: exact.country_name || exact.country_slug }
            : guessSlugForNumber(q);
          const [readable, old] = await Promise.all([
            fetchReadableAny(guess.slug, q).catch(() => null),
            fetchNumberPage(env, guess.slug, q, 1, 30_000).catch(() => null),
          ]);
          const hit = readable
            ? { source: readable.source, messages: readable.messages, gated: false }
            : old?.valid
              ? { source: old.source || "receive", messages: old.messages, gated: !!old.gated }
              : null;
          if (hit) {
            const verdict = classifyNumberCheck(
              hit.gated ? { gated: true, messages: [] } : { messages: hit.messages });
            const uber = hit.gated
              ? { uber_status: "uber_unknown", uber_label: "🚗 Uber: مش قادر أحكم، رسائل الرقم محجوبة" }
              : classifyUberEvidence(hit.messages || []);
            add({ number: q, country_slug: guess.slug, country_name: guess.name,
              source: hit.source, exact: true, found_live: true,
              last_message_at_text: hit.messages?.[0]?.time || "",
              latest_code: hit.messages?.[0]?.code || "",
              check_status: verdict.status, check_detail: verdict.label,
              check_at: Date.now(), ...uber });
            exact = byNumber.get(q);
          }
        }
        const results = rankSearchResults([...byNumber.values()], q).slice(0, 50);
        return json({ query: q, results, exact: exact ? exact.number : null });
      }

      if (url.pathname === "/api/numbers/browse" && request.method === "GET") {
        const slug = validSlug(url.searchParams.get("slug"));
        const page = Math.max(1, Math.min(999, Number(url.searchParams.get("page")) || 1));
        if (!slug) return json({ error: "بلد غير صحيحة" }, 400);
        const source = url.searchParams.get("source") === "receive" ? "receive" : "readable";
        const key = `browse:${source}:v4:${slug}:${page}`;
        const cached = await smsCacheGet(env, key, 10 * 60_000);
        if (cached) return json({ numbers: cached, cached: true, source });
        let numbers;
        if (source === "readable") {
          const iso = asmsIsoForSlug(slug);
          const jobs = [];
          if (iso) jobs.push(fetchAsmsPage(`/free-phone-numbers?country=${iso}&page=${page}`)
            .then((r) => parseAsmsNumbers(r.html).map((n) => ({
              ...n, country_slug: slug,
              country_name: n.country_name || ASMS_COUNTRIES[iso].name,
            }))).catch(() => []));
          if (page === 1) {
            jobs.push(fetchReadablePage("receive-sms.app", `/country/${rsaSlugFor(slug)}`)
              .then((r) => r.status === 404 ? [] : parseRsaNumbers(r.html, slug, slug)).catch(() => []));
            if (slug === "US" || slug === "Canada") {
              const cc = slug === "Canada" ? "ca" : "us";
              jobs.push(fetchReadablePage("freephonenum.com", `/${cc}`)
                .then((r) => parseFpnNumbers(r.html, slug, slug === "US" ? "United States" : "Canada"))
                .catch(() => []));
            }
          }
          const down = await downSources(env);
          numbers = dedupeNumbers(await Promise.all(jobs))
            .filter((n) => (n.sources || [n.source]).some((t) => !down.has(t)));
          const hidden = await hiddenNumbers(env, numbers.map((n) => n.number));
          numbers = numbers.filter((n) => !hidden.has(n.number));
          // Listed again = seen working: refresh visibility (also the
          // path back for a hidden number reappearing in a source list,
          // after the return threshold of consecutive sightings).
          await Promise.all(numbers.slice(0, 60).map((n) =>
            recordNumberVisibility(env, n.number, slug, n.source, true, n.last_message_at_text)));
          if (!numbers.length && page > 1) return json({ error: "مفيش أرقام تانية في البلد دي" }, 404);
        } else {
          const path = page > 1 ? `/${slug}-Phone-Number/Page/${page}` : `/${slug}-Phone-Number/`;
          const { status, html } = await fetchSmsSite(path, env);
          if (isNumberNotFound(html, status)) return json({ error: "البلد أو الصفحة دي مش موجودة" }, 404);
          numbers = parseCountryNumbers(html, slug);
        }
        await smsCacheSet(env, key, numbers);
        return json({ numbers, cached: false, source });
      }

      if (url.pathname === "/api/numbers/messages" && request.method === "GET") {
        const slug = validSlug(url.searchParams.get("slug"));
        const number = validPhoneNumber(url.searchParams.get("number"));
        const page = Math.max(1, Math.min(999, Number(url.searchParams.get("page")) || 1));
        if (!slug || !number) return json({ error: "رقم أو بلد غير صحيحة" }, 400);
        const source = ["asms", "rsa", "fpn"].includes(url.searchParams.get("source"))
          ? url.searchParams.get("source") : "";
        const result = await fetchNumberPage(env, slug, number, page, 30_000, source);
        if (!result.valid) {
          // Mark only the caller's saved copy blocked, and only on a
          // confirmed 404 (not a parse failure / site change).
          if (page === 1 && result.notFound) {
            await env.DB.prepare(
              "UPDATE saved_numbers SET status='blocked', block_reason='غير موجود', updated_at=?1 WHERE country_slug=?2 AND number=?3 AND owner_id=?4"
            ).bind(Date.now(), slug, number, user.id).run().catch(() => {});
          }
          return json({ error: result.error || "الرقم ده مش موجود على الموقع" }, 404);
        }
        return json({ messages: result.messages, page, source: result.source || "receive" });
      }

      if (url.pathname === "/api/numbers/generate" && request.method === "POST") {
        if (rateLimited("numgen:" + user.id, 6, 60_000)) return json({ error: "استنى شوية قبل ما تولد أرقام تاني" }, 429);
        const base = validPhoneNumber(body.base);
        const slug = validSlug(body.slug || "US");
        const count = Math.max(1, Math.min(20, Number(body.count) || 10));
        if (!base || base.length < 6 || !slug) return json({ error: "الرقم الأساسي أو البلد غير صحيحة" }, 400);
        const prefix = base.slice(0, -3);
        const mine = await env.DB.prepare(
          "SELECT number FROM saved_numbers WHERE owner_id=?1 AND country_slug=?2"
        ).bind(user.id, slug).all();
        const skip = new Set((mine.results || []).map((r) => r.number));
        const candidates = [];
        let blocked = 0, checked = 0, attempts = 0;
        const tried = new Set();
        // Valid numbers cluster near the base (sequential ranges), so probe
        // nearby offsets first (shuffled), then widen. Still varies last digits.
        const offsets = [];
        for (let d = 1; d <= 80; d++) { offsets.push(d, -d); }
        for (let i = offsets.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [offsets[i], offsets[j]] = [offsets[j], offsets[i]]; }
        let offsetIdx = 0;
        while (candidates.length < count && attempts < count * 6 && checked < 25) {
          attempts++;
          let number;
          if (offsetIdx < offsets.length) {
            number = String(BigInt(base) + BigInt(offsets[offsetIdx++])).padStart(base.length, "0");
            if (number.length !== base.length || number.slice(0, -3) !== prefix) continue;
          } else {
            const suffix = String(Math.floor(Math.random() * 1000)).padStart(3, "0");
            number = prefix + suffix;
          }
          if (tried.has(number) || skip.has(number) || number === base) continue;
          tried.add(number);
          const known = await smsCacheGet(env, `check:${slug}:${number}`, 3600_000);
          let valid;
          let notFound = false;
          let latest = null;
          if (known && (known.valid || known.notFound)) {
            valid = !!known.valid;
            notFound = !!known.notFound;
            if (valid) {
              checked++;
              const page = await fetchNumberPage(env, slug, number, 1, 30_000);
              valid = !!page.valid;
              notFound = !!page.notFound;
              latest = page.messages?.[0] || null;
            }
          } else {
            // Unknown or a stale cache entry that never confirmed a 404:
            // re-check live instead of blocking on a guess.
            checked++;
            const page = await fetchNumberPage(env, slug, number, 1, 0);
            valid = !!page.valid;
            notFound = !!page.notFound;
            latest = page.messages?.[0] || null;
            if (checked < 25 && candidates.length < count) {
              await new Promise((r) => setTimeout(r, 350));
            }
          }
          if (valid) {
            candidates.push({
              number, country_slug: slug,
              country_name: slug === "US" ? "United States" : slug,
              latest_code: latest?.code || "",
              last_message_at_text: latest?.time || "",
            });
          } else if (notFound) {
            // Only a confirmed 404 blocks a number. A parse failure or a
            // site redesign must not blacklist numbers that still work.
            blocked++;
            const now = Date.now();
            await env.DB.prepare(
              `INSERT INTO saved_numbers(owner_id, number, country_slug, country_name, status, block_reason, created_at, updated_at)
               VALUES(?1, ?2, ?3, ?4, 'blocked', 'غير موجود', ?5, ?5)
               ON CONFLICT(owner_id, country_slug, number) DO UPDATE SET status='blocked', block_reason='غير موجود', updated_at=excluded.updated_at`
            ).bind(user.id, number, slug, slug === "US" ? "United States" : slug, now).run();
          }
        }
        return json({ candidates, blocked, checked: tried.size });
      }

      if (url.pathname === "/api/numbers/saved" && request.method === "GET") {
        const status = url.searchParams.get("status") || "";
        const where = [];
        const binds = [];
        if (!isAdmin) { where.push("s.owner_id=?"); binds.push(user.id); }
        if (["saved", "used", "blocked"].includes(status)) { where.push("s.status=?"); binds.push(status); }
        const rows = await env.DB.prepare(
          `SELECT s.*, u.username AS owner_username FROM saved_numbers s
           LEFT JOIN users u ON u.id=s.owner_id
           ${where.length ? "WHERE " + where.join(" AND ") : ""}
           ORDER BY s.updated_at DESC, s.id DESC LIMIT 500`
        ).bind(...binds).all();
        return json({ numbers: rows.results || [] });
      }

      if (url.pathname === "/api/numbers/saved" && request.method === "POST") {
        const number = validPhoneNumber(body.number);
        const slug = validSlug(body.slug || body.country_slug);
        const status = ["saved", "used", "blocked"].includes(body.status) ? body.status : "saved";
        const srcTag = ["asms", "rsa", "fpn", "receive"].includes(body.source) ? body.source : "";
        if (!number || !slug) return json({ error: "رقم أو بلد غير صحيحة" }, 400);
        const mineCount = await env.DB.prepare("SELECT COUNT(*) AS c FROM saved_numbers WHERE owner_id=?1").bind(user.id).first();
        const already = await env.DB.prepare(
          "SELECT id FROM saved_numbers WHERE owner_id=?1 AND country_slug=?2 AND number=?3"
        ).bind(user.id, slug, number).first();
        if (!already && Number(mineCount?.c || 0) >= 500) {
          return json({ error: "وصلت لحد الأرقام المحفوظة (500)، احذف أرقام قديمة" }, 403);
        }
        const now = Date.now();
        await env.DB.prepare(
          `INSERT INTO saved_numbers(owner_id, number, country_slug, country_name, label, status, source, created_at, updated_at)
           VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?8, ?7, ?7)
           ON CONFLICT(owner_id, country_slug, number) DO UPDATE SET
             country_name=CASE WHEN excluded.country_name<>'' THEN excluded.country_name ELSE saved_numbers.country_name END,
             label=CASE WHEN excluded.label<>'' THEN excluded.label ELSE saved_numbers.label END,
             source=CASE WHEN excluded.source<>'' THEN excluded.source ELSE saved_numbers.source END,
             status=excluded.status, updated_at=excluded.updated_at`
        ).bind(user.id, number, slug, String(body.country_name || "").slice(0, 80),
          String(body.label || "").slice(0, 80), status, now, srcTag).run();
        const row = await env.DB.prepare(
          "SELECT * FROM saved_numbers WHERE owner_id=?1 AND country_slug=?2 AND number=?3"
        ).bind(user.id, slug, number).first();
        return json({ ok: true, number: row }, 201);
      }

      const savedMatch = url.pathname.match(/^\/api\/numbers\/saved\/(\d+)$/);
      if (savedMatch && (request.method === "PATCH" || request.method === "DELETE")) {
        const id = Number(savedMatch[1]);
        const row = await env.DB.prepare("SELECT * FROM saved_numbers WHERE id=?1").bind(id).first();
        if (!row || (!isAdmin && row.owner_id !== user.id)) return json({ error: "الرقم مش موجود" }, 404);
        if (request.method === "DELETE") {
          await env.DB.prepare("DELETE FROM saved_numbers WHERE id=?1").bind(id).run();
          return json({ ok: true });
        }
        const label = body.label !== undefined ? String(body.label).slice(0, 80) : row.label;
        const status = ["saved", "used", "blocked"].includes(body.status) ? body.status : row.status;
        await env.DB.prepare(
          "UPDATE saved_numbers SET label=?1, status=?2, updated_at=?3 WHERE id=?4"
        ).bind(label, status, Date.now(), id).run();
        return json({ ok: true });
      }

      if (url.pathname === "/api/numbers/check" && request.method === "POST") {
        // Fast checker: parallel pool, 5-min result cache (force to
        // bypass), per-number timeout, Uber evidence from the same
        // inbox fetch. Client sends batches of 5 for live progress.
        if (rateLimited("numcheck:" + user.id, 40, 60_000)) return json({ error: "استنى شوية قبل الفحص التاني" }, 429);
        const items = Array.isArray(body.numbers) ? body.numbers.slice(0, 30) : [];
        if (!items.length) return json({ error: "مفيش أرقام للفحص" }, 400);
        const force = !!body.force;
        const checkOne = async (item) => {
          const number = validPhoneNumber(item.number);
          const slug = validSlug(item.slug || item.country_slug || "US");
          let src = ["asms", "rsa", "fpn"].includes(item.source) ? item.source : "";
          if (!number || !slug) return null;
          if (!src) {
            const row = await env.DB.prepare(
              "SELECT source FROM saved_numbers WHERE owner_id=?1 AND country_slug=?2 AND number=?3"
            ).bind(user.id, slug, number).first().catch(() => null);
            if (row && ["asms", "rsa", "fpn"].includes(row.source)) src = row.source;
          }
          if (!force && items.length > 1) {
            const cached = await smsCacheGet(env, `check-result:${slug}:${number}`, 5 * 60_000);
            if (cached && cached.uber_status) return { ...cached, from_cache: true };
          }
          let verdict;
          try {
            const page = await Promise.race([
              fetchNumberPage(env, slug, number, 1, 60_000, src),
              new Promise((_, rej) => setTimeout(() => rej(new Error("الفحص أخد وقت طويل")), 20_000)),
            ]);
            verdict = classifyNumberCheck(page);
            verdict.latest_code = page.messages?.[0]?.code || "";
            verdict.last_message_at_text = page.messages?.[0]?.time || "";
            verdict.source = page.source || src || "receive";
            Object.assign(verdict, page.gated || page.notFound
              ? { uber_status: "uber_unknown", uber_label: "🚗 Uber: مش قادر أحكم، رسائل الرقم مش مقروءة", evidence: { scanned: 0 } }
              : classifyUberEvidence(page.messages || []));
          } catch (e) {
            verdict = { status: "unknown", label: "⚠️ الفحص ما كملش: " + (e.message || "خطأ"),
              age_hours: null, latest_code: "", last_message_at_text: "", source: src,
              uber_status: "uber_unknown", uber_label: "🚗 Uber: مش قادر أحكم، الفحص ما كملش", evidence: { scanned: 0 } };
          }
          verdict.number = number; verdict.country_slug = slug; verdict.checked_at = Date.now();
          if (verdict.status !== "unknown") {
            const usable = ["active", "slow", "quiet"].includes(verdict.status);
            const vis = await recordNumberVisibility(env, number, slug, verdict.source, usable, verdict.last_message_at_text);
            verdict.visible = vis ? vis.visible : usable;
          }
          await smsCacheSet(env, `check-result:${slug}:${number}`, verdict);
          await env.DB.prepare(
            `UPDATE saved_numbers SET check_status=?1, check_at=?2, check_detail=?3,
               uber_status=?9, uber_at=?2, uber_detail=?10,
               source=CASE WHEN ?11<>'' THEN ?11 ELSE source END,
               last_message_at_text=CASE WHEN ?4<>'' THEN ?4 ELSE last_message_at_text END,
               latest_code=CASE WHEN ?5<>'' THEN ?5 ELSE latest_code END
             WHERE owner_id=?6 AND country_slug=?7 AND number=?8`
          ).bind(verdict.status, verdict.checked_at, verdict.label,
            verdict.last_message_at_text, verdict.latest_code, user.id, slug, number,
            verdict.uber_status || "", verdict.uber_label || "",
            ["asms", "rsa", "fpn"].includes(verdict.source) ? verdict.source : "")
            .run().catch(() => {});
          return verdict;
        };
        const results = [];
        const queue = [...items];
        await Promise.all(Array.from({ length: Math.min(5, queue.length) }, async () => {
          while (queue.length) {
            const v = await checkOne(queue.shift());
            if (v) results.push(v);
          }
        }));
        const rank = { active: 0, slow: 1, quiet: 2, gated: 3, unknown: 4, gone: 5 };
        results.sort((a, b) => (rank[a.status] - rank[b.status])
          || ((a.age_hours ?? 1e9) - (b.age_hours ?? 1e9)));
        return json({ results });
      }

      if (url.pathname === "/api/numbers/refresh" && request.method === "POST") {
        if (rateLimited("numrefresh:" + user.id, 12, 60_000)) return json({ error: "استنى شوية قبل الفحص التاني" }, 429);
        const rows = await env.DB.prepare(
          "SELECT * FROM saved_numbers WHERE owner_id=?1 AND status IN ('saved','used') ORDER BY updated_at DESC LIMIT 30"
        ).bind(user.id).all();
        const results = [];
        for (const row of rows.results || []) {
          try {
            const page = await fetchNumberPage(env, row.country_slug, row.number, 1, 30_000);
            if (!page.valid) {
              if (page.notFound) {
                await env.DB.prepare(
                  "UPDATE saved_numbers SET status='blocked', block_reason='غير موجود', updated_at=?1 WHERE id=?2"
                ).bind(Date.now(), row.id).run();
              }
              results.push({ id: row.id, number: row.number, has_new: false, blocked: true, latest_code: "" });
              continue;
            }
            const first = page.messages?.[0] || null;
            const hash = messageHash(first);
            const hasNew = !!row.last_hash && !!hash && hash !== row.last_hash;
            const latestCode = first?.code || row.latest_code || "";
            await env.DB.prepare(
              `UPDATE saved_numbers SET last_seen_count=?1, last_message_at_text=?2,
                 latest_code=?3, last_hash=?4, updated_at=?5 WHERE id=?6`
            ).bind(page.messages.length, first?.time || "", latestCode, hash || row.last_hash, Date.now(), row.id).run();
            results.push({ id: row.id, number: row.number, has_new: hasNew, latest_code: latestCode,
              last_message_at_text: first?.time || "" });
          } catch (e) {
            results.push({ id: row.id, number: row.number, has_new: false, error: e.message, latest_code: row.latest_code || "" });
          }
        }
        return json({ numbers: results });
      }

      if (url.pathname === "/api/numbers/translate" && request.method === "POST") {
        if (rateLimited("translate:" + user.id, 20, 60_000)) return json({ error: "استنى شوية قبل ترجمة تانية" }, 429);
        const text = String(body.text || "").trim();
        if (!text) return json({ error: "مفيش نص يترجم" }, 400);
        try {
          return json({ ok: true, translated_text: await translateTextArabic(text) });
        } catch {
          return json({ error: "الترجمة مش متاحة دلوقتي، حاول تاني بعد شوية" }, 502);
        }
      }

      return json({ error: "مش موجود" }, 404);
    } catch (e) {
      return json({ error: e.message || "حصل خطأ في خدمة الأرقام" }, e.status || 502);
    }
  }

  // Users (admin only)
  if (url.pathname.startsWith("/api/users")) {
    if (!isAdmin) return json({ error: "للأدمن بس" }, 403);

    if (url.pathname === "/api/users" && request.method === "GET") {
      const rows = await env.DB.prepare(
        `SELECT u.id, u.username, u.role, u.quota, u.disabled, u.created_at,
                (SELECT COUNT(*) FROM addresses a WHERE a.owner_id=u.id) AS address_count,
                (SELECT COUNT(*) FROM messages m WHERE m.owner_id=u.id) AS message_count
         FROM users u ORDER BY u.role DESC, u.username ASC`
      ).all();
      return json({ users: rows.results || [] });
    }

    if (url.pathname === "/api/users" && request.method === "POST") {
      const username = normalizeUsername(body.username);
      const password = String(body.password || "");
      if (!username) return json({ error: "اسم المستخدم لازم يكون حروف إنجليزية وأرقام (2-32)" }, 400);
      if (password.length < MIN_PASSWORD_LENGTH) return json({ error: `كلمة السر لازم ${MIN_PASSWORD_LENGTH} حروف على الأقل` }, 400);
      let quota = Number(body.quota);
      if (!Number.isFinite(quota) || quota < 1) quota = DEFAULT_QUOTA;
      quota = Math.min(Math.floor(quota), 10000);
      const exists = await env.DB.prepare("SELECT id FROM users WHERE username=?1").bind(username).first();
      if (exists) return json({ error: "اسم المستخدم ده موجود بالفعل" }, 409);
      const { hash, salt, iterations } = await hashPassword(password);
      let result;
      try {
        result = await env.DB.prepare(
          `INSERT INTO users(username, password_hash, salt, iterations, role, quota, created_at)
           VALUES(?1, ?2, ?3, ?4, 'user', ?5, ?6)`
        ).bind(username, hash, salt, iterations, quota, Date.now()).run();
      } catch {
        return json({ error: "اسم المستخدم ده موجود بالفعل" }, 409);
      }
      return json({ ok: true, user: { id: result.meta?.last_row_id, username, role: "user", quota } }, 201);
    }

    const userMatch = url.pathname.match(/^\/api\/users\/(\d+)$/);
    const resetMatch = url.pathname.match(/^\/api\/users\/(\d+)\/reset-password$/);

    if (resetMatch && request.method === "POST") {
      const password = String(body.password || "");
      if (password.length < MIN_PASSWORD_LENGTH) return json({ error: `كلمة السر لازم ${MIN_PASSWORD_LENGTH} حروف على الأقل` }, 400);
      const target = await env.DB.prepare("SELECT id FROM users WHERE id=?1").bind(Number(resetMatch[1])).first();
      if (!target) return json({ error: "المستخدم مش موجود" }, 404);
      const { hash, salt, iterations } = await hashPassword(password);
      await env.DB.prepare(
        "UPDATE users SET password_hash=?1, salt=?2, iterations=?3, failed_attempts=0, locked_until=0, session_version=session_version+1 WHERE id=?4"
      ).bind(hash, salt, iterations, target.id).run();
      return json({ ok: true });
    }

    if (userMatch && request.method === "PATCH") {
      const target = await env.DB.prepare("SELECT id, role FROM users WHERE id=?1").bind(Number(userMatch[1])).first();
      if (!target) return json({ error: "المستخدم مش موجود" }, 404);
      if (body.disabled !== undefined) {
        if (target.id === user.id) return json({ error: "مش هتعطل حسابك انت" }, 400);
        await env.DB.prepare("UPDATE users SET disabled=?1 WHERE id=?2")
          .bind(body.disabled ? 1 : 0, target.id).run();
      }
      if (body.quota !== undefined) {
        let quota = Math.floor(Number(body.quota));
        if (!Number.isFinite(quota) || quota < 1) return json({ error: "الحد الأقصى لازم رقم موجب" }, 400);
        quota = Math.min(quota, 10000);
        await env.DB.prepare("UPDATE users SET quota=?1 WHERE id=?2").bind(quota, target.id).run();
      }
      return json({ ok: true });
    }

    if (userMatch && request.method === "DELETE") {
      const target = await env.DB.prepare("SELECT id, role FROM users WHERE id=?1").bind(Number(userMatch[1])).first();
      if (!target) return json({ error: "المستخدم مش موجود" }, 404);
      if (target.role === "admin" || target.id === user.id) {
        return json({ error: "مش هتحذف حساب الأدمن" }, 400);
      }
      // Keep their mail/addresses as unassigned (visible to admin only).
      await env.DB.prepare("UPDATE addresses SET owner_id=NULL WHERE owner_id=?1").bind(target.id).run();
      await env.DB.prepare("UPDATE messages SET owner_id=NULL WHERE owner_id=?1").bind(target.id).run();
      await env.DB.prepare("DELETE FROM saved_numbers WHERE owner_id=?1").bind(target.id).run();
      await env.DB.prepare("DELETE FROM push_subscriptions WHERE user_id=?1").bind(target.id).run();
      await env.DB.prepare("DELETE FROM users WHERE id=?1").bind(target.id).run();
      return json({ ok: true });
    }

    return json({ error: "مش موجود" }, 404);
  }

  // Settings + own password
  if (url.pathname === "/api/settings" && request.method === "GET") {
    return json({
      forward_enabled: isAdmin ? (await getSetting(env, "forward_enabled", "1")) !== "0" : false,
      retention: MAX_PER_ADDRESS,
    });
  }
  if (url.pathname === "/api/settings" && request.method === "PATCH") {
    if (!isAdmin) return json({ error: "للأدمن بس" }, 403);
    if (body.forward_enabled !== undefined) {
      await setSetting(env, "forward_enabled", body.forward_enabled ? "1" : "0");
    }
    return json({ ok: true, forward_enabled: (await getSetting(env, "forward_enabled", "1")) !== "0" });
  }


  // Web Push subscriptions (per user, per device)
  if (url.pathname === "/api/push/config" && request.method === "GET") {
    // Generates + stores the VAPID pair on first use when no env secrets
    // are set. Only the public key is ever returned.
    try {
      const keys = await getVapidKeys(env);
      return json({ enabled: true, public_key: keys.publicKey });
    } catch {
      return json({ enabled: false, public_key: "" });
    }
  }
  if (url.pathname === "/api/push/subscribe" && request.method === "POST") {
    if (rateLimited("pushsub:" + user.id, 20, 60_000)) return json({ error: "استنى شوية وحاول تاني" }, 429);
    const sub = validPushSubscription(body);
    if (!sub) return json({ error: "بيانات الاشتراك مش صحيحة" }, 400);
    await env.DB.prepare(
      `INSERT INTO push_subscriptions(user_id, endpoint, p256dh, auth, show_code, created_at)
       VALUES(?1, ?2, ?3, ?4, ?5, ?6)
       ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id, p256dh=excluded.p256dh,
         auth=excluded.auth, show_code=excluded.show_code`
    ).bind(user.id, sub.endpoint, sub.p256dh, sub.auth, sub.showCode, Date.now()).run();
    // Cap devices per user: drop the oldest beyond the limit.
    await env.DB.prepare(
      `DELETE FROM push_subscriptions WHERE user_id=?1 AND id NOT IN (
         SELECT id FROM push_subscriptions WHERE user_id=?1 ORDER BY created_at DESC, id DESC LIMIT ?2)`
    ).bind(user.id, MAX_PUSH_SUBS_PER_USER).run();
    return json({ ok: true, show_code: Boolean(sub.showCode) });
  }
  if (url.pathname === "/api/push/subscribe" && request.method === "PATCH") {
    const endpoint = String(body.endpoint || "");
    const r = await env.DB.prepare(
      "UPDATE push_subscriptions SET show_code=?1 WHERE endpoint=?2 AND user_id=?3"
    ).bind(body.show_code ? 1 : 0, endpoint, user.id).run();
    return json({ ok: true, show_code: Boolean(body.show_code) });
  }
  if (url.pathname === "/api/push/unsubscribe" && request.method === "POST") {
    await env.DB.prepare("DELETE FROM push_subscriptions WHERE endpoint=?1 AND user_id=?2")
      .bind(String(body.endpoint || ""), user.id).run();
    return json({ ok: true });
  }
  if (url.pathname === "/api/push/test" && request.method === "POST") {
    try { await getVapidKeys(env); }
    catch { return json({ error: "الإشعارات لسه مش مفعّلة على السيرفر" }, 503); }
    if (rateLimited("pushtest:" + user.id, 5, 60_000)) return json({ error: "استنى شوية قبل اختبار تاني" }, 429);
    const { sent } = await notifyOwner(env, user.id, () => ({
      title: "🔔 إشعارات RDB شغالة",
      body: "كده هتوصلك إشعارات لما تيجي رسالة جديدة حتى والموقع مقفول.",
      tag: "rdb-test",
      url: "/?view=settings",
    }));
    return json({ ok: true, sent });
  }

  if (url.pathname === "/api/change-password" && request.method === "POST") {
    const current = String(body.current_password || "");
    const next = String(body.new_password || "");
    if (next.length < MIN_PASSWORD_LENGTH) return json({ error: `كلمة السر الجديدة لازم ${MIN_PASSWORD_LENGTH} حروف على الأقل` }, 400);
    const full = await env.DB.prepare("SELECT * FROM users WHERE id=?1").bind(user.id).first();
    if (!(await verifyPassword(current, full))) return json({ error: "كلمة السر الحالية غلط" }, 401);
    const { hash, salt, iterations } = await hashPassword(next);
    const updated = await env.DB.prepare(
      "UPDATE users SET password_hash=?1, salt=?2, iterations=?3, session_version=session_version+1 WHERE id=?4 RETURNING session_version"
    ).bind(hash, salt, iterations, user.id).first();
    // Bumping session_version kills every other session; hand this one a
    // fresh cookie at the new version so the user is not logged out.
    const session = await makeSession(env, {
      id: user.id,
      session_version: Number(updated?.session_version ?? (user.session_version || 0) + 1),
    });
    return json({ ok: true }, 200, {
      "set-cookie": sessionCookie(session, SESSION_DAYS * 86400),
    });
  }

  return json({ error: "مش موجود" }, 404);
}

const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "cross-origin-opener-policy": "same-origin",
  "content-security-policy":
    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
    "img-src 'self' data:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; " +
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      // CSRF guard: state-changing calls must come from our own origin when
      // the browser sends an Origin header (SameSite=Lax is the first line).
      if (!["GET", "HEAD", "OPTIONS"].includes(request.method)) {
        const origin = request.headers.get("origin");
        if (origin && origin !== url.origin) {
          return json({ error: "طلب غير مسموح" }, 403);
        }
        if (request.headers.get("sec-fetch-site") === "cross-site") {
          return json({ error: "طلب غير مسموح" }, 403);
        }
        const declared = Number(request.headers.get("content-length") || 0);
        if (declared > 65_536) {
          return json({ error: "الطلب كبير زيادة" }, 413);
        }
      }
      let res;
      try {
        res = await handleApi(request, env, url);
      } catch (e) {
        res = json({ error: "حصل خطأ في السيرفر، حاول تاني بعد شوية" }, 500);
      }
      const headers = new Headers(res.headers);
      for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
      return new Response(res.body, { status: res.status, headers });
    }
    if (url.pathname === "/manifest.webmanifest") {
      return new Response(JSON.stringify(MANIFEST), {
        headers: { "content-type": "application/manifest+json; charset=utf-8", "cache-control": "public, max-age=86400" },
      });
    }
    if (url.pathname === "/sw.js") {
      return new Response(SERVICE_WORKER, {
        headers: { "content-type": "application/javascript; charset=utf-8", "cache-control": "no-cache", "service-worker-allowed": "/" },
      });
    }
    if (url.pathname === "/icon-192.png" || url.pathname === "/icon-512.png") {
      const b64 = url.pathname.includes("192") ? ICON_192_B64 : ICON_512_B64;
      return new Response(b64urlDecode(b64.replaceAll("+", "-").replaceAll("/", "_")), {
        headers: { "content-type": "image/png", "cache-control": "public, max-age=604800, immutable" },
      });
    }
    return new Response(UI, {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-robots-tag": "noindex, nofollow",
        ...SECURITY_HEADERS,
      },
    });
  },

  async scheduled(event, env, ctx) {
    if (event?.cron === "17 3 * * *") ctx.waitUntil(runCleanup(env).catch(() => {}));
    ctx.waitUntil(runNumbersLifecycle(env).catch(() => {}));
  },

  async email(message, env, ctx) {
    const recipient = normalizeAddress(message.to);
    if (!recipient) {
      message.setReject("Unknown address");
      return;
    }
    await ensureDb(env);
    // Read the raw stream with a hard cap instead of buffering a huge
    // message whole and slicing after the fact.
    const chunks = [];
    let total = 0;
    const rawStream = typeof message.raw === "string"
      ? new Response(message.raw).body
      : message.raw;
    if (rawStream && typeof rawStream.getReader === "function") {
      const reader = rawStream.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (total + value.length > MAX_RAW_BYTES) {
          chunks.push(value.subarray(0, MAX_RAW_BYTES - total));
          total = MAX_RAW_BYTES;
          await reader.cancel().catch(() => {});
          break;
        }
        chunks.push(value);
        total += value.length;
      }
    } else {
      const buf = new Uint8Array(await new Response(message.raw).arrayBuffer());
      chunks.push(buf.subarray(0, MAX_RAW_BYTES));
      total = chunks[0].length;
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    let raw = "";
    for (let i = 0; i < bytes.length; i += 32768) {
      raw += String.fromCharCode(...bytes.subarray(i, i + 32768));
    }
    const stored = storeMessage(env, recipient, message.from, raw);
    ctx.waitUntil(stored.catch(() => {}));
    ctx.waitUntil(stored.then((info) => {
      if (info && info.ownerId != null && info.id) {
        return notifyOwner(env, info.ownerId, (sub) => newMailPayload(info, recipient, sub.show_code));
      }
    }).catch(() => {}));
    // Forwarding is for the admin's own (or unassigned) mail only — never
    // other users' verification codes to the admin Gmail.
    let forwardOk = false;
    try {
      const { ownerId } = await stored;
      if (ownerId == null) forwardOk = true;
      else {
        const owner = await env.DB.prepare("SELECT role FROM users WHERE id=?1").bind(ownerId).first();
        forwardOk = owner?.role === "admin";
      }
    } catch { forwardOk = false; }
    // Cap forwards so a spam wave to unassigned addresses cannot flood
    // the admin Gmail; the inbox copy is stored either way.
    if (forwardOk && env.FORWARD_TO && !rateLimited("forward", 60, 3600_000)
        && (await getSetting(env, "forward_enabled", "1")) !== "0") {
      try {
        await message.forward(env.FORWARD_TO);
      } catch {
        // The inbox copy above is the primary copy; forwarding is best-effort.
      }
    }
  },
};
