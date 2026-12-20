const DOMAIN = "outlooka.shop";
const MAX_PER_ADDRESS = 10;
const MAX_RAW_BYTES = 2_000_000;
const SESSION_DAYS = 30;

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

async function makeSession(env) {
  const exp = Date.now() + SESSION_DAYS * 86400_000;
  const payload = String(exp);
  return `${payload}.${await hmac(env.SESSION_SECRET, payload)}`;
}

async function isAuthed(request, env) {
  if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) return false;
  const cookie = request.headers.get("cookie") || "";
  const match = cookie.match(/(?:^|;\s*)tm_session=([^;]+)/);
  if (!match) return false;
  const [exp, sig] = decodeURIComponent(match[1]).split(".");
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  return safeEqual(sig, await hmac(env.SESSION_SECRET, exp));
}

function randomLocal() {
  const words = ["nova", "orbit", "pixel", "rapid", "luna", "echo", "vortex", "neon", "atlas", "onyx", "zain", "saree"];
  const word = words[Math.floor(Math.random() * words.length)];
  const bytes = crypto.getRandomValues(new Uint8Array(4));
  const suffix = [...bytes].map((b) => b.toString(36).padStart(2, "0")).join("").slice(0, 7);
  return `${word}${suffix}`;
}

function normalizeAddress(value) {
  if (!value) return "";
  let v = String(value).trim().toLowerCase();
  if (!v.includes("@")) v = `${v}@${DOMAIN}`;
  const [local, domain] = v.split("@");
  if (domain !== DOMAIN || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(local)) return "";
  return `${local}@${domain}`;
}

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
      bytes = enc.encode(body);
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

export function parseMime(raw) {
  const [head, body] = splitHeadBody(raw);
  const headers = parseHeaders(head);
  const contentType = headers["content-type"] || "text/plain";
  let text = "";
  let html = "";

  if (/multipart\//i.test(contentType)) {
    const boundary = param(contentType, "boundary");
    if (boundary) {
      const parts = body.split(`--${boundary}`);
      for (const part of parts) {
        const trimmed = part.replace(/^\n/, "").replace(/--\s*$/, "");
        if (!trimmed.trim()) continue;
        const parsed = parseMime(trimmed);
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
    text = html
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<br\s*\/?>/gi, "\n")
      .replace(/<\/p>/gi, "\n\n")
      .replace(/<[^>]+>/g, " ")
      .replace(/&nbsp;/gi, " ")
      .replace(/&amp;/gi, "&")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/[ \t]+/g, " ")
      .trim();
  }

  return {
    subject: decodeEncodedWords(headers.subject || "(بدون عنوان)"),
    from: decodeEncodedWords(headers.from || ""),
    date: headers.date || "",
    text: text.slice(0, 200_000),
    html: html.slice(0, 300_000),
  };
}

function extractCode(text) {
  const match = String(text || "").match(/(?:code|otp|رمز|كود)[^\d]{0,30}(\d{4,8})/i) || String(text || "").match(/\b(\d{6})\b/);
  return match ? match[1] : "";
}

async function ensureAddress(env, address) {
  await env.DB.prepare(
    "INSERT INTO addresses(address, created_at, last_used_at) VALUES(?1, ?2, ?2) ON CONFLICT(address) DO UPDATE SET last_used_at=excluded.last_used_at"
  ).bind(address, Date.now()).run();
}

async function storeMessage(env, recipient, sender, raw) {
  const parsed = parseMime(raw);
  const now = Date.now();
  await ensureAddress(env, recipient);
  const result = await env.DB.prepare(
    `INSERT INTO messages(recipient, sender, subject, body_text, body_html, code, received_at)
     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)`
  ).bind(
    recipient,
    parsed.from || sender || "",
    parsed.subject,
    parsed.text,
    parsed.html,
    extractCode(`${parsed.subject}\n${parsed.text}`),
    now
  ).run();

  await env.DB.prepare(
    `DELETE FROM messages
     WHERE recipient=?1 AND id NOT IN (
       SELECT id FROM messages WHERE recipient=?1 ORDER BY received_at DESC, id DESC LIMIT ?2
     )`
  ).bind(recipient, MAX_PER_ADDRESS).run();

  return result.meta?.last_row_id;
}

const UI = `<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>بريد outlooka.shop المؤقت</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#07110d;color:#eafff3}
.wrap{max-width:980px;margin:auto;padding:22px 14px 50px}.card{background:#0c1d15;border:1px solid #1b4a34;border-radius:20px;padding:18px;margin:14px 0}
h1{margin:8px 0 4px;font-size:34px}.muted{color:#9fc7b2}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
input,button,select{font:inherit;border-radius:13px;padding:12px 14px;border:1px solid #27634a}input,select{background:#06110c;color:#eafff3;min-width:0}
button{background:#20e38a;color:#032114;border:0;font-weight:700;cursor:pointer}button.secondary{background:#123626;color:#d8ffea;border:1px solid #27634a}
.address{direction:ltr;text-align:left;font-size:21px;font-weight:800;word-break:break-all;background:#06110c;border:1px dashed #20e38a;border-radius:14px;padding:15px;margin:12px 0}
.msg{border-top:1px solid #1b4a34;padding:14px 2px;cursor:pointer}.msg:hover{background:#0a1811}.subject{font-weight:800;font-size:17px}
.meta{color:#9fc7b2;font-size:14px;line-height:1.7;word-break:break-word}.pill{display:inline-block;background:#123626;border:1px solid #27634a;border-radius:999px;padding:2px 9px;margin:2px}
.code{direction:ltr;font-size:28px;letter-spacing:4px;font-weight:900;color:#20e38a}.hidden{display:none!important}
pre{white-space:pre-wrap;word-break:break-word;line-height:1.8;background:#06110c;border-radius:14px;padding:14px;max-height:55vh;overflow:auto}
@media(max-width:640px){h1{font-size:27px}.row>*{flex:1}.address{font-size:18px}}
</style></head><body><main class="wrap">
<div class="muted">⚡ بريدك المؤقت الخاص</div><h1>outlooka.shop</h1>
<div class="muted">ولّد عنوانًا، واستقبل الرسائل هنا. آخر 10 رسائل فقط لكل عنوان.</div>

<section id="login" class="card hidden"><h2>تسجيل الدخول</h2><p class="muted">الصفحة خاصة بيك عشان أكواد التحقق ما تظهرش لحد غيرك.</p>
<div class="row"><input id="password" type="password" placeholder="كلمة السر" autocomplete="current-password"><button onclick="login()">دخول</button></div><p id="loginError" class="muted"></p></section>

<section id="app" class="hidden">
<div class="card"><h2>عنوان جديد</h2><div id="current" class="address">—</div>
<div class="row"><button onclick="generate()">🎲 توليد تلقائي</button><button class="secondary" onclick="copyCurrent()">نسخ العنوان</button></div>
<div class="row" style="margin-top:12px"><input id="custom" placeholder="اسم من عندك، مثال: shop2026" dir="ltr"><button class="secondary" onclick="customAddress()">إنشاء بالاسم ده</button></div></div>

<div class="card"><h2>فتح عنوان قديم</h2><div class="row"><input id="lookup" placeholder="اكتب العنوان أو الاسم فقط" dir="ltr" style="flex:2"><button onclick="lookupAddress()">عرض رسائله</button><button class="secondary" onclick="showAll()">كل الرسائل</button></div>
<p class="muted" id="filterLabel"></p><div id="addresses" class="row"></div></div>

<div class="card"><div class="row" style="justify-content:space-between"><h2 style="margin:0">الرسائل</h2><button class="secondary" onclick="loadMessages()">تحديث الآن</button></div>
<p class="muted" id="status">بيتحدث تلقائيًا كل 10 ثوانٍ.</p><div id="messages"></div></div>

<div id="detail" class="card hidden"></div>
<div class="row"><button class="secondary" onclick="logout()">تسجيل خروج</button></div>
</section></main>
<script>
let current="", filter="", timer=null;
const $=id=>document.getElementById(id);
const esc=s=>String(s||"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(path,options={}){const r=await fetch(path,{headers:{"content-type":"application/json"},...options});const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||"حصل خطأ");return d}
async function boot(){try{await api("/api/me");showApp()}catch{$("login").classList.remove("hidden")}}
function showApp(){$("login").classList.add("hidden");$("app").classList.remove("hidden");generate(false);loadAddresses();loadMessages();clearInterval(timer);timer=setInterval(()=>{loadMessages(true);loadAddresses()},10000)}
async function login(){try{await api("/api/login",{method:"POST",body:JSON.stringify({password:$("password").value})});showApp()}catch(e){$("loginError").textContent=e.message}}
async function logout(){await api("/api/logout",{method:"POST",body:"{}"});location.reload()}
async function generate(save=true){const d=await api("/api/generate",{method:"POST",body:"{}"});current=d.address;$("current").textContent=current;filter=current;updateFilter();loadMessages();loadAddresses()}
async function customAddress(){const name=$("custom").value.trim();if(!name)return;const d=await api("/api/address",{method:"POST",body:JSON.stringify({address:name})});current=d.address;$("current").textContent=current;filter=current;updateFilter();loadMessages();loadAddresses()}
async function copyCurrent(){if(current)await navigator.clipboard.writeText(current);$("status").textContent="اتنسخ العنوان ✅"}
function normalize(v){v=v.trim().toLowerCase();return v.includes("@")?v:v+"@outlooka.shop"}
async function lookupAddress(){const v=$("lookup").value.trim();if(!v)return;filter=normalize(v);current=filter;$("current").textContent=current;await api("/api/address",{method:"POST",body:JSON.stringify({address:filter})});updateFilter();loadMessages();loadAddresses()}
function showAll(){filter="";updateFilter();loadMessages()}
function updateFilter(){$("filterLabel").textContent=filter?("المعروض الآن: رسائل "+filter):"المعروض الآن: كل الرسائل الواصلة"}
async function loadAddresses(){try{const d=await api("/api/addresses");$("addresses").innerHTML=d.addresses.map(a=>'<button class="secondary" dir="ltr" onclick="pickAddress(\\''+esc(a.address)+'\\')">'+esc(a.address)+' ('+a.count+')</button>').join("")}catch{}}
function pickAddress(a){filter=a;current=a;$("current").textContent=a;updateFilter();loadMessages()}
async function loadMessages(quiet=false){try{const q=filter?"?address="+encodeURIComponent(filter):"";const d=await api("/api/messages"+q);
$("messages").innerHTML=d.messages.length?d.messages.map(m=>'<article class="msg" onclick="openMessage('+m.id+')"><div class="subject">'+esc(m.subject)+'</div><div class="meta">من: '+esc(m.sender)+'<br>وصلت إلى: <span dir="ltr">'+esc(m.recipient)+'</span><br>'+new Date(m.received_at).toLocaleString("ar-EG")+(m.code?' <span class="pill">كود: <b dir="ltr">'+esc(m.code)+'</b></span>':"")+'</div><div class="muted">'+esc(m.preview)+'</div></article>').join(""):'<p class="muted">لسه مفيش رسائل هنا. ابعت رسالة للعنوان وهتظهر تلقائيًا.</p>';
if(!quiet)$("status").textContent="آخر تحديث: "+new Date().toLocaleTimeString("ar-EG")}catch(e){if(!quiet)$("status").textContent=e.message}}
async function openMessage(id){const d=await api("/api/messages/"+id);const m=d.message;$("detail").classList.remove("hidden");
$("detail").innerHTML='<h2>'+esc(m.subject)+'</h2><div class="meta">من: '+esc(m.sender)+'<br>إلى: <span dir="ltr">'+esc(m.recipient)+'</span><br>'+new Date(m.received_at).toLocaleString("ar-EG")+'</div>'+(m.code?'<p>كود التحقق</p><div class="code">'+esc(m.code)+'</div><button onclick="navigator.clipboard.writeText(\\''+esc(m.code)+'\\')">نسخ الكود</button>':"")+'<pre>'+esc(m.body_text||"(لا يوجد نص)")+'</pre><button class="secondary" onclick="deleteMessage('+m.id+')">حذف الرسالة</button>';
$("detail").scrollIntoView({behavior:"smooth"})}
async function deleteMessage(id){await api("/api/messages/"+id,{method:"DELETE"});$("detail").classList.add("hidden");loadMessages();loadAddresses()}
boot();
</script></body></html>`;

async function handleApi(request, env, url) {
  if (url.pathname === "/api/login" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    if (!env.ADMIN_PASSWORD || !safeEqual(String(body.password || ""), env.ADMIN_PASSWORD)) {
      return json({ error: "كلمة السر غلط" }, 401);
    }
    const session = await makeSession(env);
    return json({ ok: true }, 200, {
      "set-cookie": `tm_session=${encodeURIComponent(session)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`,
    });
  }

  if (!(await isAuthed(request, env))) return json({ error: "سجل دخول الأول" }, 401);

  if (url.pathname === "/api/me") return json({ ok: true, domain: DOMAIN });
  if (url.pathname === "/api/logout" && request.method === "POST") {
    return json({ ok: true }, 200, { "set-cookie": "tm_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" });
  }

  if (url.pathname === "/api/generate" && request.method === "POST") {
    const address = `${randomLocal()}@${DOMAIN}`;
    await ensureAddress(env, address);
    return json({ address });
  }

  if (url.pathname === "/api/address" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const address = normalizeAddress(body.address);
    if (!address) return json({ error: "العنوان غير صحيح، لازم ينتهي بـ @outlooka.shop" }, 400);
    await ensureAddress(env, address);
    return json({ address });
  }

  if (url.pathname === "/api/addresses" && request.method === "GET") {
    const rows = await env.DB.prepare(
      `SELECT a.address, a.last_used_at, COUNT(m.id) AS count
       FROM addresses a LEFT JOIN messages m ON m.recipient=a.address
       GROUP BY a.address ORDER BY a.last_used_at DESC LIMIT 100`
    ).all();
    return json({ addresses: rows.results || [] });
  }

  if (url.pathname === "/api/messages" && request.method === "GET") {
    const address = normalizeAddress(url.searchParams.get("address") || "");
    const stmt = address
      ? env.DB.prepare(
          `SELECT id, recipient, sender, subject, code, received_at, substr(body_text,1,220) AS preview
           FROM messages WHERE recipient=?1 ORDER BY received_at DESC, id DESC LIMIT 10`
        ).bind(address)
      : env.DB.prepare(
          `SELECT id, recipient, sender, subject, code, received_at, substr(body_text,1,220) AS preview
           FROM messages ORDER BY received_at DESC, id DESC LIMIT 100`
        );
    const rows = await stmt.all();
    return json({ messages: rows.results || [] });
  }

  const messageMatch = url.pathname.match(/^\/api\/messages\/(\d+)$/);
  if (messageMatch && request.method === "GET") {
    const message = await env.DB.prepare("SELECT * FROM messages WHERE id=?1").bind(Number(messageMatch[1])).first();
    if (!message) return json({ error: "الرسالة مش موجودة" }, 404);
    return json({ message });
  }
  if (messageMatch && request.method === "DELETE") {
    await env.DB.prepare("DELETE FROM messages WHERE id=?1").bind(Number(messageMatch[1])).run();
    return json({ ok: true });
  }

  return json({ error: "مش موجود" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) return handleApi(request, env, url);
    return new Response(UI, {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-robots-tag": "noindex, nofollow",
        "referrer-policy": "no-referrer",
      },
    });
  },

  async email(message, env, ctx) {
    const recipient = normalizeAddress(message.to);
    if (!recipient) {
      message.setReject("Unknown address");
      return;
    }
    const rawBuffer = await new Response(message.raw).arrayBuffer();
    const raw = dec.decode(rawBuffer.slice(0, MAX_RAW_BYTES));
    ctx.waitUntil(storeMessage(env, recipient, message.from, raw));
    if (env.FORWARD_TO) {
      try {
        await message.forward(env.FORWARD_TO);
      } catch {
        // The inbox copy above is the primary copy; forwarding is best-effort.
      }
    }
  },
};
