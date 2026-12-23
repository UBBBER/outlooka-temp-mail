// Tests for receive-sms.cc gated messages: detection, asms.ai fallback
// parsing, relative times. Run: node test/sms-login-2026-12-23.test.mjs
import { isGatedMessages, parseAsmsMessages, relativeTimeText, parseNumberMessages, parseLoginForm } from "../src/worker.js";

let passed = 0, failed = 0;
function check(name, cond, extra = "") {
  if (cond) { passed++; console.log("PASS", name); }
  else { failed++; console.log("FAIL", name, extra); }
}

const gatedHtml = `<table>
<tr><td>Uber 3 seconds ago</td><td>For security reasons, you need to register and log in to the website to view messages. We apologize for any inconvenience this may cause. Thank you for your understanding!</td></tr>
<tr><td>Signal 28 minutes ago</td><td>For security reasons, you need to register and log in to the website to view messages.</td></tr>
</table>`;
const gated = parseNumberMessages(gatedHtml);
check("gated page parses sender/time", gated.length === 2 && gated[0].sender === "Uber", JSON.stringify(gated));
check("gated detected", isGatedMessages(gated) === true);
check("normal messages not gated", isGatedMessages([{ text: "Your code is 123456" }]) === false);
check("empty not gated", isGatedMessages([]) === false);

const now = Date.parse("2026-12-23T06:05:00Z");
const asmsHtml = `<div class="space-y-3">
<div class="ring-gradient rounded-2xl bg-white/[0.03] p-5"><div class="flex items-center justify-between text-xs text-zinc-500"><a class="font-semibold text-cyan-300" href="/facebook">Facebook</a><time dateTime="2026-12-23T06:01:35.871Z">12/23/2026, 6:01:35 AM</time></div><p class="mt-2 text-[15px] leading-relaxed text-zinc-200">794411 is your confirmation code. For your security, do not share this code.</p><button type="button">794411</button></div>
<div class="ring-gradient rounded-2xl bg-white/[0.03] p-5"><div class="flex items-center justify-between text-xs text-zinc-500">GRAB<time dateTime="2026-12-22T04:54:46.000Z">12/22/2026</time></div><p class="mt-2 text-[15px]">435654 is your GRAB sign-in code.</p></div>
</div>`;
const asms = parseAsmsMessages(asmsHtml, now);
check("asms parses 2 messages", asms.length === 2, JSON.stringify(asms));
check("asms sender+code", asms[0].sender === "Facebook" && asms[0].code === "794411", JSON.stringify(asms[0]));
check("asms plain sender", asms[1].sender === "GRAB" && asms[1].code === "435654", JSON.stringify(asms[1]));
check("asms relative time minutes", asms[0].time === "3 minutes ago", asms[0].time);
check("relative seconds", relativeTimeText("2026-12-23T06:04:57Z", now) === "3 seconds ago");
check("relative days", relativeTimeText("2026-12-21T06:05:00Z", now) === "2 days ago");
check("relative invalid", relativeTimeText("nope", now) === "");


const loginHtml = `<form action="/search"><input name="q"></form>
  <form method="post" action="/auth/login"><input type="hidden" name="_token" value="abc">
  <input type="email" name="email"><input type="password" name="password">
  <input type="checkbox" name="remember"></form>`;
const lf = parseLoginForm(loginHtml);
check("login form picks password form", lf.action === "/auth/login" && lf.hasPassword === true, JSON.stringify(lf));
check("login form inputs", lf.inputs.map((x) => x.name).join(",") === "_token,email,password,remember", JSON.stringify(lf.inputs));
const jsOnly = parseLoginForm(`<div id="app"></div><script src="/app.js"></script>`);
check("js-only page has no password form", jsOnly.hasPassword === false && jsOnly.inputs.length === 0);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
