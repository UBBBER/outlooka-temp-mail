// Merged readable sources + number checker (2026-12-23).
import {
  parseAsmsCountries, parseRsaCountries, parseRsaNumbers, parseRsaMessages,
  parseFpnNumbers, parseFpnMessages, mergeCountries, dedupeNumbers,
  ageHoursFromText, classifyNumberCheck, rsaSlugFor,
} from "../src/worker.js";

let passed = 0, failed = 0;
function check(name, cond, extra = "") {
  if (cond) { passed++; console.log("PASS", name); }
  else { failed++; console.log("FAIL", name, extra); }
}

// asms countries: empty hidden, International/Australia included
const asmsHtml = `
<a href="/free-phone-numbers?country=fi">Finland 1072</a>
<a href="/free-phone-numbers?country=in">International 845</a>
<a href="/free-phone-numbers?country=au">Australia 3</a>
<a href="/free-phone-numbers?country=eg">Egypt 0</a>
<a href="/free-phone-numbers?country=zz">Nowhere</a>`;
const asmsC = parseAsmsCountries(asmsHtml);
check("asms hides empty", asmsC.length === 3 && !asmsC.some((c) => c.slug === "Egypt"), JSON.stringify(asmsC));
check("asms international", asmsC.some((c) => c.slug === "International" && c.count === 845));

// receive-sms.app countries
const rsaHtml = `
<a href="/country/finland">Finland 252</a>
<a href="/country/united-kingdom">United Kingdom 691</a>
<a href="/country/indonesia">Indonesia 2974</a>
<a href="/country/emptyland">Emptyland 0</a>`;
const rsaC = parseRsaCountries(rsaHtml);
check("rsa countries", rsaC.length === 3 && rsaC[1].slug === "UK", JSON.stringify(rsaC));
check("rsa slug roundtrip", rsaSlugFor("UK") === "united-kingdom" && rsaSlugFor("Finland") === "finland");

// merge sums + sorts + drops empty
const merged = mergeCountries([asmsC, rsaC, [{ slug: "US", name: "United States", count: 10, source: "fpn" }]]);
const fi = merged.find((c) => c.slug === "Finland");
check("merge finland sum", fi.count === 1324 && fi.sources.join() === "asms,rsa", JSON.stringify(fi));
check("merge sorted desc", merged[0].count >= merged[1].count);

// rsa numbers/messages
const rsaNums = parseRsaNumbers(
  `<a href="/number/3584573989889">+3584573989889 1m ago</a><a href="/number/3584573989889">dup</a>`,
  "Finland", "Finland");
check("rsa numbers dedupe+time", rsaNums.length === 1 && rsaNums[0].last_message_at_text === "1 minutes ago",
  JSON.stringify(rsaNums));
const now = Date.parse("2026-12-23T06:12:00Z");
const rsaMsgs = parseRsaMessages(
  `<div class="rounded-2xl border bg-surface p-5 sm:p-6 border-line"><div><span class="font-semibold text-ink">WXXX</span><time dateTime="2026-12-23T06:11:07.133Z">1m ago</time></div><p class="mt-3 text-base">Your code is 696759.</p></div>`, now);
check("rsa message parse", rsaMsgs.length === 1 && rsaMsgs[0].code === "696759" && rsaMsgs[0].ts > 0,
  JSON.stringify(rsaMsgs));

// freephonenum
const fpnNums = parseFpnNumbers(`<a href="/us/receive-sms/3185456266">+1 318</a>`, "US", "United States");
check("fpn number prefix", fpnNums[0].number === "13185456266" && fpnNums[0].source === "fpn");
const fpnMsgs = parseFpnMessages(
  `<div class="msg" data-service="Discord"><span class="font-bold text-sm">Discord</span><div class="js-msgtext">code 807908</div></div>`);
check("fpn message parse", fpnMsgs.length === 1 && fpnMsgs[0].code === "807908", JSON.stringify(fpnMsgs));

// dedupe across sources
check("dedupe numbers", dedupeNumbers([rsaNums, rsaNums]).length === 1);

// checker classification
check("age text", ageHoursFromText("3 days ago") === 72 && ageHoursFromText("just now") === 0);
check("check active", classifyNumberCheck({ messages: [{ time: "5 minutes ago", ts: now - 300000 }] }, now).status === "active");
check("check slow", classifyNumberCheck({ messages: [{ time: "5 days ago" }] }, now).status === "slow");
check("check quiet month", classifyNumberCheck({ messages: [{ time: "30 days ago" }] }, now).status === "quiet");
check("check gone", classifyNumberCheck({ notFound: true }, now).status === "gone");
check("check gated", classifyNumberCheck({ gated: true, messages: [{}] }, now).status === "gated");
check("check empty quiet", classifyNumberCheck({ messages: [] }, now).status === "quiet");
check("check label arabic age", /آخر رسالة من 5 يوم/.test(
  classifyNumberCheck({ messages: [{ time: "5 days ago" }] }, now).label));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
