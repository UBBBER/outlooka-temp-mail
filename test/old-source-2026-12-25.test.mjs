import assert from "node:assert";
import { gatedCount, hasGatedMessages, isGatedMessages, mergeReadableMessages, SMS_GATED_TEXT } from "../src/worker.js";

let passed = 0;
const t = (name, fn) => { fn(); passed++; console.log("ok -", name); };
const gated = { sender: "Uber", time: "6 days ago", text: SMS_GATED_TEXT + " to view messages", code: "" };
const readable = { sender: "Telegram", time: "1 hour ago", text: "Your code is 12345", code: "12345" };

t("partial gating is detected", () => {
  assert.equal(isGatedMessages([readable, gated]), false);
  assert.equal(hasGatedMessages([readable, gated]), true);
  assert.equal(gatedCount([readable, gated, gated]), 2);
  assert.equal(hasGatedMessages([readable]), false);
  assert.equal(gatedCount([]), 0);
});

t("merge keeps readable primary and fills from fallback", () => {
  const fb = [{ sender: "Uber", time: "6 days ago", text: "Uber code 9999", code: "9999" }];
  const merged = mergeReadableMessages([readable, gated], fb);
  assert.equal(merged.length, 2);
  assert.ok(merged.some((m) => m.text.includes("9999")));
  assert.ok(!merged.some((m) => m.text.includes(SMS_GATED_TEXT)));
});

t("merge dedupes same sender+text", () => {
  const merged = mergeReadableMessages([readable], [{ ...readable }]);
  assert.equal(merged.length, 1);
});

t("merge sorts by ts when present", () => {
  const merged = mergeReadableMessages(
    [{ sender: "A", text: "old", ts: 100 }],
    [{ sender: "B", text: "new", ts: 200 }]);
  assert.equal(merged[0].text, "new");
});

t("merge with no fallback drops gated only", () => {
  assert.equal(mergeReadableMessages([readable, gated], []).length, 1);
  assert.equal(mergeReadableMessages([gated], null).length, 0);
});

console.log(`\n${passed} passed`);
