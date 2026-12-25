import assert from "node:assert";
import { nextHealthState, filterVisibleNumbers, dedupeNumbers, numberQualityScore } from "../src/worker.js";
let n = 0; const t = (name, fn) => { fn(); n++; console.log("ok", name); };

t("one failure does not hide (grace)", () => {
  const s = nextHealthState({ state: "up", consec_fail: 0, consec_ok: 5 }, false);
  assert.equal(s.state, "degraded"); assert.equal(s.visible, true);
});
t("three consecutive failures hide", () => {
  let s = { state: "up", consec_fail: 0, consec_ok: 0 };
  s = nextHealthState(s, false); s = nextHealthState(s, false);
  assert.equal(s.visible, true);
  s = nextHealthState(s, false);
  assert.equal(s.state, "down"); assert.equal(s.visible, false);
});
t("hidden returns only after two consecutive successes", () => {
  let s = { state: "down", consec_fail: 3, consec_ok: 0 };
  s = nextHealthState(s, true);
  assert.equal(s.visible, false);
  s = nextHealthState(s, true);
  assert.equal(s.state, "up"); assert.equal(s.visible, true);
});
t("failure while recovering resets return progress", () => {
  let s = { state: "down", consec_fail: 3, consec_ok: 0 };
  s = nextHealthState(s, true); s = nextHealthState(s, false);
  assert.equal(s.consec_ok, 0); assert.equal(s.visible, false);
  s = nextHealthState(s, true); assert.equal(s.visible, false);
  s = nextHealthState(s, true); assert.equal(s.visible, true);
});
t("filterVisibleNumbers drops only hidden", () => {
  const out = filterVisibleNumbers(
    [{ number: "1" }, { number: "2" }, { number: "3" }],
    { "2": { state: "hidden" }, "3": { state: "degraded" } });
  assert.deepEqual(out.map((x) => x.number), ["1", "3"]);
});
t("dedupe merges sources and ranks fresh corroborated first", () => {
  const out = dedupeNumbers([
    [{ number: "111", source: "asms", last_message_at_text: "3 days ago", message_count: 5 },
     { number: "222", source: "asms", last_message_at_text: "2 months ago", message_count: 0 }],
    [{ number: "111", source: "rsa", last_message_at_text: "10 minutes ago", message_count: null }],
  ]);
  assert.equal(out.length, 2);
  assert.equal(out[0].number, "111");
  assert.deepEqual(out[0].sources, ["asms", "rsa"]);
  assert.equal(out[0].last_message_at_text, "10 minutes ago");
  assert.ok(numberQualityScore(out[0]) > numberQualityScore(out[1]));
});
console.log(`\n${n} lifecycle tests passed`);
