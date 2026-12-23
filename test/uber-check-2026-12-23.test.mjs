import test from "node:test";
import assert from "node:assert/strict";
import { classifyUberEvidence, classifyNumberCheck } from "../src/worker.js";

const now = Date.now();
const msg = (sender, text, hoursAgo = 1, code = "") => ({
  sender, text, code, ts: now - hoursAgo * 3600_000, time: "",
});

test("uber: no messages -> unknown, never clean", () => {
  const v = classifyUberEvidence([], now);
  assert.equal(v.uber_status, "uber_unknown");
});

test("uber: no uber mail -> no evidence, not a guarantee", () => {
  const v = classifyUberEvidence([msg("Signal", "Your Signal code: 123456", 2, "123456")], now);
  assert.equal(v.uber_status, "no_uber_evidence");
  assert.match(v.uber_label, /مش ضمان/);
});

test("uber: recent code flagged", () => {
  const v = classifyUberEvidence([msg("Uber", "Your Uber code is 4321", 3, "4321")], now);
  assert.equal(v.uber_status, "uber_code_recent");
  assert.equal(v.evidence.code_count, 1);
});

test("uber: old code -> used before", () => {
  const v = classifyUberEvidence([msg("Uber", "Your Uber code is 4321", 24 * 30, "4321")], now);
  assert.equal(v.uber_status, "uber_code_old");
});

test("uber: ban mail -> risk with redacted snippet", () => {
  const v = classifyUberEvidence(
    [msg("Uber", "Your account has been permanently blocked. Ref 12345678", 50)], now);
  assert.equal(v.uber_status, "uber_risk");
  assert.doesNotMatch(v.uber_label, /12345678/);
});

test("uber eats alone is activity, not core code", () => {
  const v = classifyUberEvidence([msg("Uber Eats", "Your order is on its way", 5)], now);
  assert.equal(v.uber_status, "uber_activity");
  assert.equal(v.evidence.eats_count, 1);
});

test("check: unknown message age is not claimed fresh", () => {
  const v = classifyNumberCheck({ valid: true, messages: [{ sender: "X", text: "hi", time: "", ts: 0 }] }, now);
  assert.equal(v.age_hours, null);
  assert.match(v.label, /مش معروف/);
});
