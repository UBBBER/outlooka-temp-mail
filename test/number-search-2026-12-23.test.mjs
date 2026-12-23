import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizePhoneQuery, guessSlugForNumber, rankSearchResults } from "../src/worker.js";

test("normalize: plus, spaces, dashes, parens, 00, Arabic digits", () => {
  assert.equal(normalizePhoneQuery("+358 45-739 88999"), "3584573988999");
  assert.equal(normalizePhoneQuery("00358 (45) 739.88999"), "3584573988999");
  assert.equal(normalizePhoneQuery("٣٥٨٤٥٧٣٩٨٨٩٩٩"), "3584573988999");
  assert.equal(normalizePhoneQuery("739889"), "739889");
  assert.equal(normalizePhoneQuery(""), "");
});

test("guess slug by calling code, longest prefix wins", () => {
  assert.equal(guessSlugForNumber("3584573988999").slug, "Finland");
  assert.equal(guessSlugForNumber("12267737190").slug, "US");
  assert.equal(guessSlugForNumber("447911123456").slug, "UK");
  assert.equal(guessSlugForNumber("995555123456").slug, "Georgia");
  assert.equal(guessSlugForNumber("999123456").slug, "International");
});

test("rank: exact first, saved before unsaved, prefix before contains", () => {
  const ranked = rankSearchResults([
    { number: "3584573988999" },
    { number: "358457398899", saved: true },
    { number: "358457398899" },
    { number: "1358457398899" },
  ], "358457398899");
  assert.equal(ranked[0].number, "358457398899");
  assert.equal(ranked[0].saved, true);
  assert.equal(ranked[1].number, "358457398899");
  assert.equal(ranked[2].number, "3584573988999");
});
