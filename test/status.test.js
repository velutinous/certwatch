import { test } from "node:test";
import assert from "node:assert/strict";
import { daysRemaining, classify, worst, check, DEFAULT_THRESHOLDS } from "../lib/status.js";

const now = new Date("2026-12-06T12:00:00Z");
const inDays = (n) => new Date(now.getTime() + n * 86400000);

test("daysRemaining counts whole UTC days", () => {
  assert.equal(daysRemaining(inDays(30), now), 30);
  assert.equal(daysRemaining(inDays(0), now), 0);
  assert.equal(daysRemaining(inDays(-5), now), -5);
});

test("daysRemaining ignores time-of-day (calendar days)", () => {
  // 23:59 tonight and 00:01 tomorrow are both "today..tomorrow" boundaries.
  const lateToday = new Date("2026-12-06T23:59:00Z");
  const earlyTomorrow = new Date("2026-12-07T00:01:00Z");
  assert.equal(daysRemaining(lateToday, now), 0);
  assert.equal(daysRemaining(earlyTomorrow, now), 1);
});

test("classify uses inclusive thresholds", () => {
  assert.equal(classify(100), "ok");
  assert.equal(classify(30), "warning"); // == warning threshold
  assert.equal(classify(31), "ok");
  assert.equal(classify(7), "critical"); // == critical threshold
  assert.equal(classify(8), "warning");
  assert.equal(classify(-1), "expired");
});

test("classify honours custom thresholds", () => {
  const t = { warning: 45, critical: 10 };
  assert.equal(classify(40, t), "warning");
  assert.equal(classify(10, t), "critical");
  assert.equal(classify(50, t), "ok");
});

test("worst picks the most severe status", () => {
  assert.equal(worst("ok", "warning", "ok"), "warning");
  assert.equal(worst("warning", "critical"), "critical");
  assert.equal(worst("expired", "critical"), "expired");
  assert.equal(worst("ok", "ok"), "ok");
  assert.equal(worst(), "ok");
});

test("check builds a result row", () => {
  const r = check("x cert", inDays(5), now);
  assert.equal(r.label, "x cert");
  assert.equal(r.days, 5);
  assert.equal(r.status, "critical");
  assert.equal(DEFAULT_THRESHOLDS.critical, 7);
});
