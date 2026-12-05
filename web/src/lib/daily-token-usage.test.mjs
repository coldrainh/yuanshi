import { buildDailyTokenTrend } from "./daily-token-usage.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("cache reads are only counted once in the daily stack", () => {
  const { chartData, cacheHitRate } = buildDailyTokenTrend([
    { date: "12-05", input: 2833, output: 8, cacheRead: 2816 },
  ]);

  assert.deepEqual(chartData, [{ date: "12-05", uncachedInput: 17, output: 8, cacheRead: 2816 }]);
  assert.equal(cacheHitRate, 2816 / 2833);
});

test("the range hit rate is weighted by input tokens", () => {
  const { cacheHitRate } = buildDailyTokenTrend([
    { date: "12-04", input: 100, output: 5, cacheRead: 100 },
    { date: "12-05", input: 900, output: 10, cacheRead: 0 },
  ]);

  assert.equal(cacheHitRate, 0.1);
});

test("no recorded input has no hit rate, and observed misses have a zero rate", () => {
  assert.equal(buildDailyTokenTrend([]).cacheHitRate, null);
  assert.equal(buildDailyTokenTrend([{ date: "12-05", input: 0, output: 8, cacheRead: 0 }]).cacheHitRate, null);
  assert.equal(buildDailyTokenTrend([{ date: "12-05", input: 8, output: 8, cacheRead: 0 }]).cacheHitRate, 0);
});
