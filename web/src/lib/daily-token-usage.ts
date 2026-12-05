type DailyTokenUsage = {
  date: string;
  input: number;
  output: number;
  cacheRead: number;
};

export function buildDailyTokenTrend(days: readonly DailyTokenUsage[]) {
  let totalInput = 0;
  let totalCacheRead = 0;

  // Input totals already include cache reads. The stacked bars need disjoint counts.
  const chartData = days.map(({ date, input, output, cacheRead }) => {
    totalInput += input;
    totalCacheRead += cacheRead;
    return { date, uncachedInput: input - cacheRead, output, cacheRead };
  });

  return { chartData, cacheHitRate: totalInput > 0 ? totalCacheRead / totalInput : null };
}
