import { verdictBucket, verdictLabel, type VerdictBucket } from "@/lib/verdict";

/**
 * The verdict chart's slices from the API's distribution. Every bucket is
 * drawn, "Unknown" included: a run with no verdict (inconclusive, or written
 * without one) is a run, and dropping it made the chart add up to fewer runs
 * than the page's own total. The runs no judge gave a verdict are a slice of
 * their own, last: the API counts them apart from the distribution.
 */
export function verdictSlices(
  distribution: Record<string, number> | null | undefined,
  notGiven: number = 0,
): { bucket: VerdictBucket; name: string; value: number }[] {
  const totals: Record<VerdictBucket, number> = { malicious: 0, suspicious: 0, benign: 0, unknown: 0 };
  for (const [key, value] of Object.entries(distribution ?? {})) {
    if (typeof value === "number" && Number.isFinite(value)) totals[verdictBucket(key)] += value;
  }
  const slices = (["malicious", "suspicious", "benign", "unknown"] as const).map((bucket) => ({
    bucket: bucket as VerdictBucket,
    name: verdictLabel(bucket),
    value: totals[bucket],
  }));
  slices.push({ bucket: "unknown", name: "No verdict given", value: notGiven });
  return slices.filter((slice) => slice.value > 0);
}
