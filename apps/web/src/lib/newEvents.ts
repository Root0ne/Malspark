import type { RunEvent } from "@/lib/runStore";

/**
 * The events a reader has not been handed yet, and from now on has.
 *
 * Asked of each event rather than of the list's length: an event that fills a
 * gap lands in the middle of the run, so what is past the last length read is
 * not what is new.
 */
export function takeNewEvents(handled: WeakSet<RunEvent>, events: readonly RunEvent[]): RunEvent[] {
  const fresh = events.filter((event) => !handled.has(event));
  for (const event of fresh) handled.add(event);
  return fresh;
}
