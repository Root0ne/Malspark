import { describe, expect, it } from "vitest";

import { takeNewEvents } from "@/lib/newEvents";
import type { RunEvent } from "@/lib/runStore";

const event = (seq: number): RunEvent => ({ type: "completed", data: { seq }, ts: "", seq, order: seq, sortKey: seq });

describe("the events a reader has not been handed", () => {
  it("names each event once, one that fills a gap in the middle included", () => {
    const handled = new WeakSet<RunEvent>();
    const [first, second, third] = [event(1), event(2), event(3)];
    expect(takeNewEvents(handled, [first, third])).toEqual([first, third]);
    expect(takeNewEvents(handled, [first, second, third])).toEqual([second]);
    expect(takeNewEvents(handled, [first, second, third])).toEqual([]);
  });
});
