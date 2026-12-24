import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "@/lib/errors";
import {
  BACKFILL_LIMIT,
  configureRunTransport,
  getRun,
  resetRun,
  subscribeRun,
  type IncomingEvent,
  type RunSocketHandlers,
} from "@/lib/runStore";

/**
 * Events missing from the middle, or the end, of a live run.
 *
 * The publisher numbers every event, so a number that never arrived is an
 * event the reader is not shown. The recording is asked for it, a number the
 * recording does not hold is asked for a bounded number of times, and what
 * stays missing is said.
 */

const JOB = "job-gaps";

interface Dial {
  since: number;
  handlers: RunSocketHandlers;
}

const line = (seq: number): IncomingEvent => ({
  type: "agent_message",
  data: { seq, text: `line ${seq}` },
  ts: "2026-09-17T10:00:00Z",
});
const lines = (from: number, to: number) =>
  Array.from({ length: to - from + 1 }, (_, i) => line(from + i));

/** A recording served as the endpoint serves it, which the test may add to. */
function server(recording: IncomingEvent[]) {
  const dials: Dial[] = [];
  const reads: (number | undefined)[] = [];
  const state = { recording, failure: null as Error | null };
  configureRunTransport({
    async readEvents(_jobId, since) {
      reads.push(since);
      if (state.failure) throw state.failure;
      return state.recording
        .filter((e) => Number(e.data?.seq) > (since ?? 0))
        .sort((a, b) => Number(a.data?.seq) - Number(b.data?.seq))
        .slice(0, BACKFILL_LIMIT);
    },
    connect(_jobId, since, handlers) {
      dials.push({ since, handlers });
      return { close() {} };
    },
  });
  return { dials, reads, state };
}

const seqs = () => getRun(JOB).events.map((e) => e.seq);
const numbers = (to: number) => Array.from({ length: to }, (_, i) => i + 1);

async function reconnect(dials: Dial[]) {
  dials[dials.length - 1].handlers.onClose(1006);
  await vi.advanceTimersByTimeAsync(31_000);
  const dial = dials[dials.length - 1];
  dial.handlers.onOpen();
  return dial;
}

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  resetRun(JOB);
  configureRunTransport(null);
  vi.useRealTimers();
});

describe("a gap in the live feed", () => {
  it("resumes from the last number with nothing missing before it", async () => {
    const { dials } = server(lines(1, 100));
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    const second = await reconnect(dials);
    expect(second.since).toBe(100);

    // A live event overtakes the replay, and the socket drops mid-replay.
    second.handlers.onEvent(line(500));
    for (const event of lines(101, 200)) second.handlers.onEvent(event);
    await vi.advanceTimersByTimeAsync(0);
    second.handlers.onClose(1006);
    await vi.advanceTimersByTimeAsync(1_000);

    expect(dials[2].since).toBe(200);
  });

  it("asks the recording for the numbers it skipped and lays them in order", async () => {
    const { dials, reads, state } = server(lines(1, 5));
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    dials[0].handlers.onOpen();
    state.recording = lines(1, 12);
    dials[0].handlers.onEvent(line(12));
    await vi.advanceTimersByTimeAsync(5_000);

    expect(reads).toEqual([undefined, 5]);
    expect(seqs()).toEqual(numbers(12));
  });

  it("reads a gap longer than one page to its end", async () => {
    const { dials, state } = server(lines(1, 5));
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    state.recording = lines(1, 2_600);
    dials[0].handlers.onEvent(line(2_600));
    await vi.advanceTimersByTimeAsync(5_000);

    expect(seqs()).toEqual(numbers(2_600));
  });

  it("holds an event once when the socket and the recording both bring it", async () => {
    const { dials, state } = server(lines(1, 5));
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    state.recording = lines(1, 9);
    dials[0].handlers.onEvent(line(9));
    await vi.advanceTimersByTimeAsync(5_000);
    for (const event of lines(6, 9)) dials[0].handlers.onEvent(event);
    await vi.advanceTimersByTimeAsync(5_000);

    expect(seqs()).toEqual(numbers(9));
  });

  it("leaves the recording alone when the late frames arrive by themselves", async () => {
    const { dials, reads } = server(lines(1, 5));
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    dials[0].handlers.onEvent(line(7));
    await vi.advanceTimersByTimeAsync(100);
    dials[0].handlers.onEvent(line(6));
    await vi.advanceTimersByTimeAsync(60_000);

    expect(reads).toEqual([undefined]);
    expect(seqs()).toEqual(numbers(7));
  });

  it("reads what a reconnect's replay did not send, with no later event to show it", async () => {
    const { dials, state } = server(lines(1, 5));
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    state.recording = lines(1, 8);
    await reconnect(dials);
    await vi.advanceTimersByTimeAsync(15_000);

    expect(seqs()).toEqual(numbers(8));
  });

  it("draws a stage by its events' order, not by their arrival", async () => {
    const stage = (seq: number, type: string): IncomingEvent => ({ type, data: { seq, stage: "analysis" }, ts: "" });
    const { dials, state } = server([line(1)]);
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    state.recording = [line(1), stage(2, "stage_started"), stage(3, "stage_finished")];
    dials[0].handlers.onEvent(stage(3, "stage_finished"));
    await vi.advanceTimersByTimeAsync(5_000);

    expect(getRun(JOB).stages.map((row) => row.status)).toEqual(["done"]);
  });
});

describe("a gap the recording cannot fill", () => {
  it("is asked for a bounded number of times, then said", async () => {
    const recording = [...lines(1, 5), ...lines(8, 9)];
    const { dials, reads } = server(recording);
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(600_000);
    const asked = reads.length;
    expect(asked).toBeLessThanOrEqual(4);
    expect(getRun(JOB).feedError).toContain("2 events of this run");

    // The socket resumed from before the gap, so its first sign of life has
    // the end of the recording checked, once.
    dials[0].handlers.onEvent(line(10));
    await vi.advanceTimersByTimeAsync(600_000);
    expect(reads.slice(asked)).toEqual([10]);

    // Settled: neither time nor the next event in line asks again.
    dials[0].handlers.onEvent(line(11));
    await vi.advanceTimersByTimeAsync(600_000);
    expect(reads).toHaveLength(asked + 1);
    expect(getRun(JOB).events).toHaveLength(9);
  });

  it("takes an event that arrives after all, and stops saying it is missing", async () => {
    const { dials } = server([...lines(1, 5), line(7)]);
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(60_000);
    expect(getRun(JOB).feedError).toContain("1 event of this run");

    dials[0].handlers.onEvent(line(6));
    await vi.advanceTimersByTimeAsync(0);
    expect(seqs()).toEqual(numbers(7));
    expect(getRun(JOB).feedError).toBeNull();
  });

  it("does not read a refusal as an absence: the next reconnect asks again", async () => {
    const { dials, reads, state } = server(lines(1, 5));
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    state.recording = lines(1, 9);
    state.failure = new ApiError("Forbidden", 403);
    dials[0].handlers.onEvent(line(9));
    await vi.advanceTimersByTimeAsync(600_000);
    expect(reads.length).toBeLessThanOrEqual(4);
    expect(getRun(JOB).feedError).toContain("Forbidden");

    state.failure = null;
    await reconnect(dials);
    await vi.advanceTimersByTimeAsync(15_000);
    expect(seqs()).toEqual(numbers(9));
    expect(getRun(JOB).feedError).toBeNull();
  });
});

describe("what is said while the recording is asked again", () => {
  const refusal = () => new ApiError("Forbidden", 403);
  const outage = () => new ApiError("Unavailable", 503);

  it("gives way to the refusal that ended the asking", async () => {
    const { state } = server(lines(1, 5));
    state.failure = outage();
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    expect(getRun(JOB).feedError).toContain("asking again");
    state.failure = refusal();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(getRun(JOB).feedError).not.toContain("asking again");
    expect(getRun(JOB).feedError).toContain("Forbidden");
  });

  it("gives way to a gap's refusal too", async () => {
    const { dials, state } = server(lines(1, 5));
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    state.failure = outage();
    dials[0].handlers.onEvent(line(9));
    await vi.advanceTimersByTimeAsync(1_600);
    expect(getRun(JOB).feedError).toContain("asking again");
    state.failure = refusal();
    await vi.advanceTimersByTimeAsync(120_000);
    expect(getRun(JOB).feedError).toContain("missing and could not be read");
  });

  it("does not outlive a reader who left meanwhile", async () => {
    const { dials, state } = server(lines(1, 5));
    const leave = subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    state.recording = lines(1, 9);
    state.failure = outage();
    dials[0].handlers.onEvent(line(9));
    await vi.advanceTimersByTimeAsync(1_600);
    expect(getRun(JOB).feedError).toContain("asking again");
    leave();
    await vi.advanceTimersByTimeAsync(100_000);

    state.failure = null;
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    dials[dials.length - 1].handlers.onOpen();
    await vi.advanceTimersByTimeAsync(15_000);
    expect(seqs()).toEqual(numbers(9));
    expect(getRun(JOB).feedError).toBeNull();
  });
});

describe("the end of a recording with a gap in it", () => {
  it("is read when the first replay and the read before it stopped short", async () => {
    const dials: Dial[] = [];
    configureRunTransport({
      async readEvents(_jobId, since) {
        if (since === undefined) return lines(1, 1_000);
        // A short page that stops while newer events are held.
        const to = since < 1_300 ? 1_300 : 1_350;
        return lines(since + 1, to).filter((e) => e.data?.seq !== 1_200);
      },
      connect(_jobId, since, handlers) {
        dials.push({ since, handlers });
        return { close() {} };
      },
    });
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    expect(dials[0].since).toBe(1_199);
    dials[0].handlers.onOpen();
    await vi.advanceTimersByTimeAsync(15_000);
    expect(getRun(JOB).lastSeq).toBe(1_350);
  });
});

describe("a gap whose reader left and came back", () => {
  it("is asked for again", async () => {
    const { reads } = server([...lines(1, 5), ...lines(8, 9)]);
    const leave = subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(1_000);
    leave();
    await vi.advanceTimersByTimeAsync(5_000);
    expect(reads).toHaveLength(2);
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(60_000);
    expect(getRun(JOB).feedError).toContain("2 events of this run");
  });
});

describe("a socket that is no longer the feed's own", () => {
  it("cannot take the place of the one dialled after it", async () => {
    const { dials } = server(lines(1, 2));
    const leave = subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    dials[0].handlers.onOpen();
    leave();
    await vi.advanceTimersByTimeAsync(31_000);
    subscribeRun(JOB, () => {});
    await vi.advanceTimersByTimeAsync(0);
    expect(dials).toHaveLength(2);
    dials[1].handlers.onOpen();

    // The first socket's close frame arrives only now.
    dials[0].handlers.onClose(1000);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(dials).toHaveLength(2);
    expect(getRun(JOB).connection).toBe("open");
  });
});
