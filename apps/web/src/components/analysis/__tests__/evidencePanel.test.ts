// @vitest-environment jsdom
/**
 * What the evidence records say while a run works, and once it has ended.
 *
 * The ledger is stored when the run ends, so an empty one says nothing about
 * a run still going: its calls are the live feed's.
 */

import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams() }));

import { AnalysisContext, type AnalysisCtx } from "@/components/analysis/AnalysisContext";
import EvidencePanel from "@/components/analysis/EvidencePanel";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/errors";
import { applyRunEvents, configureRunTransport, resetRun } from "@/lib/runStore";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const JOB = "job-evidence";
const NONE = "This run recorded no tool calls.";
let mount: HTMLDivElement;
let root: Root;

const draw = (status: string | null) =>
  act(async () => {
    const ctx = { jobId: JOB, job: status ? { status } : null, report: null, loading: false } as unknown as AnalysisCtx;
    root.render(
      createElement(AnalysisContext.Provider, { value: ctx }, createElement(EvidencePanel, { jobId: JOB })),
    );
  });

const call = (seq: number, type: string, data: Record<string, unknown>) => ({
  type,
  data: { seq, stage: "analysis", agent: "static", ...data },
  ts: "2026-10-27T03:00:00Z",
});

beforeEach(() => {
  configureRunTransport({
    async readEvents() {
      return [];
    },
    connect() {
      return { close() {} };
    },
  });
  mount = document.createElement("div");
  document.body.append(mount);
  root = createRoot(mount);
});

afterEach(() => {
  act(() => root.unmount());
  mount.remove();
  resetRun(JOB);
  configureRunTransport(null);
  vi.restoreAllMocks();
});

describe("the evidence records", () => {
  it("shows the live calls of a running analysis, never that there are none", async () => {
    vi.spyOn(api, "getJobEvidence").mockResolvedValue({ entries: [], total: 0 } as never);
    await draw("running");
    expect(mount.textContent).not.toContain(NONE);
    expect(mount.textContent).toContain("still running");

    await act(async () =>
      applyRunEvents(JOB, [
        call(1, "tool_call_started", { tool: "pe_info", args_summary: "path=a.exe" }),
        call(2, "tool_call_finished", { tool: "pe_info", evidence_id: "ev_0001", ok: true, duration_ms: 5 }),
        call(3, "tool_call_started", { tool: "strings", args_summary: "min=6" }),
      ]),
    );
    expect(mount.textContent).toContain("2 calls so far");
    expect(mount.textContent).toContain("pe_info");
    expect(mount.textContent).toContain("min=6");
  });

  it("reads the stored records when the run ends", async () => {
    const read = vi.spyOn(api, "getJobEvidence").mockResolvedValue({ entries: [], total: 0 } as never);
    await draw("running");
    read.mockResolvedValue({
      entries: [{ id: "1", entry_id: "ev_0001", stage: "analysis", agent: "static", server: null, tool: "pe_info", ok: true, duration_ms: 5, seq: 1, args: null, output: "x", structured: null, created_at: null }],
      total: 1,
    } as never);
    await draw("completed");
    expect(mount.textContent).toContain("ev_0001");
  });

  it("shows the text embedded beside an answer under the output, a page at a time", async () => {
    const entry = { id: "1", entry_id: "ev_0001", stage: "analysis", agent: "static", server: "kit", tool: "look", ok: true, duration_ms: 5, seq: 1, args: null, output: '{"rows": 3}', structured: { rows: 3 }, created_at: null };
    const embedded = `[embedded text, file:///r/notes.txt]\n${"w".repeat(3_000)}LAST`;
    const read = vi.spyOn(api, "getJobEvidence");
    const open = async () => {
      await draw("completed");
      await act(async () => (mount.querySelector("tbody button") as HTMLButtonElement).click());
    };
    read.mockResolvedValue({ entries: [{ ...entry, embedded_text: embedded }], total: 1 } as never);
    await open();
    const said = mount.textContent ?? "";
    expect(said.indexOf("Embedded text")).toBeGreaterThan(said.indexOf("Output"));
    expect(said).toContain("[embedded text, file:///r/notes.txt]");
    expect(said).not.toContain("LAST");
    const more = [...mount.querySelectorAll("button")].find((b) => b.textContent?.startsWith("Show more ("));
    await act(async () => more?.click());
    expect(mount.textContent).toContain("LAST");
  });

  it("says of a step with nothing to call for that it was not run, live and stored", async () => {
    const read = vi.spyOn(api, "getJobEvidence").mockResolvedValue({ entries: [], total: 0 } as never);
    const results = () => [...mount.querySelectorAll("tbody tr td:last-child")].map((cell) => cell.textContent);
    await draw("running");
    await act(async () =>
      applyRunEvents(JOB, [
        call(1, "tool_call_finished", { tool: "look_up", evidence_id: "ev_0001", ok: false, not_run: true }),
        call(2, "tool_call_finished", { tool: "strings", evidence_id: "ev_0002", ok: false }),
      ]),
    );
    expect(results()).toEqual(["error", "not run"]);

    const entry = { id: "1", stage: "triage_pack", agent: "pipeline", server: null, ok: false, duration_ms: 0, args: null, output: "", structured: null, created_at: null };
    read.mockResolvedValue({
      entries: [
        { ...entry, entry_id: "ev_0001", tool: "look_up", seq: 1, error: "not run: no server declares a lookup", not_run: true },
        { ...entry, entry_id: "ev_0002", tool: "strings", seq: 2, error: "the file is gone" },
      ],
      total: 2,
    } as never);
    await draw("completed");
    expect(results()).toEqual(["not run", "not run: no server declares a lookup", "error", "the file is gone"]);
    const red = [...mount.querySelectorAll(".text-status-red")].map((node) => node.textContent);
    expect(red).toEqual(["error", "the file is gone"]);
  });

  it("shows no embedded text where an answer has none", async () => {
    vi.spyOn(api, "getJobEvidence").mockResolvedValue({
      entries: [{ id: "1", entry_id: "ev_0001", stage: "analysis", agent: "static", server: null, tool: "look", ok: true, duration_ms: 5, seq: 1, args: null, output: "x", structured: null, created_at: null }],
      total: 1,
    } as never);
    await draw("completed");
    await act(async () => (mount.querySelector("tbody button") as HTMLButtonElement).click());
    expect(mount.textContent).toContain("Output");
    expect(mount.textContent).not.toContain("Embedded text");
  });

  it("says a finished run made no calls only when it made none", async () => {
    vi.spyOn(api, "getJobEvidence").mockResolvedValue({ entries: [], total: 0 } as never);
    await draw("completed");
    expect(mount.textContent).toContain(NONE);

    await act(async () =>
      applyRunEvents(JOB, [call(1, "tool_call_finished", { tool: "pe_info", evidence_id: "ev_0001", ok: true })]),
    );
    expect(mount.textContent).not.toContain(NONE);
    expect(mount.textContent).toContain("No records were stored");
  });

  it("draws no call as running once the run has ended, and counts no stored record", async () => {
    vi.spyOn(api, "getJobEvidence").mockResolvedValue({ entries: [], total: 0 } as never);
    await draw("cancelled");
    await act(async () => applyRunEvents(JOB, [call(1, "tool_call_started", { tool: "strings" })]));
    expect(mount.textContent).toContain("not finished");
    expect(mount.textContent).not.toContain("running");
    expect(mount.textContent).toContain("0 records stored");
    expect(mount.textContent).not.toContain("0 calls");
  });

  it("does not call a job that waits for a worker running", async () => {
    vi.spyOn(api, "getJobEvidence").mockResolvedValue({ entries: [], total: 0 } as never);
    await draw("pending");
    expect(mount.textContent).toContain("has not started yet");
    expect(mount.textContent).not.toContain("still running");
  });

  it("does not read a feed that has not answered, or refused, as one without calls", async () => {
    vi.spyOn(api, "getJobEvidence").mockResolvedValue({ entries: [], total: 0 } as never);
    let refuse!: (error: Error) => void;
    configureRunTransport({
      readEvents: () => new Promise((_, reject) => (refuse = reject)),
      connect: () => ({ close() {} }),
    });
    await draw("completed");
    expect(mount.textContent).not.toContain(NONE);
    expect(mount.textContent).toContain("still being read");

    await act(async () => refuse(new ApiError("Forbidden", 403)));
    expect(mount.textContent).not.toContain(NONE);
    expect(mount.textContent).toContain("is not known");
    expect(mount.textContent).toContain("Forbidden");
  });

  it("says its filters hold only what the pages opened so far name", async () => {
    const entry = (n: number) => ({ id: `${n}`, entry_id: `ev_${n}`, stage: "analysis", agent: "static", server: null, tool: "pe_info", ok: true, duration_ms: 5, seq: n, args: null, output: "x", structured: null, created_at: null });
    vi.spyOn(api, "getJobEvidence").mockResolvedValue({ entries: [entry(1), entry(2)], total: 120 } as never);
    await draw("completed");
    expect(mount.textContent).toContain("The filters list what the 2 records opened so far name, of 120");
  });

  it("does not know about a job it has not read", async () => {
    vi.spyOn(api, "getJobEvidence").mockResolvedValue({ entries: [], total: 0 } as never);
    await draw(null);
    expect(mount.textContent).not.toContain(NONE);
  });
});
