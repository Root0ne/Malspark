// @vitest-environment jsdom
/** A finished run whose report could not be read is not a run without one, and the read is asked again. */

import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({
  usePathname: () => "/analysis/J1",
  useRouter: () => ({ push: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));

import AnalysisFrame from "@/components/analysis/AnalysisFrame";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/errors";
import { configureRunTransport, resetRun } from "@/lib/runStore";
import { holdJobTools } from "@/lib/unavailableTools";
import { REPORT } from "../../../../e2e/report-fixture";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let mount: HTMLDivElement;
let root: Root;
const word = () => mount.querySelector('[data-testid="verdict-word"]')?.textContent;
const draw = () => act(async () => root.render(createElement(AnalysisFrame, { id: "J1" } as Parameters<typeof AnalysisFrame>[0], null)));

beforeEach(() => {
  vi.useFakeTimers();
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
  vi.spyOn(api, "getJob").mockResolvedValue({ id: "J1", status: "completed" } as never);
});

afterEach(() => {
  act(() => root.unmount());
  mount.remove();
  resetRun("J1");
  configureRunTransport(null);
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("the tools an accepted job goes on without", () => {
  it("are said on the first visit to its page, and once", async () => {
    vi.spyOn(api, "getReportByJobId").mockRejectedValue(new ApiError("Not found", 404));
    holdJobTools("J1", [
      { server: "analysis", tool: "capa", reason: "capa is not installed", remediation: "", still_answers: "", degradation_reason: "" },
    ]);
    await draw();
    expect(mount.textContent).toContain("capa on analysis: capa is not installed.");
    act(() => root.unmount());
    root = createRoot(mount);
    await draw();
    expect(mount.textContent).not.toContain("capa on analysis");
  });
});

describe("the report of a finished run", () => {
  it("is read again after a failure, and unknown until then", async () => {
    const read = vi.spyOn(api, "getReportByJobId").mockRejectedValue(new ApiError("Internal error", 500));
    await draw();
    expect(word()).toBe("Report not loaded");
    read.mockResolvedValue(REPORT as never);
    await act(async () => vi.advanceTimersByTimeAsync(60_000));
    expect(read).toHaveBeenCalledTimes(2);
    expect(word()).not.toContain("Report");
    expect(mount.textContent).not.toContain("Internal error");
  });

  it("is not asked for again where the run stored none", async () => {
    const read = vi.spyOn(api, "getReportByJobId").mockRejectedValue(new ApiError("Not found", 404));
    await draw();
    await act(async () => vi.advanceTimersByTimeAsync(120_000));
    expect(read).toHaveBeenCalledTimes(1);
    expect(word()).toBe("No report stored");
  });
});
