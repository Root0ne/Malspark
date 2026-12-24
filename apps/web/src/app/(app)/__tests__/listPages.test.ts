// @vitest-environment jsdom
/** The audit log, the compare picker and the analyses draw only what the last question was answered with. */

import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams({ a: "run-a" }),
}));

import AuditLogsPage from "../audit/page";
import ComparePage from "../compare/page";
import JobsPage from "../jobs/page";
import { api } from "@/lib/api";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let mount: HTMLDivElement;
let root: Root;

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

beforeEach(() => {
  mount = document.createElement("div");
  document.body.append(mount);
  root = createRoot(mount);
});

afterEach(() => {
  act(() => root.unmount());
  mount.remove();
  vi.restoreAllMocks();
});

describe("the audit log", () => {
  it("keeps the page asked for last when an earlier one answers late", async () => {
    const answers = [1, 2, 3].map(() => deferred<unknown>());
    vi.spyOn(api, "getAuditLogs").mockImplementation(((page: number) => answers[page - 1].promise) as never);
    const page = (n: number) => ({
      items: [{ id: `l${n}`, action: `action-of-page-${n}`, created_at: "2026-10-27T03:00:00Z" }],
      total: 60,
    });
    const next = () =>
      act(async () => [...mount.querySelectorAll("button")].find((b) => b.textContent === "Next")!.click());
    await act(async () => root.render(createElement(AuditLogsPage)));
    await act(async () => answers[0].resolve(page(1)));
    await next();
    await next();
    await act(async () => answers[2].resolve(page(3)));
    await act(async () => answers[1].resolve(page(2)));
    expect(mount.textContent).toContain("Page 3 of 3");
    expect(mount.textContent).toContain("Action of page 3");
    expect(mount.textContent).not.toContain("Action of page 2");
  });
});

describe("cancelling an analysis", () => {
  it("does not hold the next row's dialog while the list is read again", async () => {
    const jobs = ["one", "two"].map((name) => ({
      id: `run-${name}`, sample_id: name, sample_filename: `${name}.exe`, status: "running",
      created_at: "2026-10-27T03:00:00Z",
    }));
    const list = vi.spyOn(api, "getJobs").mockResolvedValue({ items: jobs, total: 2 } as never);
    vi.spyOn(api, "getReports").mockResolvedValue({ items: [], total: 0 } as never);
    vi.spyOn(api, "cancelJob").mockResolvedValue(undefined as never);
    const press = (within: ParentNode, name: string) =>
      act(async () =>
        [...within.querySelectorAll("button")].find((b) => (b.getAttribute("aria-label") ?? b.textContent)!.startsWith(name))!.click(),
      );
    const dialog = () => mount.querySelector<HTMLElement>('[role="dialog"]');
    await act(async () => root.render(createElement(JobsPage)));
    await press(mount, "Actions for one.exe");
    await press(mount, "Cancel analysis");
    list.mockReturnValue(deferred<never>().promise);
    await press(dialog()!, "Cancel analysis");
    expect(dialog()).toBeNull();

    await press(mount, "Actions for two.exe");
    await press(mount, "Cancel analysis");
    expect(dialog()!.textContent).not.toContain("Cancelling...");
    await press(dialog()!, "Keep running");
    expect(dialog()).toBeNull();
  });
});

describe("the compare picker", () => {
  const run = (n: number) => ({
    id: `run-${n}`, sample_id: `s${n}`, sample_filename: `f${n}.exe`, status: "completed",
    created_at: "2026-10-27T03:00:00Z",
  });

  it("says no run is there only once the lists have answered, and what it leaves out", async () => {
    const lists = deferred<unknown>();
    vi.spyOn(api, "getJob").mockResolvedValue({ ...run(0), id: "run-a", sample_id: "s" } as never);
    vi.spyOn(api, "getJobs").mockReturnValue(lists.promise as never);
    await act(async () => root.render(createElement(ComparePage)));
    expect(mount.textContent).not.toMatch(/No (other )?completed run/);
    await act(async () => lists.resolve({ items: Array.from({ length: 60 }, (_, i) => run(i)), total: 60 }));
    expect(mount.textContent).toContain("Showing 50 of 60 matching runs");
  });
});
