// @vitest-environment jsdom
/**
 * The submit dialog belongs to one opening of it.
 *
 * What was under way when a dialog closed (a report upload, a format being
 * accepted, a start) must not decide what the next dialog can do, whichever
 * sample the next one is for.
 */

import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const push = vi.fn();
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push }),
  useSearchParams: () => new URLSearchParams(),
}));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { role: "admin" } }) }));
vi.mock("../useProviderChoices", () => ({
  useProviderChoices: () => ({
    staticProviders: [],
    sandboxProviders: [],
    profiles: [],
    staticTitles: {},
    sandboxTitles: {},
  }),
}));

import SamplesPage from "../page";
import { api } from "@/lib/api";
import { forgetJobTools, heldJobTools } from "@/lib/unavailableTools";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const sample = (id: string) => ({
  id,
  original_filename: `${id}.exe`,
  sha256: id.padEnd(64, "0"),
  file_size_bytes: 10,
  uploaded_at: "2026-10-27T03:00:00Z",
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

let mount: HTMLDivElement;
let root: Root;

const dialog = () => document.querySelector<HTMLElement>('[role="dialog"]');
const button = (name: string, within: ParentNode = document) =>
  [...within.querySelectorAll("button")].find((b) => b.textContent?.trim() === name) as HTMLButtonElement;
const start = () => button("Start analysis", dialog()!);
const analyze = async (index: number) =>
  act(async () => [...document.querySelectorAll("button")].filter((b) => b.textContent === "Analyze")[index].click());
const escape = async () =>
  act(async () => {
    document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
  });

async function choose(selector: string, files: File[]) {
  const input = document.querySelector<HTMLInputElement>(selector)!;
  Object.defineProperty(input, "files", { value: files, configurable: true });
  await act(async () => {
    input.dispatchEvent(new Event("change", { bubbles: true }));
  });
}
const attach = () => choose("#sandbox-report", [new File(["{}"], "report.json")]);

beforeEach(async () => {
  push.mockReset();
  vi.spyOn(api, "getSamples").mockResolvedValue({
    items: [sample("alpha"), sample("beta")],
    total: 2,
  } as never);
  mount = document.createElement("div");
  document.body.append(mount);
  root = createRoot(mount);
  await act(async () => root.render(createElement(SamplesPage)));
});

afterEach(() => {
  act(() => root.unmount());
  mount.remove();
  vi.restoreAllMocks();
});

describe("closing the submit dialog", () => {
  it("frees Start for every sample while a report was still uploading", async () => {
    const upload = deferred<never>();
    vi.spyOn(api, "uploadSandboxReport").mockReturnValue(upload.promise);
    await analyze(0);
    await attach();
    expect(start().disabled).toBe(true);

    await escape();
    await analyze(1);
    expect(start().disabled).toBe(false);
    expect(button("Choose a report file", dialog()!).disabled).toBe(false);
  });

  it("keeps a closed dialog's report out of the same sample's next one", async () => {
    const first = deferred<never>();
    const second = deferred<never>();
    vi.spyOn(api, "uploadSandboxReport").mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    await analyze(0);
    await attach();
    await escape();
    await analyze(0);
    await attach();

    // The first upload ends while the second, of this dialog, still runs.
    await act(async () => first.resolve({ id: "old", format: "cape", task_id: "1" } as never));
    expect(dialog()!.textContent).not.toContain("task 1");
    expect(start().disabled).toBe(true);
    await act(async () => second.resolve({ id: "new", format: "cape", task_id: "2" } as never));
    expect(dialog()!.textContent).toContain("task 2");
    expect(start().disabled).toBe(false);
  });

  it("frees Start while an earlier start is still unanswered, and says how that one ended", async () => {
    const job = deferred<never>();
    vi.spyOn(api, "createJob").mockReturnValue(job.promise);
    await analyze(0);
    await act(async () => start().click());
    await escape();
    await analyze(1);
    expect(start().disabled).toBe(false);

    // The reader is in another dialog: the page does not move under them.
    await act(async () => job.resolve({ id: "job-1" } as never));
    expect(push).not.toHaveBeenCalled();
    expect(mount.textContent).toContain("Analysis of alpha.exe started.");
  });
});

describe("a start answered late", () => {
  it("moves nobody who has left the page", async () => {
    const job = deferred<never>();
    vi.spyOn(api, "createJob").mockReturnValue(job.promise);
    await analyze(0);
    await act(async () => start().click());
    act(() => root.unmount());
    await act(async () => job.resolve({ id: "job-1" } as never));
    expect(push).not.toHaveBeenCalled();
  });

  it("keeps the tools the job goes on without for the job's page", async () => {
    vi.spyOn(api, "createJob").mockResolvedValue({
      id: "job-1",
      unavailable_tools: [
        { server: "analysis", tool: "capa", reason: "capa is not installed", remediation: "", still_answers: "", degradation_reason: "" },
      ],
    } as never);
    await analyze(0);
    await act(async () => start().click());
    expect(push).toHaveBeenCalledTimes(1);
    expect(heldJobTools("job-1")).toContain("1 tool it would call is not available. capa on analysis: capa is not installed.");
    forgetJobTools("job-1");
  });
});

describe("a sample's details that arrive late", () => {
  it("do not open over the dialog the reader opened meanwhile", async () => {
    const details = deferred<never>();
    vi.spyOn(api, "getSample").mockReturnValue(details.promise);
    await act(async () => button("Details").click());
    await analyze(0);
    await act(async () => details.resolve(sample("alpha") as never));
    expect(document.querySelectorAll('[role="dialog"]')).toHaveLength(1);
    expect(dialog()!.textContent).toContain("Analyze alpha.exe");
  });

  it("open for the sample asked for last, whichever answers first", async () => {
    const asked = [deferred<never>(), deferred<never>()];
    vi.spyOn(api, "getSample").mockReturnValueOnce(asked[0].promise).mockReturnValueOnce(asked[1].promise);
    const rows = [...document.querySelectorAll("button")].filter((b) => b.textContent === "Details");
    await act(async () => rows[0].click());
    await act(async () => rows[1].click());
    await act(async () => asked[0].resolve(sample("alpha") as never));
    expect(dialog()).toBeNull();
    await act(async () => asked[1].resolve(sample("beta") as never));
    expect(dialog()!.textContent).toContain("beta.exe");
  });
});

describe("uploading a sample", () => {
  const SAMPLE = 'input[aria-label="Sample to upload"]';

  it("is no failed upload when only the list could not be read again", async () => {
    vi.spyOn(api, "uploadSample").mockResolvedValue(sample("gamma") as never);
    vi.mocked(api.getSamples).mockRejectedValue(new Error("no answer"));
    await choose(SAMPLE, [new File(["x"], "gamma.exe")]);
    expect(mount.textContent).not.toContain("Upload failed");
    expect(mount.textContent).toContain("gamma.exe was uploaded, but the list could not be refreshed");
    expect(dialog()!.textContent).toContain("Analyze gamma.exe");
    expect(document.activeElement).toBe(start());
  });

  it("lets the same file be chosen again after a failure", async () => {
    vi.spyOn(api, "uploadSample").mockRejectedValue(new Error("no answer"));
    const input = document.querySelector<HTMLInputElement>(SAMPLE)!;
    const cleared = vi.fn();
    Object.defineProperty(input, "value", { set: cleared, get: () => "", configurable: true });
    await choose(SAMPLE, [new File(["x"], "gamma.exe")]);
    expect(mount.textContent).toContain("Upload failed");
    expect(cleared).toHaveBeenCalledWith("");
  });

  it("names the files a drop leaves out", async () => {
    vi.spyOn(api, "uploadSample").mockResolvedValue(sample("one") as never);
    const zone = [...document.querySelectorAll("button")].find((b) => b.textContent?.includes("Drop a file here"))!;
    const drop = new Event("drop", { bubbles: true, cancelable: true });
    Object.assign(drop, { dataTransfer: { files: ["one", "two", "three"].map((n) => new File(["x"], `${n}.exe`)) } });
    await act(async () => {
      zone.dispatchEvent(drop);
    });
    expect(mount.textContent).toContain("Not uploaded: two.exe, three.exe.");
  });

  it("leaves a dialog that is open, and what was typed into it, alone", async () => {
    const upload = deferred<never>();
    vi.spyOn(api, "uploadSample").mockReturnValue(upload.promise);
    await choose(SAMPLE, [new File(["x"], "gamma.exe")]);
    await analyze(0);
    await act(async () => upload.resolve(sample("gamma") as never));
    expect(dialog()!.textContent).toContain("Analyze alpha.exe");
    expect(mount.textContent).toContain("Uploaded gamma.exe. Choose Analyze on its row");
  });
});
