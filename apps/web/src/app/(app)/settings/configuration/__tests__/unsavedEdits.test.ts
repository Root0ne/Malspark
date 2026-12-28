// @vitest-environment jsdom
/**
 * What the reader typed into the settings stays typed.
 *
 * A save, a failed refresh, an unreadable box and a link out of the page each
 * meet edits that are staged and not sent; none of them may drop one without
 * the reader's word.
 */

import { act, createElement, Fragment, useEffect } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const push = vi.fn();
const router = { push };
const query = new URLSearchParams();
vi.mock("next/navigation", () => ({
  usePathname: () => "/settings/configuration/agents",
  useRouter: () => router,
  useSearchParams: () => query,
}));

import { api } from "@/lib/api";
import { SettingsConflictError } from "@/types/settings";
import type { CatalogEntry, SettingsSchema, SettingValue } from "@/types/settings";
import ChangesBar from "../ChangesBar";
import FieldRow from "../FieldRow";
import { buildFieldRowProps } from "../fieldRowProps";
import ImportDialog from "../ImportDialog";
import SectionRail from "../SectionRail";
import ServerMapEditor, { EMPTY_SERVER } from "../ServerMapEditor";
import { SettingsProvider, useSettingsContext, type SettingsContextValue } from "../SettingsContext";
import Toolbar from "../Toolbar";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const entry = (key: string, over: Partial<CatalogEntry> = {}): CatalogEntry =>
  ({
    key,
    title: key,
    description: "",
    type: "int",
    editor: null,
    editable: true,
    secret: false,
    applies: "next_job",
    group: "agents",
    default: 0,
    ...over,
  }) as unknown as CatalogEntry;

const SERVERS = entry("core.mcp.servers", { type: "dict", editor: "server_map", default: {} } as never);
const schema = {
  groups: [{ key: "agents", title: "Agents", entries: [entry("core.a"), entry("core.b"), SERVERS] }],
} as unknown as SettingsSchema;

let stored: Record<string, SettingValue>;
const value = (held: unknown, updated_at: string | null = "v1") =>
  ({ value: held, source: "ui", updated_at, is_set: true }) as unknown as SettingValue;

let mount: HTMLDivElement;
let root: Root;
let ctx: SettingsContextValue;

function Servers() {
  const now = useSettingsContext();
  useEffect(() => {
    ctx = now;
  }, [now]);
  return createElement(
    Fragment,
    null,
    createElement(ServerMapEditor, {
      entry: SERVERS,
      current: now.values[SERVERS.key],
      staged: now.pending[SERVERS.key],
      onChange: (next: unknown) => now.stage(SERVERS.key, next),
    } as never),
    createElement(FieldRow, buildFieldRowProps(now, now.entriesByKey["core.a"]) as never),
    createElement(ChangesBar),
    createElement("a", { href: "/dashboard" }, "Dashboard"),
    createElement("a", { href: "/settings/profile" }, "Profile"),
  );
}

const button = (name: string) =>
  [...mount.querySelectorAll("button")].find((b) => b.textContent?.trim() === name) as HTMLButtonElement;
const envBox = () => mount.querySelector<HTMLTextAreaElement>('textarea[aria-label="local env"]')!;

async function type(box: HTMLTextAreaElement, text: string) {
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(box, text);
    box.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

beforeEach(async () => {
  push.mockReset();
  stored = {
    "core.a": value(3),
    "core.b": value(1),
    "core.mcp.servers": value({ local: { ...EMPTY_SERVER, command: "run", env: { A: "1" } } }),
  };
  vi.spyOn(api, "getSettingsSchema").mockResolvedValue(schema);
  vi.spyOn(api, "getSettingsValues").mockImplementation(async () => ({ values: { ...stored } }));
  mount = document.createElement("div");
  document.body.append(mount);
  root = createRoot(mount);
  await act(async () => root.render(createElement(SettingsProvider, null, createElement(Servers))));
});

afterEach(() => {
  act(() => root.unmount());
  mount.remove();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("an edit made while a save runs", () => {
  function saving() {
    let answer!: () => void;
    let refuse!: (error: Error) => void;
    const patch = vi.spyOn(api, "patchSettings").mockImplementation(
      (changes) =>
        new Promise((resolve, reject) => {
          refuse = reject;
          answer = () => {
            for (const [key, held] of Object.entries(changes)) stored[key] = value(held, "v2");
            const versions = Object.fromEntries(Object.keys(changes).map((key) => [key, "v2"]));
            resolve({ applied: Object.keys(changes), applies: {}, versions });
          };
        }),
    );
    return {
      patch,
      answer: () => act(async () => answer()),
      refuse: () => act(async () => refuse(new Error("502"))),
    };
  }

  it("stays staged, on another setting and on the one being saved", async () => {
    const { patch, answer } = saving();
    await act(async () => ctx.stage("core.a", 5));
    await act(async () => void ctx.apply());
    await act(async () => ctx.stage("core.b", 9));
    await act(async () => ctx.stage("core.a", 6));
    await answer();
    expect(patch.mock.calls[0][0]).toEqual({ "core.a": 5 });
    expect(ctx.pending).toEqual({ "core.a": 6, "core.b": 9 });

    // Sent over the value the first save stored, which is what it was made on.
    await act(async () => void ctx.apply());
    expect(patch.mock.calls[1][1]).toEqual({ "core.a": "v2", "core.b": "v1" });
  });

  it("stays staged when it goes back to the value from before the save", async () => {
    const { answer } = saving();
    await act(async () => ctx.stage("core.a", 5));
    await act(async () => void ctx.apply());
    await act(async () => ctx.stage("core.a", 3));
    await answer();
    expect(ctx.pending).toEqual({ "core.a": 3 });
  });

  it("goes back to the value being sent, and is still there when the save fails", async () => {
    const { answer, refuse } = saving();
    await act(async () => ctx.stage("core.a", 5));
    await act(async () => void ctx.apply());
    await act(async () => ctx.stage("core.a", 6));
    await act(async () => ctx.stage("core.a", 5));
    await refuse();
    expect(ctx.pending).toEqual({ "core.a": 5 });

    // Saved after all, it is no edit any more.
    await act(async () => void ctx.apply());
    await act(async () => ctx.stage("core.a", 6));
    await act(async () => ctx.stage("core.a", 5));
    await answer();
    expect(ctx.pending).toEqual({});
  });

  it("leaves no version behind when the save fails and it was put back", async () => {
    const { patch, refuse } = saving();
    await act(async () => ctx.stage("core.a", 5));
    await act(async () => void ctx.apply());
    await act(async () => ctx.stage("core.a", 3));
    await refuse();
    expect(ctx.pending).toEqual({});

    // The next edit is over what the page shows by then.
    stored["core.a"] = value(8, "v5");
    await act(async () => void (await ctx.reload()));
    await act(async () => ctx.stage("core.a", 6));
    await act(async () => void ctx.apply());
    expect(patch.mock.calls[1][1]).toEqual({ "core.a": "v5" });
  });

  it("is an edit over the saved value before the page has read it back", async () => {
    const { answer } = saving();
    await act(async () => ctx.stage("core.a", 5));
    await act(async () => void ctx.apply());
    let read!: () => void;
    vi.mocked(api.getSettingsValues).mockReturnValueOnce(
      new Promise((resolve) => (read = () => resolve({ values: { ...stored } }))),
    );
    await answer();
    await act(async () => ctx.stage("core.a", 3));
    expect(ctx.pending).toEqual({ "core.a": 3 });
    await act(async () => read());
    expect(ctx.pending).toEqual({ "core.a": 3 });
  });

  describe("and could not be read back", () => {
    /** Saves 5, and the read after it fails. */
    async function savedUnread() {
      const save = saving();
      await act(async () => ctx.stage("core.a", 5));
      await act(async () => void ctx.apply());
      vi.mocked(api.getSettingsValues).mockRejectedValueOnce(new Error("no answer"));
      await save.answer();
      return save;
    }

    it("is sent over the version that save stored", async () => {
      const { patch, answer } = await savedUnread();
      await act(async () => ctx.stage("core.a", 7));
      await act(async () => void ctx.apply());
      expect(patch.mock.calls[1].slice(0, 2)).toEqual([{ "core.a": 7 }, { "core.a": "v2" }]);
      await answer();
      expect(ctx.pending).toEqual({});
      expect(ctx.values["core.a"].value).toBe(7);
    });

    it("is so too once another try has read it", async () => {
      const { patch } = await savedUnread();
      await act(async () => ctx.stage("core.a", 7));
      await act(async () => button("Try again").click());
      await act(async () => void ctx.apply());
      expect(patch.mock.calls[1][1]).toEqual({ "core.a": "v2" });
    });

    it("is sent without another read, which the answer to the save spares", async () => {
      const { patch } = await savedUnread();
      const reads = vi.mocked(api.getSettingsValues).mock.calls.length;
      await act(async () => ctx.stage("core.a", 7));
      await act(async () => void ctx.apply());
      expect(patch).toHaveBeenCalledTimes(2);
      expect(vi.mocked(api.getSettingsValues).mock.calls).toHaveLength(reads);
    });

    it("is refused over a value somebody else has stored since", async () => {
      const { patch } = await savedUnread();
      stored["core.a"] = value(8, "v9");
      await act(async () => ctx.stage("core.a", 7));
      patch.mockRejectedValueOnce(new SettingsConflictError({ "core.a": "changed" }));
      await act(async () => void ctx.apply());
      expect(patch.mock.calls[1][1]).toEqual({ "core.a": "v2" });
      expect(ctx.actionError).toContain("core.a was changed since this page loaded it");
      expect(ctx.pending).toEqual({});
    });

    it("keeps that refusal when it was typed during the save", async () => {
      const save = saving();
      await act(async () => ctx.stage("core.a", 5));
      await act(async () => void ctx.apply());
      await act(async () => ctx.stage("core.a", 7));
      vi.mocked(api.getSettingsValues).mockRejectedValueOnce(new Error("no answer"));
      await save.answer();
      stored["core.a"] = value(8, "v9");
      await act(async () => void ctx.apply());
      expect(save.patch.mock.calls[1][1]).toEqual({ "core.a": "v2" });
    });
  });
});

describe("an environment box that is not JSON", () => {
  it("holds Apply, with other edits staged", async () => {
    await act(async () => ctx.stage("core.a", 5));
    await type(envBox(), '{"A": "1" "B": "2"}');
    expect(button("Review").disabled).toBe(true);
    await type(envBox(), '{"A": "1", "B": "2"}');
    expect(button("Review").disabled).toBe(false);
  });

  it("shows the stored value again after a discard", async () => {
    await type(envBox(), '{"A": "1", "B": "2"}');
    expect(Object.keys(ctx.pending)).toEqual(["core.mcp.servers"]);
    await act(async () => ctx.unstage("core.mcp.servers"));
    expect(JSON.parse(envBox().value)).toEqual({ A: "1" });

    await act(async () => ctx.stage("core.a", 5));
    await type(envBox(), "{");
    await act(async () => ctx.unstage("core.a"));
    expect(JSON.parse(envBox().value)).toEqual({ A: "1" });
  });
});

describe("a refresh that fails", () => {
  it("keeps the page and the staged edits, and offers another try", async () => {
    await act(async () => ctx.stage("core.a", 5));
    vi.mocked(api.getSettingsValues).mockRejectedValueOnce(new Error("502"));
    await act(async () => void (await ctx.reload()));
    expect(envBox()).not.toBeNull();
    expect(mount.querySelector('[role="alert"]')?.textContent).toContain("502");
    expect(ctx.pending).toEqual({ "core.a": 5 });
    await act(async () => button("Try again").click());
    expect(mount.textContent).not.toContain("502");
  });
});

describe("leaving with unsaved edits", () => {
  const click = async (name: string) => {
    const link = [...mount.querySelectorAll("a")].find((a) => a.textContent === name)!;
    const event = new MouseEvent("click", { bubbles: true, cancelable: true });
    // jsdom does not navigate; what counts is whether the click got through.
    let reached = false;
    const hear = (e: Event) => {
      reached = true;
      e.preventDefault();
    };
    mount.addEventListener("click", hear);
    await act(async () => void link.dispatchEvent(event));
    mount.removeEventListener("click", hear);
    return reached;
  };

  it("asks, once, and stays when told to", async () => {
    const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
    expect(await click("Dashboard")).toBe(true);
    expect(ask).not.toHaveBeenCalled();

    await act(async () => ctx.stage("core.a", 5));
    expect(await click("Profile")).toBe(true);
    expect(ask).not.toHaveBeenCalled();
    expect(await click("Dashboard")).toBe(false);
    expect(ask).toHaveBeenCalledTimes(1);

    ask.mockReturnValue(true);
    expect(await click("Dashboard")).toBe(true);
    const unload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(unload);
    expect(unload.defaultPrevented).toBe(false);
    expect(ask).toHaveBeenCalledTimes(2);
  });

  it("asks again once the leaving it was told about did not happen", async () => {
    vi.useFakeTimers();
    const ask = vi.spyOn(window, "confirm").mockReturnValue(true);
    await act(async () => ctx.stage("core.a", 5));
    expect(await click("Dashboard")).toBe(true);
    await act(async () => vi.advanceTimersByTimeAsync(10_000));
    const unload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(unload);
    expect(unload.defaultPrevented).toBe(true);
    await click("Dashboard");
    expect(ask).toHaveBeenCalledTimes(2);
  });

  it("asks inside the settings too while a box holds text that is not staged", async () => {
    const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
    await type(envBox(), "{");
    expect(await click("Profile")).toBe(false);
    expect(ask.mock.calls[0][0]).toContain("could not be read");
    ask.mockReturnValue(true);
    expect(await click("Profile")).toBe(true);
  });

  it("asks before the group list and the search box move the page", async () => {
    await act(async () =>
      root.render(
        createElement(SettingsProvider, null, createElement(Servers), createElement(SectionRail), createElement(Toolbar)),
      ),
    );
    vi.useFakeTimers();
    const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
    await type(envBox(), "{");

    const groups = mount.querySelector<HTMLSelectElement>("#settings-group-select")!;
    const pick = () =>
      act(async () => {
        groups.value = [...groups.options].map((o) => o.value).find((v) => v.endsWith("/profiles"))!;
        groups.dispatchEvent(new Event("change", { bubbles: true }));
      });
    await pick();
    expect(ask).toHaveBeenCalledTimes(1);

    const search = mount.querySelector<HTMLInputElement>("#settings-search")!;
    const look = () =>
      act(async () => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(search, "model");
        search.dispatchEvent(new Event("input", { bubbles: true }));
      });
    await look();
    await act(async () => vi.advanceTimersByTimeAsync(400));
    expect(ask).toHaveBeenCalledTimes(2);
    expect(search.value).toBe("");

    // Enter asks at once, and the timer of the same search not again.
    await look();
    await act(async () => void search.form!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })));
    await act(async () => vi.advanceTimersByTimeAsync(400));
    expect(ask).toHaveBeenCalledTimes(3);
    expect(push).not.toHaveBeenCalled();

    ask.mockReturnValue(true);
    await pick();
    expect(push).toHaveBeenCalledTimes(1);
  });

  it("puts the page's address back when Back is declined", async () => {
    window.history.replaceState({ page: "settings" }, "", "/settings/configuration/agents");
    await act(async () => ctx.stage("core.a", 5));
    vi.spyOn(window, "confirm").mockReturnValue(false);
    const heard = vi.fn();
    window.addEventListener("popstate", heard);
    window.history.replaceState(null, "", "/dashboard");
    window.dispatchEvent(new PopStateEvent("popstate"));
    window.removeEventListener("popstate", heard);
    expect(heard).not.toHaveBeenCalled();
    expect(window.location.pathname).toBe("/settings/configuration/agents");
    expect(window.history.state).toEqual({ page: "settings" });
  });
});

describe("what a save and an import say about what they stored", () => {
  it("prints a save's note on the setting it is about", async () => {
    vi.spyOn(api, "patchSettings").mockResolvedValue({
      applied: ["core.a"],
      applies: {},
      warnings: { "core.a.part": "is slow to read" },
    });
    await act(async () => ctx.stage("core.a", 5));
    await act(async () => void ctx.apply());
    expect(mount.querySelector('[id="setting-core.a"]')?.textContent).toContain("part: is slow to read");
  });

  async function choose(values: Record<string, unknown>, name = "s.json") {
    await act(async () =>
      root.render(
        createElement(SettingsProvider, null, createElement(Servers), createElement(ImportDialog, { onClose: () => {} })),
      ),
    );
    const input = mount.querySelector<HTMLInputElement>("#import-file")!;
    const file = { name, text: async () => JSON.stringify({ format: "malspark-settings/2", values }) };
    Object.defineProperty(input, "files", { value: [file], configurable: true });
    await act(async () => void input.dispatchEvent(new Event("change", { bubbles: true })));
  }

  it("prints an import's notes", async () => {
    vi.spyOn(api, "importSettings").mockResolvedValue({
      applied: ["core.a"],
      applies: {},
      warnings: { "core.a": "left out a field this version does not read" },
    });
    await choose({ "core.a": 7 });
    await act(async () => button("Import 1 setting").click());
    expect(mount.querySelector('[role="dialog"]')?.textContent).toContain(
      "left out a field this version does not read",
    );
  });

  it("compares a file with what is stored now, not with what is staged or was loaded", async () => {
    await act(async () => ctx.stage("core.a", 5));
    stored["core.b"] = value(8, "v7");
    await choose({ "core.a": 5, "core.b": 1 });
    expect(button("Import 2 settings")).toBeDefined();
  });

  it("shows and sends the file chosen last, whichever comparison answers last", async () => {
    const send = vi.spyOn(api, "importSettings").mockResolvedValue({ applied: ["core.b"], applies: {} });
    const answers: (() => void)[] = [];
    vi.mocked(api.getSettingsValues).mockImplementation(
      () => new Promise((resolve) => answers.push(() => resolve({ values: { ...stored } }))),
    );
    await choose({ "core.a": 7 }, "first.json");
    await choose({ "core.b": 9 }, "second.json");
    await act(async () => answers[1]());
    await act(async () => answers[0]());
    expect(mount.querySelector('[role="dialog"]')?.textContent).toContain("second.json: 1 change");

    vi.mocked(api.getSettingsValues).mockImplementation(async () => ({ values: { ...stored } }));
    await act(async () => button("Import 1 setting").click());
    expect(send.mock.calls.map(([body]) => body.values)).toEqual([{ "core.b": 9 }]);
  });

  it("holds an import over a value somebody else saved since the preview", async () => {
    const send = vi.spyOn(api, "importSettings").mockResolvedValue({ applied: ["core.a"], applies: {} });
    await choose({ "core.a": 7 });
    stored["core.a"] = value(4, "v9");
    await act(async () => button("Import 1 setting").click());
    expect(send).not.toHaveBeenCalled();
    expect(mount.querySelector('[role="dialog"]')?.textContent).toContain("core.a changed since this preview");

    await act(async () => button("Import 1 setting").click());
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0][0].versions).toEqual({ "core.a": "v9" });
  });

  it("previews again where the endpoint refuses a value saved in between", async () => {
    vi.spyOn(api, "importSettings").mockImplementationOnce(async () => {
      stored["core.a"] = value(4, "v9");
      throw new SettingsConflictError({ "core.a": "saved again since" });
    });
    await choose({ "core.a": 7 });
    await act(async () => button("Import 1 setting").click());
    const said = mount.querySelector('[role="dialog"]')?.textContent;
    expect(said).toContain("core.a changed since this preview, so nothing was imported");
    expect(button("Import 1 setting")).toBeDefined();
  });

  it("sends nothing for a dialog closed while the values were read again", async () => {
    const send = vi.spyOn(api, "importSettings").mockResolvedValue({ applied: ["core.a"], applies: {} });
    await choose({ "core.a": 7 });
    let read!: () => void;
    vi.mocked(api.getSettingsValues).mockReturnValueOnce(
      new Promise((resolve) => (read = () => resolve({ values: { ...stored } }))),
    );
    await act(async () => button("Import 1 setting").click());
    await act(async () => root.render(createElement(SettingsProvider, null, createElement(Servers))));
    await act(async () => read());
    expect(send).not.toHaveBeenCalled();
  });
});
