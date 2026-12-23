// @vitest-environment jsdom
/**
 * What the reader typed into the settings stays typed.
 *
 * A save, a failed refresh, an unreadable box and a link out of the page each
 * meet edits that are staged and not sent; none of them may drop one without
 * the reader's word.
 */

import { act, createElement, Fragment } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({
  usePathname: () => "/settings/configuration/agents",
  useRouter: () => ({ push: vi.fn() }),
}));

import { api } from "@/lib/api";
import type { CatalogEntry, SettingsSchema, SettingValue } from "@/types/settings";
import ChangesBar from "../ChangesBar";
import FieldRow from "../FieldRow";
import { buildFieldRowProps } from "../fieldRowProps";
import ImportDialog from "../ImportDialog";
import ServerMapEditor, { EMPTY_SERVER } from "../ServerMapEditor";
import { SettingsProvider, useSettingsContext, type SettingsContextValue } from "../SettingsContext";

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
  ctx = useSettingsContext();
  return createElement(
    Fragment,
    null,
    createElement(ServerMapEditor, {
      entry: SERVERS,
      current: ctx.values[SERVERS.key],
      staged: ctx.pending[SERVERS.key],
      onChange: (next: unknown) => ctx.stage(SERVERS.key, next),
    } as never),
    createElement(FieldRow, buildFieldRowProps(ctx, ctx.entriesByKey["core.a"]) as never),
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
  vi.restoreAllMocks();
});

describe("an edit made while a save runs", () => {
  function saving() {
    let answer!: () => void;
    const patch = vi.spyOn(api, "patchSettings").mockImplementation(
      (changes) =>
        new Promise((resolve) => {
          answer = () => {
            for (const [key, held] of Object.entries(changes)) stored[key] = value(held, "v2");
            resolve({ applied: Object.keys(changes), applies: {} });
          };
        }),
    );
    return { patch, answer: () => act(async () => answer()) };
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

  it("puts the page's address back when Back is declined", async () => {
    window.history.replaceState({ page: "settings" }, "", "/settings/configuration/agents");
    await act(async () => ctx.stage("core.a", 5));
    vi.spyOn(window, "confirm").mockReturnValue(false);
    const router = vi.fn();
    window.addEventListener("popstate", router);
    window.history.replaceState(null, "", "/dashboard");
    window.dispatchEvent(new PopStateEvent("popstate"));
    window.removeEventListener("popstate", router);
    expect(router).not.toHaveBeenCalled();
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

  async function choose(values: Record<string, unknown>) {
    await act(async () =>
      root.render(
        createElement(SettingsProvider, null, createElement(Servers), createElement(ImportDialog, { onClose: () => {} })),
      ),
    );
    const input = mount.querySelector<HTMLInputElement>("#import-file")!;
    const file = { name: "s.json", text: async () => JSON.stringify({ format: "malspark-settings/2", values }) };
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
});
