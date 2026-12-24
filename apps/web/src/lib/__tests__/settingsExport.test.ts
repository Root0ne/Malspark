/**
 * After an export, the toolbar names the keys the document left out under
 * `unreadable`, with why; an export that left nothing out says nothing more.
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "@/lib/api";
import { exportLeftOutNotice, exportSecrets, exportSecretsNotice, exportUnreadable } from "@/lib/settingsExport";

const REASON = "the stored value is not served: the answer's writer refused it (ValueError: x)";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the keys an export left out", () => {
  it("are read from the document", () => {
    const doc = { format: "malspark-settings/2", values: {}, unreadable: { "core.k": REASON } };
    expect(exportUnreadable(JSON.stringify(doc))).toEqual({ "core.k": REASON });
    expect(exportUnreadable(JSON.stringify({ values: {} }))).toEqual({});
    expect(exportUnreadable("not json")).toEqual({});
  });

  it("are named with why", () => {
    expect(exportLeftOutNotice({ "core.k": REASON })).toBe(
      `The export left out 1 stored value it could not write: core.k (${REASON}).`
    );
    expect(exportLeftOutNotice({ a: "x", b: "y" })).toBe(
      "The export left out 2 stored values it could not write: a (x); b (y)."
    );
    expect(exportLeftOutNotice({})).toBe("");
    expect(exportLeftOutNotice(undefined)).toBe("");
  });

  it("include its secrets, which are named so the file is not taken for a full copy", () => {
    expect(exportSecrets(JSON.stringify({ values: {}, secrets_omitted: ["core.a", "core.b"] }))).toEqual(["core.a", "core.b"]);
    expect(exportSecrets(JSON.stringify({ values: {} }))).toEqual([]);
    expect(exportSecrets("not json")).toEqual([]);
    expect(exportSecretsNotice(["core.a", "core.b"])).toContain("2 stored secrets are masked or left out in it (core.a, core.b)");
    expect(exportSecretsNotice([])).toBe("");
  });

  it("come back from the export call", async () => {
    const doc = {
      format: "malspark-settings/2", values: {}, unreadable: { "core.k": REASON }, secrets_omitted: ["core.s"],
    };
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(doc))));
    const created = vi.fn(() => "blob:x");
    vi.stubGlobal("URL", { ...URL, createObjectURL: created, revokeObjectURL: vi.fn() });
    const anchor = { click: vi.fn(), href: "", download: "" };
    vi.stubGlobal("document", {
      createElement: () => anchor,
      body: { appendChild: vi.fn(), removeChild: vi.fn() },
    });
    expect(await api.exportSettings()).toEqual({ unreadable: { "core.k": REASON }, secrets: ["core.s"] });
    expect(anchor.click).toHaveBeenCalled();
  });
});
