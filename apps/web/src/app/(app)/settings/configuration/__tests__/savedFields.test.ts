// @vitest-environment jsdom
/**
 * What the page holds for a leaf that is not sent as it is stored, from the
 * answer to a save until the values are read again.
 */

import { act, createElement, useEffect } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({
  usePathname: () => "/settings/configuration/agents/agents",
  useRouter: () => ({ push: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));

import { api } from "@/lib/api";
import type { AgentDefinitionEntry, CatalogEntry, SettingsSchema, SettingValue } from "@/types/settings";
import { stagedDefinitions, type DefinitionMap } from "../agentStaging";
import FieldRow from "../FieldRow";
import { buildFieldRowProps } from "../fieldRowProps";
import { SECRET_MASK } from "../recordRows";
import ServerMapEditor, { EMPTY_SERVER } from "../ServerMapEditor";
import { SettingsProvider, useSettingsContext, type SettingsContextValue } from "../SettingsContext";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const DEFINITIONS = "core.agents.definitions";
const SERVERS = "core.mcp.servers";
const SOURCES = "api.enrichment_sources";
const ARMS = "core.llm.frontier.arms";
const FACTS = "core.static.ghidra.tool_facts";

const entry = (key: string, editor: string | null, over: object = {}): CatalogEntry =>
  ({
    key, title: key, description: "", type: "dict", editor, editable: true, secret: false,
    applies: "next_job", group: "agents", default: {}, ...over,
  }) as unknown as CatalogEntry;

const schema = {
  groups: [
    {
      key: "agents",
      title: "Agents",
      entries: [
        entry(DEFINITIONS, "agent_definitions", { builtin_agent_keys: ["static", "judge"] }),
        entry(SERVERS, "server_map"),
        entry(SOURCES, "enrichment_sources"),
        entry(ARMS, null),
        entry(FACTS, "tool_facts"),
        entry("core.n", null, { type: "int", default: 4 }),
        entry("core.key", null, { type: "secret", secret: true, default: null }),
      ],
    },
  ],
} as unknown as SettingsSchema;

const agent = (role: string, label: string): AgentDefinitionEntry =>
  ({
    role, label, prompt: `${label} prompt`, tools: [{ kind: "server", server: "local", tool: null }],
    static_provider: null, enabled: true, max_steps: null, timeout_seconds: null,
  }) as unknown as AgentDefinitionEntry;
const BUILTINS: DefinitionMap = { static: agent("static", "Static analyst"), judge: agent("judge", "Judge") };
const AHMET = { ...agent("generic", "Ahmet"), category: "other" } as AgentDefinitionEntry;

const setting = (value: unknown, over: Partial<SettingValue> = {}): SettingValue =>
  ({ value, is_set: null, hint: null, source: "ui", updated_at: "v1", updated_by: null, ...over });

let stored: Record<string, SettingValue>;
let mount: HTMLDivElement;
let root: Root;
let ctx: SettingsContextValue;

function Page() {
  const now = useSettingsContext();
  useEffect(() => {
    ctx = now;
  }, [now]);
  return createElement(FieldRow, buildFieldRowProps(now, now.entriesByKey[DEFINITIONS]) as never);
}

/** The map the definitions editor is handed, and an edit staged as it stages one. */
const saved = () => ctx.values[DEFINITIONS].value as DefinitionMap;
const stageAgents = (next: DefinitionMap, over = saved()) =>
  act(async () => ctx.stage(DEFINITIONS, stagedDefinitions(next, over, new Set(["static", "judge"]))));
const stage = (key: string, value: unknown) => act(async () => ctx.stage(key, value));

/** Holds the PATCH and the read after it. `after` is what the save stores, and
 *  `then` what somebody else does once it was answered. `older` is an API that
 *  names no versions. */
function holding(after: () => void = () => {}, then: () => void = () => {}, older = false) {
  let answer!: () => void;
  let read!: () => void;
  const patch = vi.spyOn(api, "patchSettings").mockImplementation(
    (changes) =>
      new Promise((resolve) => {
        answer = () => {
          after();
          const versions = Object.fromEntries(
            Object.keys(changes).map((key) => [key, stored[key].updated_at]),
          );
          resolve({ applied: Object.keys(changes), applies: {}, ...(older ? {} : { versions }) });
          then();
        };
      }),
  );
  return {
    patch,
    apply: () => act(async () => void ctx.apply()),
    /** The save is answered, and the values are not read yet. */
    answer: async () => {
      vi.mocked(api.getSettingsValues).mockReturnValueOnce(
        new Promise((resolve) => (read = () => resolve({ values: { ...stored } }))),
      );
      await act(async () => answer());
    },
    read: () => act(async () => read()),
    /** The save is answered, and the read after it fails. */
    answerUnread: async () => {
      vi.mocked(api.getSettingsValues).mockRejectedValueOnce(new Error("no answer"));
      await act(async () => answer());
    },
  };
}

beforeEach(async () => {
  stored = {
    [DEFINITIONS]: setting(BUILTINS),
    [SERVERS]: setting({
      local: { ...EMPTY_SERVER, command: "run", auth_token: SECRET_MASK, auth_token_source: "ui" },
    }),
    [SOURCES]: setting({ one: { label: "One", api_key: SECRET_MASK }, two: { label: "Two", api_key: null } }),
    [ARMS]: setting({ big: { model: "m", api_key: null } }),
    [FACTS]: setting({}, { source: "default", updated_at: null }),
    "core.n": setting(7),
    "core.key": setting(null, { is_set: true, hint: "last" }),
  };
  vi.spyOn(api, "getSettingsSchema").mockResolvedValue(schema);
  vi.spyOn(api, "getSettingsValues").mockImplementation(async () => ({ values: { ...stored } }));
  mount = document.createElement("div");
  document.body.append(mount);
  root = createRoot(mount);
  await act(async () => root.render(createElement(SettingsProvider, null, createElement(Page))));
});

afterEach(() => {
  act(() => root.unmount());
  mount.remove();
  vi.restoreAllMocks();
});

describe("the agent map after a save", () => {
  const SENT = { static: { role: "static", enabled: true }, judge: { role: "judge", enabled: true } };
  const store = (next: DefinitionMap, at: string) => () => {
    stored[DEFINITIONS] = setting(next, { updated_at: at });
  };

  it("holds the built-ins whole until it is read again", async () => {
    const save = holding(store({ ...BUILTINS, ahmet: AHMET }, "v2"));
    await stageAgents({ ...BUILTINS, ahmet: AHMET });
    await save.apply();
    expect(save.patch.mock.calls[0][0]).toEqual({ [DEFINITIONS]: { ...SENT, ahmet: AHMET } });

    await save.answer();
    expect(ctx.pending).toEqual({});
    expect(saved()).toEqual({ ...BUILTINS, ahmet: AHMET });
    const props = buildFieldRowProps(ctx, ctx.entriesByKey[DEFINITIONS]);
    expect(props.current.value).toEqual({ ...BUILTINS, ahmet: AHMET });
    expect(props.definitions.static.tools).toEqual(BUILTINS.static.tools);
    expect(mount.querySelector('[data-agent="ahmet"]')).not.toBeNull();

    await save.read();
    expect(saved()).toEqual({ ...BUILTINS, ahmet: AHMET });
  });

  it("holds them so when the read fails, and the next edit is over what was saved", async () => {
    // The API serves a new agent with the fields the console did not name.
    const served = { ...AHMET, data_sources: [], tab: null } as AgentDefinitionEntry;
    const save = holding(store({ ...BUILTINS, ahmet: served }, "v2"));
    await stageAgents({ ...BUILTINS, ahmet: AHMET });
    await save.apply();
    await save.answerUnread();
    expect(saved()).toEqual({ ...BUILTINS, ahmet: AHMET });
    await stageAgents({ ...saved(), ahmet: { ...AHMET, label: "Mehmet" } });
    await save.apply();
    expect(save.patch.mock.calls[1].slice(0, 2)).toEqual([
      { [DEFINITIONS]: { ...SENT, ahmet: { ...AHMET, label: "Mehmet" } } },
      { [DEFINITIONS]: "v2" },
    ]);
  });

  it("keeps an edit made during the save, and sends that edit alone next", async () => {
    const save = holding(store({ ...BUILTINS, ahmet: AHMET }, "v2"));
    const before = saved();
    await stageAgents({ ...BUILTINS, ahmet: AHMET });
    await save.apply();
    const off = { ...BUILTINS, ahmet: AHMET, judge: { ...BUILTINS.judge, enabled: false } };
    await stageAgents(off, before);
    await save.answer();
    expect(buildFieldRowProps(ctx, ctx.entriesByKey[DEFINITIONS]).definitions).toEqual(off);
    await save.read();
    await save.apply();
    expect(save.patch.mock.calls[1].slice(0, 2)).toEqual([
      { [DEFINITIONS]: { ...SENT, ahmet: AHMET, judge: { role: "judge", enabled: false } } },
      { [DEFINITIONS]: "v2" },
    ]);
  });

  it("sends no built-in whole for an edit back to the map from before the save", async () => {
    const save = holding(store({ ...BUILTINS, ahmet: AHMET }, "v2"));
    const before = saved();
    await stageAgents({ ...BUILTINS, ahmet: AHMET });
    await save.apply();
    await stageAgents(BUILTINS, before);
    await save.answer();
    await save.read();
    expect(Object.keys(buildFieldRowProps(ctx, ctx.entriesByKey[DEFINITIONS]).definitions)).toEqual(["static", "judge"]);
    await save.apply();
    expect(save.patch.mock.calls[1][0]).toEqual({ [DEFINITIONS]: SENT });
  });

  it("shows it whole after a discard, and sends only the next setting changed", async () => {
    const save = holding(store({ ...BUILTINS, ahmet: AHMET }, "v2"));
    await stageAgents({ ...BUILTINS, ahmet: AHMET });
    await save.apply();
    await save.answer();
    await stageAgents({ ...saved(), judge: { ...BUILTINS.judge, enabled: false } });
    await act(async () => ctx.unstage(DEFINITIONS));
    expect(buildFieldRowProps(ctx, ctx.entriesByKey[DEFINITIONS]).definitions).toEqual({ ...BUILTINS, ahmet: AHMET });
    await save.read();
    await stage("core.n", 9);
    await save.apply();
    expect(save.patch.mock.calls[1][0]).toEqual({ "core.n": 9 });
  });
});

describe("another leaf that is not served as it was sent", () => {
  const typed = ["typed", "in", "test"].join("-");

  it("holds a server's typed token and environment as the mask", async () => {
    const save = holding();
    await stage(SERVERS, {
      local: { ...EMPTY_SERVER, command: "run", auth_token: typed, auth_token_source: "ui", env: { A: "1" } },
      gone: { ...EMPTY_SERVER, command: "run", auth_token: null, auth_token_source: "ui" },
    });
    await save.apply();
    await save.answer();
    expect(ctx.values[SERVERS].value).toMatchObject({
      local: { command: "run", auth_token: SECRET_MASK, auth_token_source: "ui", env: { A: SECRET_MASK } },
      gone: { auth_token: "", auth_token_source: "default" },
    });
  });

  it("does not send a token twice for an edit made while it was saved", async () => {
    const save = holding();
    const local = { ...EMPTY_SERVER, command: "run", auth_token: typed, auth_token_source: "default" };
    await stage(SERVERS, { local });
    await save.apply();
    await stage(SERVERS, { local: { ...local, command: "walk" } });
    await save.answer();
    await save.read();
    await save.apply();
    expect(save.patch.mock.calls[1][0]).toEqual({
      [SERVERS]: { local: { ...local, command: "walk", auth_token: SECRET_MASK, auth_token_source: "ui" } },
    });
  });

  it("does not send an environment value twice for an edit made while it was saved", async () => {
    const save = holding(() => {
      stored[SERVERS] = setting({ local: { ...local, env: { A: SECRET_MASK, B: SECRET_MASK } } }, { updated_at: "v2" });
    });
    const local = { ...EMPTY_SERVER, command: "run", auth_token: SECRET_MASK, auth_token_source: "ui" };
    const env = { A: typed, B: "1" };
    await stage(SERVERS, { local: { ...local, env } });
    await save.apply();
    await stage(SERVERS, { local: { ...local, command: "walk", env: { ...env, B: "2", C: "3" } } });
    await save.answer();
    expect(ctx.pending[SERVERS]).toEqual({
      local: { ...local, command: "walk", env: { A: SECRET_MASK, B: "2", C: "3" } },
    });
    await save.read();

    // Back at what was saved, the row is no change any more.
    const held = (ctx.pending[SERVERS] as Record<string, object>).local;
    await stage(SERVERS, { local: { ...held, command: "run", env: { A: SECRET_MASK, B: SECRET_MASK } } });
    expect(ctx.pending).toEqual({});
  });

  it("holds an arm's typed key as the mask", async () => {
    const save = holding();
    await stage(ARMS, { big: { model: "m", api_key: typed }, small: { model: "s", api_key: null } });
    await save.apply();
    await save.answer();
    expect(ctx.values[ARMS].value).toEqual({
      big: { model: "m", api_key: SECRET_MASK },
      small: { model: "s", api_key: null },
    });
  });

  it("holds a source's typed key as the mask, a cleared one as none and one not named as it was", async () => {
    const save = holding();
    await stage(SOURCES, { one: { label: "First" }, two: { label: "Two", api_key: typed } });
    await save.apply();
    await save.answer();
    expect(ctx.values[SOURCES].value).toEqual({
      one: { label: "First", api_key: SECRET_MASK },
      two: { label: "Two", api_key: SECRET_MASK },
    });
  });

  it("holds a first change as stored here, and a dropped override as its default", async () => {
    const save = holding();
    await stage(FACTS, { decompile: { effect: "read" } });
    await stage("core.n", null);
    await save.apply();
    await save.answer();
    expect(ctx.values[FACTS]).toMatchObject({ value: { decompile: { effect: "read" } }, source: "ui" });
    expect(ctx.values["core.n"]).toMatchObject({ value: 4, source: "default" });
  });
});

describe("the version of the next edit", () => {
  const typed = ["typed", "in", "test"].join("-");
  const LOCAL = { ...EMPTY_SERVER, command: "run", auth_token: SECRET_MASK, auth_token_source: "ui" };
  const NEW = { ...EMPTY_SERVER, command: "new" };
  type Map = Record<string, object>;
  const relabel = (name: string) => (held: Map) => ({ ...held, [name]: { ...held[name], label: "Again" } });

  /** Saves `sent`, which the API serves as `served`, with the read after it
   *  failing, and saves an edit of `name` then. `theirs` is what somebody else
   *  stored in between. The version sent, and the one stored by then. */
  async function twice(key: string, name: string, sent: Map, served: Map, theirs?: Map) {
    const save = holding(
      () => {
        stored[key] = setting(served, { updated_at: "v2" });
      },
      () => {
        if (theirs) stored[key] = setting(theirs, { updated_at: "v3" });
      },
    );
    await stage(key, sent);
    await save.apply();
    await save.answerUnread();
    await stage(key, relabel(name)(ctx.values[key].value as Map));
    await save.apply();
    const versions = save.patch.mock.calls[1][1] as Record<string, string>;
    return { sent: versions[key], stored: stored[key].updated_at };
  }

  const PATTERN = { pattern: "not found" };
  const GRANT = { trusts_served_declaration: true, trust_granted_for: "run" };
  it.each<[string, string, string, Map, Map]>([
    [
      "a typed token and environment value", SERVERS, "local",
      { local: { ...LOCAL, auth_token: typed, env: { A: typed } } },
      { local: { ...LOCAL, env: { A: SECRET_MASK } } },
    ],
    [
      "a credential among the arguments", SERVERS, "local",
      { local: { ...LOCAL, args: ["--token", typed] } }, { local: { ...LOCAL, args: ["--token", SECRET_MASK] } },
    ],
    ["a new server", SERVERS, "mine", { mine: NEW }, { mine: { ...NEW, roles: [], tool_facts: { "": "changes" } } }],
    [
      "a trusted server whose launch was edited", SERVERS, "local",
      { local: { ...LOCAL, ...GRANT, command: "walk" } },
      { local: { ...LOCAL, command: "walk", trusts_served_declaration: false } },
    ],
    [
      "an error pattern without its optional fields", SERVERS, "local",
      { local: { ...LOCAL, error_patterns: [PATTERN] } },
      { local: { ...LOCAL, error_patterns: [{ ...PATTERN, code: "tool_failed", applies_to: ["answer"] }] } },
    ],
    [
      "an agent switched to a role with a tab", DEFINITIONS, "ahmet",
      { ahmet: { ...AHMET, role: "static" } }, { ...BUILTINS, ahmet: { ...AHMET, role: "static", tab: "static" } },
    ],
    ["a source without a key", SOURCES, "new", { new: { label: "New" } }, { new: { label: "New", api_key: null } }],
    ["an arm's typed key", ARMS, "big", { big: { model: "m", api_key: typed } }, { big: { model: "m", api_key: SECRET_MASK } }],
  ])("is the one the save left, for %s", async (_what, key, name, sent, served) => {
    expect(await twice(key, name, sent, served)).toEqual({ sent: "v2", stored: "v2" });
  });

  const EFFECTS = { executes: "no" };
  it.each<[string, string, string, Map, Map]>([
    ["cleared what a server ships", SERVERS, "local", { local: { ...LOCAL, command: "walk" } }, { local: { ...LOCAL, command: "walk", roles: [] } }],
    [
      "said that a tool does not reach the network", SERVERS, "local",
      { local: { ...LOCAL, tool_facts: { strings: { effects: EFFECTS } } } },
      { local: { ...LOCAL, tool_facts: { strings: { effects: { ...EFFECTS, network: false } } } } },
    ],
    [
      "emptied a source's threshold", SOURCES, "one",
      { one: { label: "First", api_key: null } }, { one: { label: "First", api_key: null, malicious_when: [] } },
    ],
    [
      "turned off an arm's count of reasoning tokens", ARMS, "big",
      { big: { model: "n", api_key: null } }, { big: { model: "n", api_key: null, count_reasoning_tokens: false } },
    ],
    [
      "cleared an agent's tab", DEFINITIONS, "ahmet",
      { ahmet: { ...AHMET, role: "static" } }, { ...BUILTINS, ahmet: { ...AHMET, role: "static", tab: null } },
    ],
    [
      "replaced a typed credential", SERVERS, "local",
      { local: { ...LOCAL, auth_token: typed } }, { local: LOCAL },
    ],
  ])("is not the stored one when somebody else %s", async (_what, key, name, sent, theirs) => {
    // Sent over the version the save left, which the API refuses.
    expect(await twice(key, name, sent, sent, theirs)).toEqual({ sent: "v2", stored: "v3" });
  });

  it("stays the one the save left when the read brings somebody else's", async () => {
    const save = holding(
      () => {
        stored["core.n"] = setting(8, { updated_at: "v2" });
      },
      () => {
        stored["core.n"] = setting(5, { updated_at: "v3" });
      },
    );
    await stage("core.n", 8);
    await save.apply();
    await stage("core.n", 9);
    await save.answer();
    await save.read();
    await save.apply();
    expect(save.patch.mock.calls[1].slice(0, 2)).toEqual([{ "core.n": 9 }, { "core.n": "v2" }]);

    // One made over what was read is one over that.
    await save.answer();
    await save.read();
    await stage("core.n", 10);
    await save.apply();
    expect(save.patch.mock.calls[2][1]).toEqual({ "core.n": "v3" });
  });

  it.each([
    ["read", "v2"],
    ["not read", "v1"],
  ])("is the one the page has where the API names none, the values being %s", async (read, version) => {
    const save = holding(
      () => {
        stored["core.n"] = setting(8, { updated_at: "v2" });
      },
      undefined,
      true,
    );
    await stage("core.n", 8);
    await save.apply();
    if (read === "read") {
      await save.answer();
      await save.read();
    } else await save.answerUnread();
    await stage("core.n", 9);
    await save.apply();
    expect(save.patch.mock.calls[1][1]).toEqual({ "core.n": version });
  });
});

describe("a reset that could not be read back", () => {
  it.each<[string, () => Promise<unknown>]>([
    ["one setting", () => ctx.reset("core.n")],
    ["its group", () => ctx.resetGroup("agents")],
  ])("shows the default, and the next edit is over no stored value, for %s", async (_what, reset) => {
    vi.spyOn(api, "resetSetting").mockResolvedValue(undefined as never);
    vi.spyOn(api, "resetSettingsGroup").mockResolvedValue(undefined as never);
    vi.mocked(api.getSettingsValues).mockRejectedValueOnce(new Error("no answer"));
    await act(async () => void (await reset()));
    expect(ctx.values["core.n"]).toMatchObject({ value: 4, source: "default", updated_at: null });

    const save = holding();
    await stage("core.n", 9);
    await save.apply();
    expect(save.patch.mock.calls[0].slice(0, 2)).toEqual([{ "core.n": 9 }, { "core.n": null }]);
  });

  it("shows a stored secret as not set", async () => {
    vi.spyOn(api, "resetSetting").mockResolvedValue(undefined as never);
    vi.mocked(api.getSettingsValues).mockRejectedValueOnce(new Error("no answer"));
    await act(async () => void (await ctx.reset("core.key")));
    expect(ctx.values["core.key"]).toMatchObject({ value: null, is_set: false, hint: null, source: "default" });
  });
});

describe("an environment box half typed when the save is answered", () => {
  it("keeps its text", async () => {
    const Servers = () => {
      const now = useSettingsContext();
      useEffect(() => {
        ctx = now;
      }, [now]);
      return createElement(ServerMapEditor, {
        entry: now.entriesByKey[SERVERS], current: now.values[SERVERS], staged: now.pending[SERVERS],
        onChange: (next: unknown) => now.stage(SERVERS, next),
      } as never);
    };
    await act(async () => root.render(createElement(SettingsProvider, null, createElement(Servers))));
    const save = holding();
    const box = () => mount.querySelector<HTMLTextAreaElement>('textarea[aria-label="local env"]')!;
    const type = (text: string) =>
      act(async () => {
        Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(box(), text);
        box().dispatchEvent(new Event("input", { bubbles: true }));
      });
    await type('{"A": "1"}');
    await save.apply();
    await type('{"A": "1", "B"');
    await save.answer();
    expect(box().value).toBe('{"A": "1", "B"');
  });
});
