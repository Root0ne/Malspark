/**
 * What the page holds for a leaf between a save and the read after it.
 *
 * A leaf is not always sent as it is stored and served: a built-in agent goes
 * out as its role and its switch, `null` drops an override, and a credential
 * typed into a map comes back as the mask. The editors draw and compare the
 * served form, so what was sent is put into it before it stands for the
 * stored value.
 *
 * Held as typed until the read, which brings them masked: a credential in a
 * server's `args`, a URL's user info and query values, and the values of an
 * open mapping. A save of one that could not be read back is not known again
 * by `isSavedRead`, so the next edit of that setting is refused as a conflict.
 */

import {
  AGENT_DEFINITIONS_KEY,
  builtinAgentKeys,
  displayedDefinitions,
  type DefinitionMap,
  type StagedDefinitionMap,
} from "./agentStaging";
import { deepEqual } from "./deepEqual";
import { SECRET_MASK } from "./recordRows";
import type { CatalogEntry, SettingValue } from "@/types/settings";

type Fields = Record<string, unknown>;

/** The maps whose entries each hold a credential, and the field it is in. */
const ENTRY_CREDENTIAL: Readonly<Record<string, string>> = {
  "core.mcp.servers": "auth_token",
  "api.enrichment_sources": "api_key",
  "core.llm.frontier.arms": "api_key",
};

const isFields = (value: unknown): value is Fields =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** The value a save of `sent` over `held` leaves stored, with what was typed
 *  still in it: a dropped override is its default, a built-in agent whole. */
function savedValue(entry: CatalogEntry | undefined, sent: unknown, held: unknown): unknown {
  if (sent === null) return entry?.default ?? null;
  if (entry?.key !== AGENT_DEFINITIONS_KEY || !isFields(sent)) return sent;
  return displayedDefinitions(
    sent as StagedDefinitionMap,
    (held ?? entry.default ?? {}) as DefinitionMap,
    builtinAgentKeys(entry.builtin_agent_keys),
  );
}

/** One entry of a credential map with its credential as it is served: the
 *  mask for one that was typed, none for one that was cleared. */
function maskedCredential(sent: Fields, held: unknown, field: string): Fields {
  const server = field === "auth_token";
  const out = { ...sent };
  if (!(field in sent)) {
    // An entry that does not mention its credential leaves the stored one.
    for (const name of server ? [field, "auth_token_source"] : [field]) {
      if (isFields(held) && name in held) out[name] = held[name];
    }
  } else if (sent[field] !== SECRET_MASK) {
    const typed = Boolean(sent[field]);
    out[field] = typed ? SECRET_MASK : server ? "" : null;
    if (server) out.auth_token_source = typed ? "ui" : "default";
  }
  return out;
}

/** `entry` with each `env` value `stored` holds as the mask, which is how
 *  every one of them is served. */
function maskedEnv(entry: Fields, stored: (name: string, value: unknown) => boolean): Fields {
  if (!isFields(entry.env)) return entry;
  return {
    ...entry,
    env: Object.fromEntries(
      Object.entries(entry.env).map(([name, value]) => [name, stored(name, value) ? SECRET_MASK : value]),
    ),
  };
}

/** An edit made while `sent` was being saved, over what that save stored: a
 *  credential or an `env` value the save carried is stored now and is not
 *  sent a second time. One typed differently since stays as typed. */
export function editOverSaved(key: string, edit: unknown, sent: unknown): unknown {
  const field = ENTRY_CREDENTIAL[key];
  if (!field || !isFields(edit) || !isFields(sent)) return edit;
  return Object.fromEntries(
    Object.entries(edit).map(([name, one]) => {
      const saved = sent[name];
      if (!isFields(one) || !isFields(saved)) return [name, one];
      const carried = field in one && field in saved && one[field] === saved[field];
      const env = isFields(saved.env) ? saved.env : {};
      return [
        name,
        maskedEnv(
          carried ? maskedCredential(one, saved, field) : one,
          (variable, value) => variable in env && value === env[variable],
        ),
      ];
    }),
  );
}

/** The value of a leaf once `sent` was saved over `held`, as the API will serve it. */
export function servedValue(entry: CatalogEntry | undefined, sent: unknown, held: unknown): unknown {
  const value = savedValue(entry, sent, held);
  const field = entry && ENTRY_CREDENTIAL[entry.key];
  if (!field || sent === null || !isFields(value)) return value;
  const before = isFields(held) ? held : {};
  return Object.fromEntries(
    Object.entries(value).map(([name, one]) => [
      name,
      isFields(one) ? maskedEnv(maskedCredential(one, before[name], field), () => true) : one,
    ]),
  );
}

/** `held` once `sent` was saved over it. Its version is still the one from
 *  before the save: only a read brings the new one. */
export function savedSetting(
  entry: CatalogEntry | undefined,
  sent: unknown,
  held: SettingValue,
): SettingValue {
  return {
    ...held,
    value: servedValue(entry, sent, held.value),
    source: sent === null ? "default" : "ui",
  };
}

/** What a field that is left out says, where that is not empty, `null` or
 *  false. The mark (`""`) is of a server's tool declarations. */
const LEFT_OUT: Readonly<Fields> = {
  enabled: true,
  attck_techniques: true,
  auth_token_source: "default",
  "": "changes",
};

/** Fields keyed by a name somebody chose: each name says something, a `null`
 *  one too. */
const BY_NAME: ReadonlySet<string> = new Set(["env", "tool_facts", "chunk_boundary"]);

/** Whether a field says no more than leaving it out would. */
function saysNothing(name: string, value: unknown): boolean {
  if (name in LEFT_OUT) return value === LEFT_OUT[name];
  if (value === null || value === undefined || value === false || value === "") return true;
  if (Array.isArray(value)) return value.length === 0;
  if (!isFields(value)) return false;
  // The only block that is served whole when nothing is said in it.
  if (name === "sample_open") return Object.entries(value).every(([k, v]) => saysNothing(k, v));
  return Object.entries(value).every(([k, v]) => k === "" && saysNothing(k, v));
}

/** Whether two records say the same: every field on both sides is equal, and
 *  one that only one side names says nothing. */
function sameRecord(a: Fields, b: Fields, byName = false): boolean {
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].every((name) => {
    if (!(name in a) || !(name in b)) {
      return (!byName || name === "") && saysNothing(name, name in a ? a[name] : b[name]);
    }
    return sameField(name, a[name], b[name]);
  });
}

function sameField(name: string, sent: unknown, read: unknown): boolean {
  // An operator's tick is sent as "" and served as the launch it holds for.
  if (name === "trust_granted_for" && sent === "" && typeof read === "string") return true;
  if (Array.isArray(sent) && Array.isArray(read)) {
    return (
      sent.length === read.length && sent.every((one, i) => sameField("", one, read[i]))
    );
  }
  if (isFields(sent) && isFields(read)) return sameRecord(sent, read, BY_NAME.has(name));
  return deepEqual(sent, read);
}

/**
 * Whether `read` is what a save left stored, rather than somebody else's
 * change since. `saved` is the save in the form it is served in
 * (`servedValue`).
 *
 * The API serves a map's entry with the fields the console did not name, so
 * the entries of a map are compared field by field. A credential is the mask
 * on both sides: one that was replaced since reads the same, and an edit that
 * sends the mask keeps it.
 */
export function isSavedRead(key: string, saved: unknown, read: unknown): boolean {
  const map = key === AGENT_DEFINITIONS_KEY || key in ENTRY_CREDENTIAL;
  if (!map || !isFields(saved) || !isFields(read)) return deepEqual(saved, read);
  const names = Object.keys(saved);
  return (
    names.length === Object.keys(read).length &&
    names.every((name) => name in read && sameField("", saved[name], read[name]))
  );
}
