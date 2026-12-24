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
 * open mapping. Nothing here says which version is stored: the answer to the
 * save does (`PatchResult.versions`).
 */

import {
  AGENT_DEFINITIONS_KEY,
  builtinAgentKeys,
  displayedDefinitions,
  type DefinitionMap,
  type StagedDefinitionMap,
} from "./agentStaging";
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
function servedValue(entry: CatalogEntry | undefined, sent: unknown, held: unknown): unknown {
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
 *  before the save, which the answer to the save replaces. */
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

/** `held` once its stored row was deleted, as the API serves a key without one. */
export function resetSetting(entry: CatalogEntry | undefined, held: SettingValue): SettingValue {
  return {
    ...savedSetting(entry, null, held),
    ...(entry?.secret ? { value: null, is_set: false, hint: null } : {}),
    updated_at: null,
    updated_by: null,
    unreadable: null,
  };
}
