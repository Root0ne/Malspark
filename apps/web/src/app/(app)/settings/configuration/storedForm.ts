/**
 * What the page holds for a leaf between a save and the read after it.
 *
 * A leaf is not always sent as it is stored and served: a built-in agent goes
 * out as its role and its switch, `null` drops an override, and a credential
 * typed into a map comes back as the mask. The editors draw and compare the
 * served form, so what was sent is put into it before it stands for the
 * stored value.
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
export function savedValue(entry: CatalogEntry | undefined, sent: unknown, held: unknown): unknown {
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

/** The same with a server's `env` values, which are all served as the mask. */
function maskedEntry(sent: Fields, held: unknown, field: string): Fields {
  const out = maskedCredential(sent, held, field);
  if (!isFields(out.env)) return out;
  return {
    ...out,
    env: Object.fromEntries(Object.keys(out.env).map((name) => [name, SECRET_MASK])),
  };
}

/** An edit made while `sent` was being saved, over what that save stored: a
 *  credential the save carried is stored now and is not sent a second time. */
export function editOverSaved(key: string, edit: unknown, sent: unknown): unknown {
  const field = ENTRY_CREDENTIAL[key];
  if (!field || !isFields(edit) || !isFields(sent)) return edit;
  return Object.fromEntries(
    Object.entries(edit).map(([name, one]) => {
      const saved = sent[name];
      const carried =
        isFields(one) && isFields(saved) && field in one && field in saved && one[field] === saved[field];
      return [name, carried ? maskedCredential(one, saved, field) : one];
    }),
  );
}

/** `held` once `sent` was saved over it, as the API will serve it. Its version
 *  is still the one from before the save: only a read brings the new one. */
export function savedSetting(
  entry: CatalogEntry | undefined,
  sent: unknown,
  held: SettingValue,
): SettingValue {
  let value = savedValue(entry, sent, held.value);
  const field = entry && ENTRY_CREDENTIAL[entry.key];
  if (field && sent !== null && isFields(value)) {
    const before = isFields(held.value) ? held.value : {};
    value = Object.fromEntries(
      Object.entries(value).map(([name, one]) => [
        name,
        isFields(one) ? maskedEntry(one, before[name], field) : one,
      ]),
    );
  }
  return { ...held, value, source: sent === null ? "default" : "ui" };
}
