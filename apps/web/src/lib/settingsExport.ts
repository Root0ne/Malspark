/** What the toolbar says, and keeps on screen, about the keys an export left
 *  out under `unreadable` (`ExportResponse.unreadable`), or `""` for none. */
export function exportLeftOutNotice(unreadable: Record<string, string> | undefined): string {
  const keys = Object.keys(unreadable ?? {});
  if (keys.length === 0) return "";
  const lines = keys.map((key) => `${key} (${unreadable?.[key] ?? ""})`);
  return (
    `The export left out ${keys.length === 1 ? "1 stored value" : `${keys.length} stored values`} ` +
    `it could not write: ${lines.join("; ")}.`
  );
}

/** What the toolbar says about the secrets an export masked or left out
 *  (`ExportResponse.secrets_omitted`), or `""` for none. */
export function exportSecretsNotice(omitted: readonly string[]): string {
  if (omitted.length === 0) return "";
  const one = omitted.length === 1;
  return (
    `The file holds no secrets: ${one ? "1 stored secret is" : `${omitted.length} stored secrets are`} ` +
    `masked or left out in it (${omitted.join(", ")}), so another instance needs ${one ? "it" : "them"} entered by hand.`
  );
}

/** The `secrets_omitted` list of an export document's text, `[]` when it has none. */
export function exportSecrets(text: string): string[] {
  try {
    const held = (JSON.parse(text) as { secrets_omitted?: unknown })?.secrets_omitted;
    return Array.isArray(held) ? held.filter((key): key is string => typeof key === "string") : [];
  } catch {
    return [];
  }
}

/** The `unreadable` map of an export document's text, `{}` when it has none. */
export function exportUnreadable(text: string): Record<string, string> {
  try {
    const doc = JSON.parse(text) as { unreadable?: unknown };
    const held = doc?.unreadable;
    if (!held || typeof held !== "object" || Array.isArray(held)) return {};
    const out: Record<string, string> = {};
    for (const [key, reason] of Object.entries(held)) {
      out[key] = typeof reason === "string" ? reason : "";
    }
    return out;
  } catch {
    return {};
  }
}
