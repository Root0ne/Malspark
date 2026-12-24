/** What a JSON box's text reads as: the value, or what is wrong with it. */
export function readJsonBox(text: string): { value: unknown } | { error: string } {
  try {
    return { value: JSON.parse(text) };
  } catch (err) {
    return { error: err instanceof Error ? err.message : "not JSON" };
  }
}

/** What an environment box's text reads as: a map of names to strings, empty
 *  for an empty box, or what is wrong with it. */
export function readEnvBox(text: string): { value: Record<string, string> } | { error: string } {
  if (text.trim() === "") return { value: {} };
  const read = readJsonBox(text);
  if ("error" in read) return read;
  const { value } = read;
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return { error: "expected an object of name to value" };
  }
  if (Object.values(value).some((held) => typeof held !== "string")) {
    return { error: "every value must be a string" };
  }
  return { value: value as Record<string, string> };
}

/** The line that holds Apply while a box's text is not a value, naming the box. */
export function unreadBoxNote(title: string, error: string): string {
  return `${title}: invalid JSON (${error})`;
}

/**
 * Whether a typed secret may be staged. An empty box is not a value: staging
 * it would queue an empty secret as "new value staged" and send it on Apply.
 * Removing a secret is the separate Clear action.
 */
export function canStageSecret(draft: string): boolean {
  return draft !== "";
}
