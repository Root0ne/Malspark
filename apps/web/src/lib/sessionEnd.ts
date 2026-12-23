/** Heard by `AuthProvider`: the API refused this tab's credential for good. */
export const SESSION_ENDED_EVENT = "malspark:session-ended";

/**
 * Drop the stored token after the API refused it and no renewal helped.
 *
 * `refused` is the token the request was sent with. A refusal that comes late
 * is no word about another token stored since, which another tab may have
 * signed in with, so that one stays and the session goes on with it.
 *
 * Removing it tells the other tabs (a `storage` event), never this one, so
 * the event is what takes the signed-in page off this tab's screen.
 */
export function endRefusedSession(refused: string | null): void {
  if (typeof window === "undefined") return;
  const stored = localStorage.getItem("access_token");
  if (stored !== null && stored !== refused) return;
  localStorage.removeItem("access_token");
  window.dispatchEvent?.(new Event(SESSION_ENDED_EVENT));
}
