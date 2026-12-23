/** Heard by `AuthProvider`: the API refused this tab's credential for good. */
export const SESSION_ENDED_EVENT = "malspark:session-ended";

/**
 * Drop the stored token after the API refused it and no renewal helped.
 *
 * Removing it tells the other tabs (a `storage` event), never this one, so
 * the event is what takes the signed-in page off this tab's screen.
 */
export function endRefusedSession(): void {
  if (typeof window === "undefined") return;
  localStorage.removeItem("access_token");
  window.dispatchEvent?.(new Event(SESSION_ENDED_EVENT));
}
