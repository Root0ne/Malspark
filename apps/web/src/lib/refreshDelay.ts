/** What the claims of an access token say about its account and its life. */
export interface TokenClaims {
  sub: string | null;
  /** Milliseconds since the epoch, by the server's clock. */
  exp: number | null;
  iat: number | null;
}

export function readClaims(token: string): TokenClaims {
  try {
    const payload = token.split(".")[1];
    // JWT payloads are base64*url*: `-` and `_` instead of `+` and `/`, and no
    // padding. `atob` takes standard base64, and WebKit's is stricter than V8's
    // about both, so the raw segment is translated first.
    const base64 = payload.replace(/-/g, "+").replace(/_/g, "/");
    const claims = JSON.parse(atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, "=")));
    const at = (value: unknown) => (typeof value === "number" ? value * 1000 : null);
    return { sub: typeof claims.sub === "string" ? claims.sub : null, exp: at(claims.exp), iat: at(claims.iat) };
  } catch {
    return { sub: null, exp: null, iat: null };
  }
}

/** How long before a token expires it is refreshed. */
const MARGIN_MS = 60_000;
/** The soonest a refresh is made: also the pace of retrying one. */
const FLOOR_MS = 5_000;
const DEFAULT_LIFE_MS = 14 * 60_000;
/** The longest wait a browser timer can hold. */
const LONGEST_MS = 2 ** 31 - 1;

/**
 * How long to wait before refreshing `token`.
 *
 * `fresh` says the token was minted just now, so its whole life is ahead of
 * it whatever this clock says: read off the clock, one that runs ahead of the
 * server finds every new token expired and refreshes at the floor for good.
 * A stored token of unknown age is measured by the clock, never past its
 * life. A life too short for the margin is refreshed halfway.
 */
export function refreshDelay(token: string, now: number, fresh: boolean): number {
  const { exp, iat } = readClaims(token);
  const life = exp !== null && iat !== null && exp > iat ? exp - iat : null;
  const margin = life === null ? MARGIN_MS : Math.min(MARGIN_MS, life / 2);
  const byClock = exp === null ? DEFAULT_LIFE_MS : exp - now;
  const left = life === null ? byClock : fresh ? life : Math.min(byClock, life);
  return Math.min(LONGEST_MS, Math.max(FLOOR_MS, left - margin));
}
