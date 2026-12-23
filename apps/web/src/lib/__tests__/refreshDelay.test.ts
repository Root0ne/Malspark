/** When an access token is refreshed, whatever this machine's clock says. */

import { describe, expect, it } from "vitest";

import { refreshDelay } from "@/lib/refreshDelay";

/** A token as the API mints one, built here so no literal looks like one. */
function minted(sub: string, iat = Math.floor(Date.now() / 1000), life = 1800): string {
  const part = (value: unknown) => btoa(JSON.stringify(value)).replace(/=+$/, "");
  return [part({ alg: "none" }), part({ sub, iat, exp: iat + life }), "x"].join(".");
}

describe("when a token is refreshed", () => {
  const NOW = 1_800_000_000_000;
  const token = (life: number, skewMs = 0) => minted("ann", (NOW - skewMs) / 1000, life);

  it("is a minute before it expires", () => {
    expect(refreshDelay(token(1800), NOW, true)).toBe(1_740_000);
  });
  it("is measured from the token's own life when the clock runs ahead", () => {
    expect(refreshDelay(token(1800, 1_800_000), NOW, true)).toBe(1_740_000);
  });
  it("is halfway through a life of a minute", () => {
    expect(refreshDelay(token(60), NOW, true)).toBe(30_000);
  });
  it("is soon for a stored token that has run out", () => {
    expect(refreshDelay(token(1800, 1_800_000), NOW, false)).toBe(5_000);
  });
  it("has a default for a token that does not say", () => {
    expect(refreshDelay("opaque", NOW, true)).toBe(13 * 60_000);
  });
});
