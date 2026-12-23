// @vitest-environment jsdom
/**
 * One session, however many tabs hold it.
 *
 * The access token is shared through localStorage, so what one tab does to it
 * is what every tab's page has to agree with: a sign-out ends the others too,
 * and another account's token loads the page again. Both are full loads, so
 * nothing the last account read or typed is still in memory after them.
 */

import { act, createElement, useEffect } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const push = vi.fn();
const router = { push };
vi.mock("next/navigation", () => ({ useRouter: () => router }));

import { api } from "@/lib/api";
import { AuthProvider, useAuth } from "@/lib/auth";
import { ApiError } from "@/lib/errors";
import { guardLeaving } from "@/lib/leaveGuard";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

/** A token as the API mints one, built here so no literal looks like one. */
function minted(sub: string, iat = Math.floor(Date.now() / 1000), life = 1800): string {
  const part = (value: unknown) => btoa(JSON.stringify(value)).replace(/=+$/, "");
  return [part({ alg: "none" }), part({ sub, iat, exp: iat + life }), "x"].join(".");
}

const person = (id: string) => ({ id, email: `${id}@example.com`, full_name: id, role: "analyst" });

let mount: HTMLDivElement;
let root: Root;
let leave: () => void = () => {};
/** The document loads asked for: an address, or "reload". */
const loads = vi.fn();

function Page() {
  const { user, logout } = useAuth();
  useEffect(() => {
    leave = logout;
  }, [logout]);
  return createElement("p", null, user ? `signed in as ${user.email}` : "nobody");
}

const draw = () => act(async () => root.render(createElement(AuthProvider, null, createElement(Page))));

/** What another tab's write looks like here. */
const elsewhere = (value: string | null) =>
  act(async () => {
    const oldValue = localStorage.getItem("access_token");
    if (value === null) localStorage.removeItem("access_token");
    else localStorage.setItem("access_token", value);
    window.dispatchEvent(new StorageEvent("storage", { key: "access_token", oldValue, newValue: value }));
  });

beforeEach(async () => {
  push.mockReset();
  loads.mockReset();
  // jsdom loads no document, so where the page was sent is noted instead.
  const at = new URL("http://localhost:3000/");
  vi.stubGlobal("location", {
    origin: at.origin,
    pathname: at.pathname,
    search: at.search,
    get href() {
      return at.href;
    },
    set href(to: string) {
      loads(to);
    },
    reload: () => loads("reload"),
  });
  localStorage.setItem("access_token", minted("ann"));
  vi.spyOn(api, "getMe").mockResolvedValue(person("ann"));
  mount = document.createElement("div");
  document.body.append(mount);
  root = createRoot(mount);
  await draw();
});

afterEach(() => {
  act(() => root.unmount());
  mount.remove();
  localStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("a session that changes in another tab", () => {
  it("ends here when it is signed out there", async () => {
    expect(mount.textContent).toBe("signed in as ann@example.com");
    await elsewhere(null);
    expect(mount.textContent).not.toContain("ann@example.com");
    expect(loads.mock.calls).toEqual([["/login"]]);
    expect(push).not.toHaveBeenCalled();
  });

  it("goes on when the other tab only renewed it", async () => {
    await elsewhere(minted("ann", Math.floor(Date.now() / 1000) + 5));
    expect(mount.textContent).toBe("signed in as ann@example.com");
    expect(api.getMe).toHaveBeenCalledTimes(1);
  });

  it("loads the page again for the account that signed in there", async () => {
    await elsewhere(minted("bob"));
    expect(mount.textContent).not.toContain("ann@example.com");
    expect(loads.mock.calls).toEqual([["reload"]]);
    expect(push).not.toHaveBeenCalled();
  });

  it.each([
    ["another account", () => minted("bob")],
    ["nobody", () => null],
  ])("asks nothing about the last account's edits when it goes to %s", async (_who, next) => {
    const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
    const letGo = guardLeaving(() => "Leave and lose them?");
    let held: boolean | null = null;
    loads.mockImplementation(() => {
      const unload = new Event("beforeunload", { cancelable: true });
      window.dispatchEvent(unload);
      held = unload.defaultPrevented;
    });
    await elsewhere(next());
    letGo();
    expect(held).toBe(false);
    expect(ask).not.toHaveBeenCalled();
  });
});

describe("a page that Back restores as it was left", () => {
  const shown = (persisted: boolean) =>
    act(async () => void window.dispatchEvent(Object.assign(new Event("pageshow"), { persisted })));

  it("is loaded again, and no other page is", async () => {
    await shown(true);
    expect(loads).not.toHaveBeenCalled();
    await elsewhere(null);
    await shown(false);
    expect(loads.mock.calls).toEqual([["/login"]]);
    await shown(true);
    expect(loads.mock.calls).toEqual([["/login"], ["reload"]]);
  });
});

describe("a session that changes while it is still being checked", () => {
  /** A tab whose `/me`, asked as Ann, has not answered yet. */
  async function checking(refused = false) {
    act(() => root.unmount());
    root = createRoot(mount);
    let answer!: () => void;
    vi.mocked(api.getMe).mockReturnValue(
      new Promise((resolve, reject) => {
        answer = () => (refused ? reject(new ApiError("Unauthorized", 401)) : resolve(person("ann")));
      }),
    );
    await draw();
    return () => act(async () => answer());
  }

  it.each([
    ["the other tab's token was heard of", elsewhere],
    ["it was not", async (token: string) => localStorage.setItem("access_token", token)],
  ])("leaves another account's token alone when the last one's is refused, whether %s", async (_when, store) => {
    const answer = await checking(true);
    const bob = minted("bob");
    await store(bob);
    await answer();
    expect(localStorage.getItem("access_token")).toBe(bob);
    expect(loads.mock.calls).toEqual([["reload"]]);
    expect(push).not.toHaveBeenCalled();
  });

  it("never draws the account that left", async () => {
    const answer = await checking();
    await elsewhere(minted("bob"));
    await answer();
    expect(mount.textContent).not.toContain("ann@example.com");
    expect(loads.mock.calls).toEqual([["reload"]]);
    expect(push).not.toHaveBeenCalled();
  });

  it("compares the answer with the token stored when it arrives", async () => {
    const answer = await checking();
    localStorage.setItem("access_token", minted("bob"));
    await answer();
    expect(mount.textContent).not.toContain("ann@example.com");
    expect(loads.mock.calls).toEqual([["reload"]]);
  });

  it("does not sign in a tab whose session was signed out meanwhile", async () => {
    const answer = await checking();
    await elsewhere(null);
    await answer();
    expect(mount.textContent).toBe("nobody");
    expect(push).toHaveBeenCalledWith("/login");
  });
});

describe("a session the API no longer takes", () => {
  it("ends on the request that found out", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("{}", { status: 401 }));
    await act(async () => {
      await api.getDashboardStats().catch(() => undefined);
    });
    expect(mount.textContent).not.toContain("ann@example.com");
    expect(loads.mock.calls).toEqual([["/login"]]);
    expect(localStorage.getItem("access_token")).toBeNull();
  });

  it("does not end another account's over a refusal that comes late", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("{}", { status: 401 }));
    const bob = minted("bob");
    vi.spyOn(api, "renewSession").mockImplementation(async () => {
      // Signed in elsewhere while the renewal of the refused token ran.
      localStorage.setItem("access_token", bob);
      return { kind: "rejected" };
    });
    await act(async () => {
      await api.getDashboardStats().catch(() => undefined);
    });
    expect(localStorage.getItem("access_token")).toBe(bob);
    expect(loads).not.toHaveBeenCalled();
  });

  it("ends when the renewed token is refused too", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("{}", { status: 401 }));
    vi.spyOn(api, "renewSession").mockImplementation(async () => {
      const token = minted("ann", Math.floor(Date.now() / 1000) + 5);
      localStorage.setItem("access_token", token);
      return { kind: "renewed", token };
    });
    await act(async () => {
      await api.getDashboardStats().catch(() => undefined);
    });
    expect(localStorage.getItem("access_token")).toBeNull();
    expect(loads.mock.calls).toEqual([["/login"]]);
  });

  it("says a deactivated account is that, not a lost connection", async () => {
    act(() => root.unmount());
    root = createRoot(mount);
    vi.mocked(api.getMe).mockRejectedValue(new ApiError("User account is deactivated", 403));
    await draw();
    expect(mount.textContent).toContain("User account is deactivated");
    expect(mount.textContent).not.toContain("did not respond");
  });
});

describe("signing out", () => {
  it("takes the token away at once, however long the server takes", async () => {
    vi.spyOn(api, "logout").mockReturnValue(new Promise(() => {}));
    await act(async () => leave());
    expect(localStorage.getItem("access_token")).toBeNull();
    expect(mount.textContent).toContain("Signing out");
  });
});
