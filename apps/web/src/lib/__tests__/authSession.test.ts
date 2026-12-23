// @vitest-environment jsdom
/**
 * One session, however many tabs hold it.
 *
 * The access token is shared through localStorage, so what one tab does to it
 * is what every tab's page has to agree with: a sign-out ends the others too,
 * and a token of another account replaces who the page says is signed in.
 */

import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const push = vi.fn();
const router = { push };
vi.mock("next/navigation", () => ({ useRouter: () => router }));

import { api } from "@/lib/api";
import { AuthProvider, useAuth } from "@/lib/auth";
import { ApiError } from "@/lib/errors";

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

function Page() {
  const { user, logout } = useAuth();
  leave = logout;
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
  // jsdom has no navigation; it says so on the console and goes on.
  vi.spyOn(console, "error").mockImplementation(() => {});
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
  vi.restoreAllMocks();
});

describe("a session that changes in another tab", () => {
  it("ends here when it is signed out there", async () => {
    expect(mount.textContent).toBe("signed in as ann@example.com");
    await elsewhere(null);
    expect(mount.textContent).not.toContain("ann@example.com");
    expect(push).toHaveBeenCalledWith("/login");
  });

  it("goes on when the other tab only renewed it", async () => {
    await elsewhere(minted("ann", Math.floor(Date.now() / 1000) + 5));
    expect(mount.textContent).toBe("signed in as ann@example.com");
    expect(api.getMe).toHaveBeenCalledTimes(1);
  });

  it("shows the account that signed in there, never the one before it", async () => {
    vi.mocked(api.getMe).mockResolvedValue(person("bob"));
    await elsewhere(minted("bob"));
    expect(mount.textContent).toBe("signed in as bob@example.com");
  });
});

describe("a session the API no longer takes", () => {
  it("ends on the request that found out", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("{}", { status: 401 }));
    await act(async () => {
      await api.getDashboardStats().catch(() => undefined);
    });
    expect(mount.textContent).not.toContain("ann@example.com");
    expect(push).toHaveBeenCalledWith("/login");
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
