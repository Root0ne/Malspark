// @vitest-environment jsdom
/**
 * The navigation ends with a link to the source code and the licence, which
 * whoever uses the console over a network can follow.
 */

import { act, createElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({ usePathname: () => "/dashboard" }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { role: "analyst" } }) }));

import Sidebar from "../Sidebar";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let mount: HTMLDivElement;
let root: Root;

beforeEach(() => {
  mount = document.createElement("div");
  document.body.append(mount);
  root = createRoot(mount);
  act(() => root.render(createElement(Sidebar)));
});

afterEach(() => {
  act(() => root.unmount());
  mount.remove();
});

it("links the source code, named while the rail is collapsed too", () => {
  const link = mount.querySelector<HTMLAnchorElement>('a[aria-label="Source code and licence"]');
  expect(link?.href).toBe("https://github.com/Root0ne/Malspark");
  expect(link?.target).toBe("_blank");
  expect(link?.rel).toContain("noopener");
  expect(mount.querySelector("nav")?.contains(link)).toBe(false);
});
