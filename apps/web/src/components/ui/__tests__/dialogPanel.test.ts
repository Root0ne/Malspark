// @vitest-environment jsdom
/**
 * DialogPanel: a modal that fits the window.
 *
 * The panel is capped at the dynamic viewport height, its body is the only
 * region that scrolls, and the action row is a sibling of that body rather
 * than inside it. While it is open the page behind it is out of reach, and
 * closing it puts the focus back.
 */

import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import DialogPanel from "@/components/ui/DialogPanel";

function render(withFooter: boolean): Document {
  const out = renderToStaticMarkup(
    createElement(
      DialogPanel,
      {
        titleId: "t",
        title: "Analyze a.exe",
        onClose: () => {},
        footer: withFooter ? createElement("button", null, "Start analysis") : undefined,
      },
      createElement("p", null, "body text"),
    ),
  );
  return new DOMParser().parseFromString(out, "text/html");
}

describe("DialogPanel", () => {
  it("caps the panel at the viewport height as a flex column", () => {
    const panel = render(true).querySelector<HTMLElement>("[data-dialog-panel]")!;
    expect(panel.getAttribute("role")).toBe("dialog");
    expect(panel.className).toContain("max-h-[calc(100dvh-2rem)]");
    expect(panel.className).toContain("flex-col");
  });

  it("scrolls only the body, which may shrink below its content", () => {
    const body = render(true).querySelector<HTMLElement>("[data-dialog-body]")!;
    expect(body.className).toContain("overflow-y-auto");
    expect(body.className).toContain("min-h-0");
    expect(body.textContent).toBe("body text");
  });

  it("keeps the action row outside the scrolling body", () => {
    const doc = render(true);
    const body = doc.querySelector("[data-dialog-body]")!;
    const footer = doc.querySelector("[data-dialog-footer]")!;
    expect(body.contains(footer)).toBe(false);
    expect(footer.parentElement).toBe(body.parentElement);
    expect(footer.className).toContain("shrink-0");
    expect(footer.textContent).toBe("Start analysis");
  });

  it("draws no action row without a footer", () => {
    expect(render(false).querySelector("[data-dialog-footer]")).toBeNull();
  });
});

describe("DialogPanel and the focus", () => {
  it("takes it, holds it, and gives it back to what opened it", async () => {
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    const page = document.createElement("main");
    page.innerHTML = '<button id="opener">Open</button>';
    const mount = document.createElement("div");
    document.body.append(page, mount);
    const opener = page.querySelector<HTMLElement>("#opener")!;
    opener.focus();
    const root = createRoot(mount);
    let closed = 0;
    await act(async () =>
      root.render(
        createElement(DialogPanel, {
          titleId: "t",
          title: "Cancel analysis",
          onClose: () => {
            closed += 1;
          },
          footer: createElement("button", { id: "last" }, "Confirm"),
        }),
      ),
    );
    const panel = mount.querySelector<HTMLElement>('[role="dialog"]')!;
    expect(panel.contains(document.activeElement)).toBe(true);
    expect(page.hasAttribute("inert")).toBe(true);

    const press = (key: string) =>
      document.activeElement!.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
    panel.querySelector<HTMLElement>("#last")!.focus();
    press("Tab");
    expect(document.activeElement).toBe(panel.querySelector('[aria-label="Close"]'));
    press("Escape");
    expect(closed).toBe(1);

    await act(async () => root.unmount());
    expect(page.hasAttribute("inert")).toBe(false);
    expect(document.activeElement).toBe(opener);
    page.remove();
    mount.remove();
  });

  it("answers the keyboard from the panel on top alone", async () => {
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    const mount = document.createElement("div");
    document.body.append(mount);
    const root = createRoot(mount);
    const closed: string[] = [];
    const panel = (name: string) =>
      createElement(
        DialogPanel,
        {
          key: name,
          titleId: name,
          title: name,
          onClose: () => {
            closed.push(name);
          },
        },
        createElement("button", { id: `${name}-middle` }, "Middle"),
        createElement("button", null, "Last"),
      );
    const draw = (...names: string[]) => act(async () => root.render(createElement("div", null, names.map(panel))));
    const press = (key: string) =>
      document.activeElement!.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
    await draw("lower");
    await draw("lower", "upper");

    // Between two controls the browser moves the focus, and neither panel may.
    const middle = mount.querySelector<HTMLElement>("#upper-middle")!;
    middle.focus();
    expect(press("Tab")).toBe(true);
    expect(document.activeElement).toBe(middle);
    press("Escape");
    expect(closed).toEqual(["upper"]);

    await draw("lower");
    press("Escape");
    expect(closed).toEqual(["upper", "lower"]);
    await act(async () => root.unmount());
    mount.remove();
  });
});
