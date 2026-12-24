"use client";

import { useEffect, useRef, type RefObject } from "react";

/**
 * How a modal panel holds the focus while it is open, one behaviour for the
 * detail drawer and the dialogs: focus moves in on opening, Tab stays inside,
 * Escape closes, everything else on the page is `inert`, and closing puts
 * focus back on the control that opened it.
 */

const FOCUSABLE =
  'a[href], button:not([disabled]), textarea, input, select, [tabindex]:not([tabindex="-1"])';

/**
 * Makes every element outside `keep` inert: the siblings of `keep` and of
 * each of its ancestors up to <body>. Returns the undo, which restores only
 * what this call changed.
 */
export function inertOutside(keep: Element): () => void {
  const changed: Element[] = [];
  for (let node: Element | null = keep; node && node !== document.body; node = node.parentElement) {
    const parent: Element | null = node.parentElement;
    if (!parent) break;
    for (const sibling of Array.from(parent.children)) {
      if (sibling === node || sibling.hasAttribute("inert") || sibling.tagName === "SCRIPT") continue;
      sibling.setAttribute("inert", "");
      changed.push(sibling);
    }
  }
  return () => changed.forEach((el) => el.removeAttribute("inert"));
}

/** Where Tab goes from `active` inside `panel`, or null to let the browser move it. */
export function trappedFocus(panel: Element, active: Element | null, backwards: boolean): HTMLElement | null {
  const focusable = Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE));
  if (focusable.length === 0) return null;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (backwards && (active === first || !panel.contains(active))) return last;
  if (!backwards && (active === last || !panel.contains(active))) return first;
  return null;
}

/** The panels open now, the last on top. Only that one hears the keyboard:
 *  Escape closes one panel, and Tab stays where the reader is. */
const openPanels: object[] = [];

/**
 * Runs that behaviour while `open`. `root` is the element that stays live
 * (the backdrop with the panel in it), `panel` the one Tab stays inside.
 */
export function useModalFocus({
  open,
  root,
  panel,
  initial,
  onClose,
  returnFocusTo,
}: {
  open: boolean;
  root: RefObject<HTMLElement | null>;
  panel: RefObject<HTMLElement | null>;
  /** The control focus lands on; the panel's first one when it can take none. */
  initial?: RefObject<HTMLElement | null>;
  onClose: () => void;
  /** The control that opened the panel (the click's `currentTarget`); focus
   *  goes back to it on close. Without one, whatever had focus at opening. */
  returnFocusTo?: HTMLElement | null;
}): void {
  /* Read through refs so a parent that passes new values each render does
   * not re-run the effect, which would move focus back to the first control
   * and forget which control opened the panel. */
  const closeHandler = useRef(onClose);
  const returnTarget = useRef(returnFocusTo);
  const first = useRef(initial);
  useEffect(() => {
    closeHandler.current = onClose;
    returnTarget.current = returnFocusTo;
    first.current = initial;
  }, [onClose, returnFocusTo, initial]);

  useEffect(() => {
    if (!open) return;
    const opener = returnTarget.current ?? document.activeElement;
    const restoreInert = root.current ? inertOutside(root.current) : () => {};
    first.current?.current?.focus();
    if (panel.current && !panel.current.contains(document.activeElement)) {
      trappedFocus(panel.current, document.activeElement, false)?.focus();
    }
    const me = {};
    openPanels.push(me);
    const onKey = (e: KeyboardEvent) => {
      if (openPanels[openPanels.length - 1] !== me) return;
      if (e.key === "Escape") {
        e.preventDefault();
        closeHandler.current();
        return;
      }
      if (e.key !== "Tab" || !panel.current) return;
      const next = trappedFocus(panel.current, document.activeElement, e.shiftKey);
      if (next) {
        e.preventDefault();
        next.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      openPanels.splice(openPanels.indexOf(me), 1);
      restoreInert();
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, [open, root, panel]);
}
