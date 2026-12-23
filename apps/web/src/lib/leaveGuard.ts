/**
 * Asking before an in-app navigation drops what the reader typed.
 *
 * `beforeunload` covers closing the tab and nothing else: a link, a search
 * result or the Back button changes the page without unloading it. A page
 * with unsaved edits holds a guard while it has them; links and Back are
 * heard here, and code that navigates by itself asks `mayLeave` first. One
 * "leave" answers for the whole navigation, so the reader is asked once.
 */

/** How long a "leave" answers for: the navigation it was given to, and not a
 *  later one when that navigation never happened. */
const AGREED_MS = 5_000;

let ask: ((href: string) => boolean) | null = null;
let release: (() => void) | null = null;

/** Whether the page may move to `href`; asks the reader when edits would be lost. */
export function mayLeave(href: string): boolean {
  return ask === null || ask(href);
}

/**
 * Load `href`, or this page again, once the session is over or another
 * account's. A full load, so nothing the last account read stays in memory,
 * and nothing is asked: its unsaved edits are not kept for whoever is next.
 */
export function leaveSession(href?: string): void {
  release?.();
  if (href === undefined) window.location.reload();
  else window.location.href = href;
}

/** Hold the guard; the answer releases it. `question` is what to ask before
 *  going to an address that loses edits, and null for one that does not. */
export function guardLeaving(question: (to: URL) => string | null): () => void {
  let agreed = false;
  let expiry: ReturnType<typeof setTimeout> | undefined;
  const mine = (href: string): boolean => {
    if (agreed) return true;
    const message = question(new URL(href, window.location.href));
    if (message === null) return true;
    agreed = window.confirm(message);
    if (agreed) {
      expiry = setTimeout(() => {
        agreed = false;
      }, AGREED_MS);
    }
    return agreed;
  };
  ask = mine;

  /* Ahead of the router, which listens below the document: a link the reader
   * decided against must never reach it. */
  const onClick = (event: MouseEvent) => {
    if (event.defaultPrevented || event.button !== 0) return;
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>("a[href]") : null;
    if (!link || link.hasAttribute("download") || (link.target && link.target !== "_self")) return;
    if (!/^https?:$/.test(new URL(link.href).protocol)) return;
    if (mine(link.href)) return;
    event.preventDefault();
    event.stopPropagation();
  };

  /* Back has already changed the address when it is heard. Declined, the
   * page's own entry is put back on top. */
  const here = { state: window.history.state, href: window.location.href };
  const onPopState = (event: PopStateEvent) => {
    if (mine(window.location.href)) return;
    event.stopImmediatePropagation();
    window.history.pushState(here.state, "", here.href);
  };

  const onBeforeUnload = (event: BeforeUnloadEvent) => {
    if (!agreed) event.preventDefault();
  };

  document.addEventListener("click", onClick, true);
  window.addEventListener("popstate", onPopState, true);
  window.addEventListener("beforeunload", onBeforeUnload);
  const letGo = () => {
    clearTimeout(expiry);
    if (ask === mine) ask = null;
    if (release === letGo) release = null;
    document.removeEventListener("click", onClick, true);
    window.removeEventListener("popstate", onPopState, true);
    window.removeEventListener("beforeunload", onBeforeUnload);
  };
  release = letGo;
  return letGo;
}
