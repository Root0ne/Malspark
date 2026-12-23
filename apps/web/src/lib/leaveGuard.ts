/**
 * Asking before an in-app navigation drops what the reader typed.
 *
 * `beforeunload` covers closing the tab and nothing else: a link, a search
 * result or the Back button changes the page without unloading it. A page
 * with unsaved edits holds a guard while it has them; links and Back are
 * heard here, and code that navigates by itself asks `mayLeave` first. One
 * "leave" answers for the whole navigation, so the reader is asked once.
 */

let ask: ((href: string) => boolean) | null = null;

/** Whether the page may move to `href`; asks the reader when edits would be lost. */
export function mayLeave(href: string): boolean {
  return ask === null || ask(href);
}

export interface LeaveGuard {
  /** Whether going to this path loses the edits. */
  loses: (pathname: string) => boolean;
  message: string;
}

/** Hold the guard; the answer releases it. */
export function guardLeaving({ loses, message }: LeaveGuard): () => void {
  let agreed = false;
  const mine = (href: string): boolean => {
    if (agreed) return true;
    const to = new URL(href, window.location.href);
    if (to.origin === window.location.origin && !loses(to.pathname)) return true;
    agreed = window.confirm(message);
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
  return () => {
    if (ask === mine) ask = null;
    document.removeEventListener("click", onClick, true);
    window.removeEventListener("popstate", onPopState, true);
    window.removeEventListener("beforeunload", onBeforeUnload);
  };
}
