"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { usePathname } from "next/navigation";
import { guardLeaving } from "@/lib/leaveGuard";
import type { CatalogEntry, SettingValue } from "@/types/settings";
import { buttonClass } from "@/components/ui/Button";
import CurrentPasswordDialog from "./CurrentPasswordDialog";
import { useSettings } from "./useSettings";

/** The value a dependency currently holds: what the user staged, else what the
 *  server reports. Staged wins so the form reacts to the switch immediately,
 *  before anything is applied. */
function effectiveValueOf(
  key: string,
  values: Record<string, SettingValue>,
  pending: Record<string, unknown>
): unknown {
  return key in pending ? pending[key] : values[key]?.value;
}

function isVisibleOf(
  entry: CatalogEntry,
  values: Record<string, SettingValue>,
  pending: Record<string, unknown>
): boolean {
  if (!entry.applies_when) return true;
  return Object.entries(entry.applies_when).every(([key, allowed]) =>
    allowed.includes(String(effectiveValueOf(key, values, pending) ?? ""))
  );
}

export type SettingsContextValue = ReturnType<typeof useSettings> & {
  models: string[];
  setModels: (m: string[]) => void;
  /** Staged keys whose owning entry is currently hidden by a governing
   *  selector elsewhere in the group — still sent on Apply, just not visible
   *  to point at. */
  hiddenKeys: string[];
  effectiveValue: (key: string) => unknown;
  isVisible: (entry: CatalogEntry) => boolean;
  /** Staged values of every catalog key with the given probe id, across every
   *  group — the body a probe call sends. */
  probeValues: (probeId: string) => Record<string, unknown>;
  onlyChanged: boolean;
  setOnlyChanged: (v: boolean) => void;
  /** Boxes whose typed text does not yet read as a value, by box id, with
   *  what is wrong. Apply is held while any is listed: the staged map holds
   *  the last value that read, which is not what the box shows. */
  unreadInputs: Record<string, string>;
  noteUnreadInput: (id: string, error: string | null) => void;
  /** Counts the unstages (a discard, a reset): a box holding text that never
   *  read shows the staged value again when this moves. */
  discardGeneration: number;
};

const SettingsCtx = createContext<SettingsContextValue | null>(null);

/** Where the admin schema is what the page is *about*: the settings console
 *  and the setup guides. Everywhere else under `/settings` (the profile page,
 *  the API keys page) the provider still loads the schema for whoever may
 *  read it, but a slow load, a 403 or a load failure must not blank a page
 *  that does not need it. */
function gatesOnSchema(pathname: string): boolean {
  return pathname.startsWith("/settings/setup") || pathname.startsWith("/settings/configuration");
}

export function SettingsProvider({
  children,
  chrome,
}: {
  children: React.ReactNode;
  /** What stays on screen whatever the schema does. The settings nav reads
   *  this context to know whether the console is worth offering yet, so it
   *  has to be inside the provider — and a reader who is waiting for a schema,
   *  or refused one, still needs the way back to their profile. */
  chrome?: React.ReactNode;
}) {
  const s = useSettings();
  const pathname = usePathname() ?? "";
  const [models, setModels] = useState<string[]>([]);
  const [onlyChanged, setOnlyChanged] = useState(false);
  const [unreadInputs, setUnreadInputs] = useState<Record<string, string>>({});
  const [discardGeneration, setDiscardGeneration] = useState(0);
  const { unstage: unstageKey } = s;
  const unstage = useCallback(
    (key: string) => {
      unstageKey(key);
      setDiscardGeneration((n) => n + 1);
    },
    [unstageKey]
  );
  const noteUnreadInput = useCallback((id: string, error: string | null) => {
    setUnreadInputs((current) => {
      if (error === null) {
        if (!(id in current)) return current;
        const next = { ...current };
        delete next[id];
        return next;
      }
      return current[id] === error ? current : { ...current, [id]: error };
    });
  }, []);

  /* Staged edits live as long as this provider, which every page outside the
   * settings unmounts. Text that is not a value yet lives in its own box, so
   * any other page or step loses it. Held anew per page, because Back
   * restores the entry the guard was held on. */
  const staged = Object.keys(s.pending).length > 0;
  const unread = Object.keys(unreadInputs).length > 0;
  useEffect(() => {
    if (!staged && !unread) return;
    const here = window.location.pathname + window.location.search;
    return guardLeaving((to) => {
      const inSettings =
        to.origin === window.location.origin &&
        (to.pathname === "/settings" || to.pathname.startsWith("/settings/"));
      if (!inSettings) {
        return "Your changes to the settings have not been applied. Leave this page and lose them?";
      }
      if (!unread || to.pathname + to.search === here) return null;
      return "A box on this page holds text that could not be read, so it is not staged. Leave this page and lose it?";
    });
  }, [staged, unread, pathname]);

  const effectiveValue = useCallback(
    (key: string) => effectiveValueOf(key, s.values, s.pending),
    [s.values, s.pending]
  );

  const isVisible = useCallback(
    (entry: CatalogEntry) => isVisibleOf(entry, s.values, s.pending),
    [s.values, s.pending]
  );

  const hiddenKeys = useMemo(() => {
    return Object.keys(s.pending).filter((k) => {
      const entry = s.entriesByKey[k];
      return entry !== undefined && !isVisibleOf(entry, s.values, s.pending);
    });
  }, [s.pending, s.entriesByKey, s.values]);

  const probeValues = useCallback(
    (probeId: string): Record<string, unknown> => {
      const body: Record<string, unknown> = {};
      for (const entry of s.entries.values()) {
        if (entry.probe === probeId && entry.key in s.pending) {
          body[entry.key] = s.pending[entry.key];
        }
      }
      return body;
    },
    [s.entries, s.pending]
  );

  const value = useMemo<SettingsContextValue>(
    () => ({
      ...s,
      models,
      setModels,
      hiddenKeys,
      effectiveValue,
      isVisible,
      probeValues,
      onlyChanged,
      setOnlyChanged,
      unreadInputs,
      noteUnreadInput,
      unstage,
      discardGeneration,
    }),
    [
      s,
      models,
      hiddenKeys,
      effectiveValue,
      isVisible,
      probeValues,
      onlyChanged,
      unreadInputs,
      noteUnreadInput,
      unstage,
      discardGeneration,
    ]
  );

  const gated = gatesOnSchema(pathname);

  /* The chrome is outside every gate below: a schema that is loading, refused
   * or broken decides what the page shows, never whether there is a page. */
  const wrap = (body: React.ReactNode) => (
    <SettingsCtx.Provider value={value}>
      {chrome}
      {body}
      {s.passwordAsk && <CurrentPasswordDialog ask={s.passwordAsk} />}
    </SettingsCtx.Provider>
  );

  // Only the *first* load blanks the page: `apply()`, `reset()` and
  // `resetGroup()` all call `reload()` to refresh `values` after a mutation,
  // which flips `loading` back to `true` for the duration of that fetch.
  // Gating on schema-not-yet-loaded rather than on `loading` alone means a
  // guide or console page already on screen keeps rendering its own local
  // state (a guide's freshly-set Apply result, its in-progress "which
  // server/agent" scratch) through that refresh instead of being unmounted
  // and rebuilt from scratch the moment it resolves.
  if (gated && s.loading && !s.schema) {
    return wrap(<div className="text-sm text-text-secondary">Loading configuration…</div>);
  }
  if (gated && s.forbidden) {
    return wrap(
      <div className="text-sm text-text-secondary" role="alert">
        Configuration is available to administrators only (admin role required).
      </div>,
    );
  }
  // A refresh that failed leaves the page as it was, staged edits included:
  // only a schema that was never read leaves nothing to show.
  const failed = gated && s.loadError && (
    <div className="mb-4 flex flex-wrap items-center gap-3 text-sm text-status-red" role="alert">
      <span>
        {s.schema
          ? `The settings could not be read again (${s.loadError}). The values shown may be out of date.`
          : s.loadError}
      </span>
      <button type="button" className={buttonClass("secondary", "sm")} onClick={() => void s.reload()}>
        Try again
      </button>
    </div>
  );
  if (gated && !s.schema) return wrap(failed || null);

  return wrap(
    <>
      {failed}
      {children}
    </>,
  );
}

/** The context where there is one (the console), else null (a guide step that
 *  draws a server form outside the console's provider). */
export function useOptionalSettingsContext(): SettingsContextValue | null {
  return useContext(SettingsCtx);
}

export function useSettingsContext(): SettingsContextValue {
  const ctx = useContext(SettingsCtx);
  if (!ctx) {
    throw new Error("useSettingsContext must be used within a SettingsProvider");
  }
  return ctx;
}
