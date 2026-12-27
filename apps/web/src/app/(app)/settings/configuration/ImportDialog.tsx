"use client";

import { useEffect, useRef, useState } from "react";
import { buttonClass } from "@/components/ui/Button";
import { api } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import { countLabel } from "@/lib/report-utils";
import { SettingsConflictError, SettingsValidationError } from "@/types/settings";
import type { PatchResult, SettingValue } from "@/types/settings";
import { usableFields } from "./declarationFields";
import { buildImportPreview, type ImportDoc, type ImportPreview } from "./importPreview";
import { useSettingsContext } from "./SettingsContext";
import { keysNeedingPassword } from "./signInPolicy";
import { appliesSummary, APPLIES_SENTENCE } from "./vocabulary";

/** Reads the picked file and normalises whatever JSON it holds into the
 *  shape `buildImportPreview` expects. A file that isn't valid JSON, or
 *  whose top level isn't an object, throws — the caller turns that into the
 *  dialog's "could not read this file" message rather than a stack trace.
 *  A `values` field that is missing, or isn't itself an object, is passed
 *  through as-is: `buildImportPreview` treats that the same as an
 *  unsupported `format` rather than the caller silently defaulting it to
 *  `{}` and reporting "0 changes" with no explanation. */
async function parseImportFile(file: File): Promise<ImportDoc> {
  const text = await file.text();
  const parsed: unknown = JSON.parse(text);
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("not an object");
  }
  const record = parsed as Record<string, unknown>;
  return { format: String(record.format ?? ""), values: record.values };
}

/** Said where a key of the file was saved by somebody else since the preview; `again` whether the preview was made again. */
function changedSincePreview(keys: string[], again = true): string {
  const next = again ? "The preview is new; check it again." : "Choose the file again to compare it anew.";
  return `${keys.join(", ")} changed since this preview, so nothing was imported. ${next}`;
}

/** Everything inside `container` a Tab key could land on — the same
 *  selector list every hand-rolled focus trap in the wild converges on.
 *  `disabled` and negative-tabindex elements are excluded by the browser's
 *  own focus order, so nothing extra is needed for the primary button while
 *  it's disabled. */
function focusableIn(container: HTMLElement): HTMLElement[] {
  const selector =
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  return Array.from(container.querySelectorAll<HTMLElement>(selector));
}

/** "Import configuration" opens this: pick a `.json` export, see what it
 *  would change against the settings in effect right now, and send only
 *  the keys that actually differ. Modelled on `ChangesBar`'s review dialog
 *  for the a11y contract (`role="dialog"`, `aria-modal`, a labelled panel,
 *  Escape to close) — this one additionally moves focus onto its own file
 *  input on mount, since unlike the review dialog it opens with nothing on
 *  screen to read yet. */
export default function ImportDialog({ onClose }: { onClose: () => void }) {
  const ctx = useSettingsContext();
  const panelRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [fileName, setFileName] = useState<string | null>(null);
  const [doc, setDoc] = useState<ImportDoc | null>(null);
  const [readError, setReadError] = useState<string | null>(null);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  /* The stored values the preview was compared with. */
  const [comparedWith, setComparedWith] = useState<Record<string, SettingValue>>({});
  /* Moves with every file chosen, so a slow answer about an earlier one is
   * dropped instead of shown under this one's name, and as the dialog closes,
   * so nothing is sent for a reader who has left it. */
  const chosen = useRef(0);
  useEffect(
    () => () => {
      chosen.current += 1;
    },
    []
  );
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [serverErrors, setServerErrors] = useState<Record<string, string> | null>(null);
  const [result, setResult] = useState<PatchResult | null>(null);
  const [currentPassword, setCurrentPassword] = useState("");

  // Moves focus in on mount and — Important 1 — back out to whatever had it
  // before the dialog opened (the "Import configuration" button, always)
  // once it closes, so a keyboard user resumes tabbing where they left off
  // instead of restarting from `<body>`.
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    fileInputRef.current?.focus();
    return () => opener?.focus();
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
        return;
      }
      // Important 2: this is the console's first true overlay modal — the
      // settings rows behind the scrim are visually covered but still in
      // the tab order unless something stops Tab at the panel's own edges.
      if (e.key !== "Tab" || !panelRef.current) return;
      const focusable = focusableIn(panelRef.current);
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;
      const outside = !panelRef.current.contains(active);
      if (e.shiftKey ? active === first || outside : active === last || outside) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  /** Draws what `file` would change against `stored`. */
  const compare = (file: ImportDoc, stored: Record<string, SettingValue>) => {
    const currentValues: Record<string, unknown> = {};
    if (typeof file.values === "object" && file.values !== null) {
      for (const key of Object.keys(file.values as Record<string, unknown>)) {
        currentValues[key] = stored[key]?.value;
      }
    }
    setDoc(file);
    setComparedWith(stored);
    setPreview(
      buildImportPreview(
        file,
        ctx.entriesByKey,
        currentValues,
        usableFields(ctx.schema?.tool_declaration_fields)
      )
    );
  };

  const handleFile = async (file: File) => {
    chosen.current += 1;
    const mine = chosen.current;
    setFileName(file.name);
    setReadError(null);
    setDoc(null);
    setPreview(null);
    setSubmitError(null);
    setServerErrors(null);
    setResult(null);
    try {
      const parsedDoc = await parseImportFile(file);
      // Compared with what the server holds now: a value staged here is not in
      // effect, and one another admin saved since the page loaded is.
      if (chosen.current !== mine) return;
      const stored = await ctx.reload();
      if (chosen.current !== mine) return;
      if (!stored) {
        setReadError(
          "The settings in effect could not be read, so the file was not compared with them. Choose it again to retry."
        );
        return;
      }
      compare(parsedDoc, stored);
    } catch {
      if (chosen.current !== mine) return;
      setReadError("This file could not be read as a settings export.");
    }
  };

  /** What the import left out or changed on its way in, in the API's words. */
  const warnings = Object.entries(result?.warnings ?? {});
  const totalKeys =
    doc && typeof doc.values === "object" && doc.values !== null
      ? Object.keys(doc.values as Record<string, unknown>).length
      : 0;
  const changedCount = preview?.lines.length ?? 0;
  const errorCount = preview ? Object.keys(preview.errors).length : 0;
  const unchangedCount = preview ? totalKeys - preview.lines.length - errorCount : 0;
  // A file that changes the sign-in policy is imported only with the current password.
  const policyKeys = keysNeedingPassword(
    (preview?.lines ?? []).map((line) => line.key),
    ctx.entriesByKey
  );
  const canImport =
    doc !== null &&
    preview !== null &&
    changedCount > 0 &&
    errorCount === 0 &&
    (policyKeys.length === 0 || currentPassword !== "");

  const onImport = async () => {
    if (!doc || !preview) return;
    const docValues = doc.values as Record<string, unknown>;
    const values: Record<string, unknown> = {};
    for (const line of preview.lines) values[line.key] = docValues[line.key];
    setSubmitting(true);
    setSubmitError(null);
    setServerErrors(null);
    try {
      // A save by somebody else since the preview is looked for here, so the
      // new preview is drawn at once, and by the endpoint, which is sent the
      // versions the preview was made from.
      const mine = chosen.current;
      const stored = await ctx.reload();
      if (chosen.current !== mine) return;
      if (!stored) {
        setSubmitError("The settings in effect could not be read, so nothing was imported. Try again.");
        return;
      }
      const moved = preview.lines
        .map((line) => line.key)
        .filter((key) => (stored[key]?.updated_at ?? null) !== (comparedWith[key]?.updated_at ?? null));
      if (moved.length > 0) {
        compare(doc, stored);
        setSubmitError(changedSincePreview(moved));
        return;
      }
      const versions = Object.fromEntries(preview.lines.map(({ key }) => [key, stored[key]?.updated_at ?? null]));
      const res = await api.importSettings(
        policyKeys.length > 0
          ? { format: doc.format, values, versions, current_password: currentPassword }
          : { format: doc.format, values, versions }
      );
      setResult(res);
      await ctx.reload();
    } catch (e) {
      if (e instanceof SettingsConflictError) {
        const mine = chosen.current;
        const stored = await ctx.reload();
        if (chosen.current !== mine) return;
        if (stored) compare(doc, stored);
        setSubmitError(changedSincePreview(Object.keys(e.errors), Boolean(stored)));
      } else if (e instanceof SettingsValidationError) setServerErrors(e.errors);
      else setSubmitError(getErrorMessage(e));
    } finally {
      setCurrentPassword("");
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/40 px-4 pt-20">
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label="Import configuration"
        className="w-full max-w-lg max-h-[75vh] overflow-auto border border-border rounded bg-bg-surface shadow-lg px-4 py-3"
      >
        <div className="flex items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-text-primary">Import configuration</h3>
          <button
            type="button"
            aria-label="Close"
            className="text-text-secondary hover:text-text-primary"
            onClick={onClose}
          >
            &times;
          </button>
        </div>

        <p className="text-xs text-text-secondary mt-2">
          Choose a <code>malspark-settings.json</code> file exported from this or another instance.
          Only the keys that actually differ from the settings in effect now are sent.
        </p>

        <div className="mt-3">
          <label htmlFor="import-file" className="sr-only">
            Settings file
          </label>
          <input
            id="import-file"
            ref={fileInputRef}
            type="file"
            accept=".json"
            disabled={submitting}
            className="text-xs text-text-secondary"
            // Cleared as it opens, so the same file, corrected, can be chosen again.
            onClick={(e) => {
              e.currentTarget.value = "";
            }}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void handleFile(file);
            }}
          />
        </div>

        {readError && (
          <div className="text-xs text-status-red mt-3" role="alert">
            {readError}
          </div>
        )}

        {result ? (
          <>
            <div className="text-xs text-status-green mt-3" role="status">
              {appliesSummary(result.applies, result.applied.length)}
            </div>
            {warnings.length > 0 && (
              <div className="text-xs text-status-orange mt-3">
                <p>Imported with {countLabel(warnings.length, "note")}:</p>
                <ul className="mt-1 space-y-1">
                  {warnings.map(([key, message]) => (
                    <li key={key} className="break-words">
                      {key}: {message}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div className="flex gap-3 mt-4 pt-3 border-t border-border">
              <button
                type="button"
                className={buttonClass("primary", "sm")}
                onClick={onClose}
              >
                Close
              </button>
            </div>
          </>
        ) : (
          preview && (
            <>
              {preview.errors.format ? (
                <div className="text-xs text-status-red mt-3" role="alert">
                  This file&rsquo;s format is not supported.
                </div>
              ) : (
                <>
                  {fileName && (
                    <p className="text-[11px] text-text-muted mt-3">
                      {fileName}: {changedCount} change{changedCount === 1 ? "" : "s"}
                      {unchangedCount > 0
                        ? `, ${unchangedCount} unchanged`
                        : ""}
                      {errorCount > 0
                        ? `, ${errorCount} error${errorCount === 1 ? "" : "s"}`
                        : ""}
                    </p>
                  )}

                  {preview.lines.length > 0 && (
                    <ul className="mt-2 space-y-2">
                      {preview.lines.map((line) => (
                        <li key={line.key} className="text-sm text-text-primary">
                          <div>
                            <strong>{line.title}</strong> {line.summary}
                          </div>
                          {line.detail && line.detail.length > 0 && (
                            <ul className="ml-4 mt-1 space-y-0.5 text-xs text-text-secondary">
                              {line.detail.map((d, i) => (
                                <li key={i}>{d}</li>
                              ))}
                            </ul>
                          )}
                          <div className="text-xs text-text-muted">
                            <em>{APPLIES_SENTENCE[line.applies]}</em>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}

                  {policyKeys.length > 0 && (
                    <div className="mt-3">
                      <label
                        htmlFor="import-current-password"
                        className="block text-xs text-text-secondary"
                      >
                        {policyKeys.join(", ")} change how accounts sign in. Confirm with your
                        current password.
                      </label>
                      <input
                        id="import-current-password"
                        name="current_password"
                        type="password"
                        autoComplete="current-password"
                        value={currentPassword}
                        onChange={(e) => setCurrentPassword(e.target.value)}
                        className="mt-1 w-full max-w-xs rounded border border-border bg-bg-deep px-2 py-1 text-sm text-text-primary"
                      />
                    </div>
                  )}

                  {errorCount > 0 && (
                    <ul className="mt-3 space-y-1" role="alert">
                      {Object.entries(preview.errors).map(([key, message]) => (
                        <li key={key} className="text-xs text-status-red">
                          {key}: {message}
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              )}

              {preview.lines.length > 0 && (
                <p className="text-[11px] text-text-muted mt-3">
                  The stored values are read once more before the import; a change somebody else saves
                  in that same moment is replaced.
                </p>
              )}

              {serverErrors && (
                <ul className="mt-3 space-y-1" role="alert">
                  {Object.entries(serverErrors).map(([key, message]) => (
                    <li key={key} className="text-xs text-status-red">
                      {key}: {message}
                    </li>
                  ))}
                </ul>
              )}
              {submitError && (
                <div className="text-xs text-status-red mt-3" role="alert">
                  {submitError}
                </div>
              )}

              <div className="flex items-center gap-4 mt-4 pt-3 border-t border-border">
                <button
                  type="button"
                  disabled={!canImport || submitting}
                  className={buttonClass("primary", "sm")}
                  onClick={onImport}
                >
                  {submitting
                    ? "Importing…"
                    : `Import ${changedCount} setting${changedCount === 1 ? "" : "s"}`}
                </button>
                <button
                  type="button"
                  className="text-xs text-text-secondary hover:text-text-primary"
                  onClick={onClose}
                >
                  Cancel
                </button>
              </div>
            </>
          )
        )}
      </div>
    </div>
  );
}
