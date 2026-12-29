"use client";

import { scrollRegion, SCROLL_REGION_FOCUS } from "@/components/ui/scrollRegion";
import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import { humaniseKey } from "@/lib/humanise";
import { countLabel, downloadObject } from "@/lib/report-utils";
import { ROWS_PER_STEP, visibleRows } from "@/lib/pagedRows";
import { jobFinished } from "@/lib/runFailure";
import { useRun } from "@/lib/useRun";
import ShowMoreRows from "@/components/ui/ShowMoreRows";
import type { EvidenceEntry, EvidenceObjectRef } from "@/types/evidence";
import { useReport } from "./AnalysisContext";
import OutputText from "./OutputText";
import StructuredValue from "./StructuredValue";
import {
  EMPTY_OPTIONS,
  EVIDENCE_PAGE_SIZE,
  NO_FILTERS,
  argsSummary,
  callWords,
  deepLinkView,
  emptyLedgerNote,
  emptyOutputNote,
  entryNotes,
  evidenceQuery,
  spilledFileName,
  spilledProblem,
  formatCallDuration,
  liveCalls,
  mergeOptions,
  outputPreview,
  pageCount,
  partialOptionsNote,
  structuredOutput,
  withFilter,
  type EvidenceFilters,
  type FeedRead,
  type LiveCall,
} from "./evidenceRows";

/** The heading over each part of an open row: a label, in sentence case. */
const DETAIL_HEADING = "mb-1 text-xs font-medium text-text-secondary";

/**
 * The evidence ledger: one row per tool call the run made.
 *
 * This is the surface that makes the rest of the console checkable. Every
 * section of the report cites the entry ids it was built from, and a citation
 * is only a citation if it resolves — so a chip anywhere in the report links
 * here with `?evidence=ev_0007`, and this opens that row and scrolls to it.
 *
 * Rows are never assembled from the report. They come from the ledger
 * endpoint, which is the record of what the tools were actually asked and what
 * they actually returned, including the calls that failed and the outputs that
 * were trimmed to an agent's byte budget. A row that says a call failed is as
 * much of a finding as one that says it worked.
 *
 * The ledger is stored when the run ends. Until then the calls the live feed
 * has told of stand in its place, and the stored rows are read again once the
 * job has finished.
 */
export default function EvidencePanel({ jobId }: { jobId: string }) {
  const { job, report } = useReport();
  const jobStatus = job?.status ?? null;
  const finished = jobFinished(jobStatus);
  /* A job that has not been read is not dialled (`AnalysisFrame`). */
  const { events, backfilled, feedError } = useRun(job ? jobId : null);
  const searchParams = useSearchParams();
  const deepLink = searchParams?.get("evidence") ?? "";

  const initial = deepLinkView(deepLink);
  const [filters, setFilters] = useState<EvidenceFilters>(initial?.filters ?? NO_FILTERS);
  const [page, setPage] = useState(initial?.page ?? 1);
  const [entries, setEntries] = useState<EvidenceEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [options, setOptions] = useState(EMPTY_OPTIONS);
  /* The records the filters' values were gathered from, and how many there are. */
  const [read, setRead] = useState<ReadonlySet<string>>(new Set());
  const [held, setHeld] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [open, setOpen] = useState<Set<string>>(() => new Set(initial ? [deepLink] : []));
  const [fullOutput, setFullOutput] = useState<Set<string>>(new Set());
  const [fullArgs, setFullArgs] = useState<Set<string>>(new Set());
  const rowRefs = useRef<Record<string, HTMLTableRowElement | null>>({});

  // A citation followed from another tab arrives as a change of URL under a
  // panel that is already mounted, so the view is adjusted during the render
  // that sees the new id rather than in an effect after it. Tracking the id
  // this panel last obeyed is what keeps the adjustment to that one render:
  // paging or filtering away from a deep link must not be undone.
  const [obeyed, setObeyed] = useState(deepLink);
  if (deepLink !== obeyed) {
    setObeyed(deepLink);
    const view = deepLinkView(deepLink);
    if (view) {
      setFilters(view.filters);
      setPage(view.page);
      setOpen((current) => new Set(current).add(deepLink));
    }
  }

  // Which page, under which filters, the rows on screen belong to. `loading`
  // is derived from it rather than stored, so no state is set on the way into
  // a fetch and a stale page can never read as a fresh one.
  const wanted = JSON.stringify([evidenceQuery(filters, page), finished, report?.id ?? null]);
  const [loaded, setLoaded] = useState<string | null>(null);
  const loading = loaded !== wanted;

  useEffect(() => {
    let cancelled = false;
    api
      .getJobEvidence(jobId, evidenceQuery(filters, page))
      .then((response) => {
        if (cancelled) return;
        setEntries(response.entries);
        setTotal(response.total);
        setOptions((current) => mergeOptions(current, response.entries));
        setRead((current) => new Set([...current, ...response.entries.map((entry) => entry.entry_id)]));
        // A filtered answer counts its matches, never more than the ledger holds.
        setHeld((current) => Math.max(current, response.total));
        setError(null);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setEntries([]);
        setError(getErrorMessage(err));
      })
      .finally(() => {
        if (!cancelled) setLoaded(wanted);
      });
    return () => {
      cancelled = true;
    };
  }, [jobId, filters, page, wanted]);

  // Scrolling waits for the page the entry is on to be rendered, which is why
  // it keys on the rows rather than on the link.
  useEffect(() => {
    if (!deepLink || loading) return;
    const row = rowRefs.current[deepLink];
    if (row) row.scrollIntoView({ block: "center", behavior: "smooth" });
  }, [deepLink, loading, entries]);

  const toggle = (setter: typeof setOpen, id: string) =>
    setter((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const setFilter = (field: keyof EvidenceFilters, value: string) => {
    const next = withFilter(filters, field, value);
    setFilters(next.filters);
    setPage(next.page);
  };

  const pages = pageCount(total);
  const optionsNote = partialOptionsNote(read.size, held);
  const filtered = Boolean(filters.stage || filters.agent || filters.tool);
  const live = useMemo(() => liveCalls(events), [events]);
  /* The feed's calls stand in for a ledger that holds none at all. */
  const standIn = !loading && !error && !filtered && total === 0 && entries.length === 0;
  const unknown = error !== null || (total === 0 && (loading || (standIn && jobStatus === null)));
  const feed: FeedRead = feedError !== null ? "partial" : backfilled ? "whole" : "unread";
  const countShown = unknown
    ? ""
    : standIn && !finished
      ? `${countLabel(live.length, "call")} so far`
      : standIn && (live.length > 0 || feed !== "whole")
        ? "0 records stored"
        : `${countLabel(total, "call")}${filtered ? " matching" : ""}`;

  return (
    <div className="space-y-3">
      <div className="bg-bg-surface border border-border rounded">
        <div className="px-4 py-3 border-b border-border flex flex-wrap items-center gap-3">
          <h2 className="text-xs font-medium text-text-primary">
            Evidence records
          </h2>
          <span className="text-[11px] text-text-muted">
            {countShown}
          </span>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            {(["stage", "agent", "tool"] as const).map((field) => (
              <label key={field} className="flex items-center gap-1 text-[11px]">
                <span className="text-text-muted">{field}</span>
                <select
                  aria-label={`Filter by ${field}`}
                  className="bg-bg-deep border border-border rounded px-2 py-1 text-xs text-text-primary focus:outline-none focus:border-accent"
                  value={filters[field]}
                  onChange={(e) => setFilter(field, e.target.value)}
                >
                  <option value="">all</option>
                  {options[field].map((value) => (
                    <option key={value} value={value}>
                      {field === "stage" ? humaniseKey(value) : value}
                    </option>
                  ))}
                </select>
              </label>
            ))}
            {filtered && (
              <button
                type="button"
                className="text-[11px] text-text-secondary hover:text-text-primary"
                onClick={() => {
                  setFilters(NO_FILTERS);
                  setPage(1);
                }}
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {optionsNote && <p className="border-b border-border-light px-4 py-2 text-[11px] text-text-muted">{optionsNote}</p>}

        {error && (
          <p className="px-4 py-3 text-xs text-status-red" role="alert">
            The evidence could not be read: {error}
          </p>
        )}

        {/* On a phone the ledger is not a table that scrolls sideways: each
            call stacks (id, tool and result on one line, then stage, agent
            and duration, then the arguments), and an open row takes the
            screen's width, so nothing in it is clipped. */}
        {standIn && (
          <p className="px-4 py-3 text-xs text-text-secondary">
            {emptyLedgerNote(jobStatus, filtered, live.length, feed)}
          </p>
        )}
        {standIn && feedError && (
          <p role="alert" className="px-4 pb-3 text-xs text-status-orange">
            {feedError}
          </p>
        )}
        {standIn && live.length > 0 && <LiveCalls calls={live} finished={finished} />}

        {!error && !standIn && (
          <div {...scrollRegion("Evidence records")} className={`overflow-x-auto ${SCROLL_REGION_FOCUS}`}>
            <table className="w-full text-xs max-sm:block">
              <thead className="max-sm:hidden">
                <tr className="text-left text-[10px] text-text-muted border-b border-border">
                  <th scope="col" className="px-3 py-2 font-medium">ID</th>
                  <th scope="col" className="px-3 py-2 font-medium">Stage</th>
                  {/* Agent and Server were two columns saying "pipeline" on
                      fifteen of forty rows. The server is the agent's, so it
                      follows the agent and only where it names something
                      else. */}
                  <th scope="col" className="px-3 py-2 font-medium">Agent</th>
                  <th scope="col" className="px-3 py-2 font-medium">Tool</th>
                  <th scope="col" className="px-3 py-2 font-medium">Arguments</th>
                  <th scope="col" className="px-3 py-2 font-medium text-right">Duration</th>
                  <th scope="col" className="px-3 py-2 font-medium">Result</th>
                </tr>
              </thead>
              <tbody className="max-sm:block">
                {entries.map((entry) => {
                  const expanded = open.has(entry.entry_id);
                  const summary = argsSummary(entry.args);
                  const showAllArgs = fullArgs.has(entry.entry_id);
                  const preview = outputPreview(entry.output, fullOutput.has(entry.entry_id));
                  /* Parsed only for an open row: a JSON output is laid out, text stays text. */
                  const parsedOutput = expanded ? structuredOutput(entry.output) : null;
                  const cited = deepLink === entry.entry_id;
                  const notes = entryNotes(entry);
                  const words = callWords(entry.ok, entry.not_run);
                  return (
                    <Fragment key={entry.entry_id}>
                      <tr
                        ref={(node) => {
                          rowRefs.current[entry.entry_id] = node;
                        }}
                        className={`border-b border-border-light cursor-pointer hover:bg-bg-hover max-sm:flex max-sm:flex-wrap max-sm:items-baseline max-sm:gap-x-3 max-sm:gap-y-1 max-sm:px-3 max-sm:py-2.5 ${
                          cited ? "bg-accent/5" : ""
                        }`}
                        onClick={() => toggle(setOpen, entry.entry_id)}
                      >
                        <td className="max-sm:p-0 px-3 py-2">
                          <button
                            type="button"
                            aria-expanded={expanded}
                            aria-label={`Toggle ${entry.entry_id}`}
                            className="font-mono text-accent-strong"
                            onClick={(e) => {
                              e.stopPropagation();
                              toggle(setOpen, entry.entry_id);
                            }}
                          >
                            {entry.entry_id}
                          </button>
                        </td>
                        {/* The stage strip two hundred pixels above says
                            "Triage pack"; this used to say `triage_pack`. */}
                        <td className="max-sm:p-0 px-3 py-2 text-text-secondary">
                          {humaniseKey(entry.stage ?? "")}
                        </td>
                        <td className="max-sm:p-0 px-3 py-2 text-text-primary">
                          {entry.agent}
                          {entry.server && entry.server !== entry.agent && (
                            <span className="ml-1.5 text-text-muted">{entry.server}</span>
                          )}
                        </td>
                        <td className="max-sm:p-0 px-3 py-2 font-mono text-text-primary break-all">
                          {entry.tool}
                        </td>
                        <td className="max-sm:order-last max-sm:basis-full max-sm:truncate max-sm:p-0 px-3 py-2 font-mono text-text-muted break-all">
                          {summary.text || "\u2014"}
                        </td>
                        <td className="max-sm:p-0 px-3 py-2 text-right text-text-secondary tabular-nums">
                          {formatCallDuration(entry.duration_ms)}
                        </td>
                        <td
                          className={`max-sm:p-0 px-3 py-2 text-[10px] ${words.tone}`}
                        >
                          {words.text}
                        </td>
                      </tr>
                      {!entry.ok && (entry.error || entry.remediation) && (
                        <tr
                          className={`max-sm:block border-b border-border-light ${entry.not_run ? "" : "bg-status-red/5"}`}
                        >
                          <td colSpan={7} className="max-sm:block px-3 py-1.5 text-[11px]">
                            <span className={words.tone}>{entry.error ?? "failed"}</span>
                            {entry.remediation && (
                              <span className="text-text-secondary"> — {entry.remediation}</span>
                            )}
                          </td>
                        </tr>
                      )}
                      {notes.length > 0 && (
                        <tr className="max-sm:block border-b border-border-light bg-status-orange/5">
                          <td colSpan={7} className="max-sm:block px-3 py-1.5 text-[11px] text-status-orange">
                            {notes.join(" ")}
                          </td>
                        </tr>
                      )}
                      {expanded && (
                        <tr className="max-sm:block border-b border-border-light bg-bg-deep">
                          <td colSpan={7} className="max-sm:block px-3 pb-3 pt-1 space-y-3">
                            {summary.truncated && (
                              <button
                                type="button"
                                className="text-[11px] text-text-secondary hover:text-text-primary"
                                onClick={() => toggle(setFullArgs, entry.entry_id)}
                              >
                                {showAllArgs ? "Hide arguments" : "Show all arguments"}
                              </button>
                            )}
                            {entry.args_raw && (
                              <div>
                                <h3 className={DETAIL_HEADING}>Arguments as the model wrote them</h3>
                                {/* The literal text, kept raw on purpose: it is what the call's arguments are read against. */}
                                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded border border-border-light bg-bg-surface px-3 py-2 font-mono text-[11px] leading-5 text-text-secondary">
                                  {entry.args_raw}
                                </pre>
                              </div>
                            )}
                            {(entry.spilled ?? []).some((ref) => ref.key) && (
                              <div className="flex flex-wrap items-center gap-2">
                                {(entry.spilled ?? [])
                                  .filter((ref) => ref.key)
                                  .map((ref) => (
                                    <SpilledDownload
                                      key={ref.part}
                                      jobId={jobId}
                                      entryId={entry.entry_id}
                                      spilled={ref}
                                    />
                                  ))}
                              </div>
                            )}
                            {(showAllArgs || !summary.truncated) && entry.args && (
                              <div>
                                <h3 className={DETAIL_HEADING}>Arguments</h3>
                                {/* Laid out as fields; "View raw" prints them as JSON. */}
                                <StructuredValue value={entry.args} name={`Arguments of ${entry.entry_id}`} />
                              </div>
                            )}
                            <div>
                              <h3 className={DETAIL_HEADING}>Output</h3>
                              {entry.output && parsedOutput !== null ? (
                                <StructuredValue value={parsedOutput} source={entry.output} name={`Output of ${entry.entry_id}`} />
                              ) : entry.output ? (
                                <>
                                  {/* Text, not data: shown as written, a page at a time. */}
                                  <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded border border-border-light bg-bg-surface px-3 py-2 font-mono text-[11px] leading-5 text-text-secondary">
                                    {preview.text}
                                  </pre>
                                  {preview.hidden > 0 && (
                                    <button
                                      type="button"
                                      className="text-[11px] text-text-secondary hover:text-text-primary"
                                      onClick={() => toggle(setFullOutput, entry.entry_id)}
                                    >
                                      Show more ({preview.hidden} more characters)
                                    </button>
                                  )}
                                  {preview.hidden === 0 && fullOutput.has(entry.entry_id) && (
                                    <button
                                      type="button"
                                      className="text-[11px] text-text-secondary hover:text-text-primary"
                                      onClick={() => toggle(setFullOutput, entry.entry_id)}
                                    >
                                      Show less
                                    </button>
                                  )}
                                </>
                              ) : (
                                <p className="text-[11px] text-text-muted">
                                  {emptyOutputNote(entry)}
                                </p>
                              )}
                            </div>
                            {entry.embedded_text && (
                              <div>
                                <h3 className={DETAIL_HEADING}>Embedded text</h3>
                                <OutputText text={entry.embedded_text} />
                              </div>
                            )}
                            {entry.structured != null && (
                              <div>
                                <h3 className={DETAIL_HEADING}>Structured</h3>
                                <StructuredValue
                                  value={entry.structured}
                                  name={`Structured output of ${entry.entry_id}`}
                                />
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
                {entries.length === 0 && (
                  <tr>
                    <td colSpan={7} className="max-sm:block px-3 py-6 text-center text-text-muted">
                      {loading
                        ? "Reading the evidence\u2026"
                        : emptyLedgerNote(jobStatus, filtered, live.length, feed)}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}

        <div className="px-4 py-2 border-t border-border flex items-center gap-3 text-[11px] text-text-muted">
          <span>
            Page {page} of {pages}
          </span>
          <button
            type="button"
            className="text-text-secondary hover:text-text-primary disabled:opacity-40"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
          >
            Previous
          </button>
          <button
            type="button"
            className="text-text-secondary hover:text-text-primary disabled:opacity-40"
            disabled={page >= pages}
            onClick={() => setPage((p) => Math.min(pages, p + 1))}
          >
            Next
          </button>
          <span className="ml-auto">{EVIDENCE_PAGE_SIZE} per page</span>
        </div>
      </div>
    </div>
  );
}

/** The calls of the live feed, laid out as the ledger's rows are. A call
 *  still open when the run has ended is not running any more. */
function LiveCalls({ calls, finished }: { calls: LiveCall[]; finished: boolean }) {
  const [shown, setShown] = useState(ROWS_PER_STEP);
  return (
    <div {...scrollRegion("Tool calls so far")} className={`overflow-x-auto ${SCROLL_REGION_FOCUS}`}>
      <table className="w-full text-xs">
        <thead>
          <tr className="text-left text-[10px] text-text-muted border-y border-border">
            <th scope="col" className="px-3 py-2 font-medium">Stage</th>
            <th scope="col" className="px-3 py-2 font-medium">Agent</th>
            <th scope="col" className="px-3 py-2 font-medium">Tool</th>
            <th scope="col" className="px-3 py-2 font-medium">Arguments</th>
            <th scope="col" className="px-3 py-2 font-medium text-right">Duration</th>
            <th scope="col" className="px-3 py-2 font-medium">Result</th>
          </tr>
        </thead>
        <tbody>
          {visibleRows(calls, shown).visible.map((call) => (
            <tr key={call.id} className="border-b border-border-light">
              <td className="px-3 py-2 text-text-secondary">{humaniseKey(call.stage)}</td>
              <td className="px-3 py-2 text-text-primary">{call.agent}</td>
              <td className="px-3 py-2 font-mono text-text-primary break-all">{call.tool}</td>
              <td className="px-3 py-2 font-mono text-text-muted break-all">{call.args || "\u2014"}</td>
              <td className="px-3 py-2 text-right text-text-secondary tabular-nums">
                {call.ok === null ? "\u2014" : formatCallDuration(call.durationMs)}
              </td>
              <td
                className={`px-3 py-2 text-[10px] ${
                  call.ok === null ? (finished ? "text-text-muted" : "text-status-blue") : callWords(call.ok, call.notRun).tone
                }`}
              >
                {call.ok === null ? (finished ? "not finished" : "running") : callWords(call.ok, call.notRun).text}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <ShowMoreRows shown={Math.min(shown, calls.length)} total={calls.length} onShow={setShown} />
    </div>
  );
}

/** Fetches one part an entry keeps whole in object storage, checks it
 *  against the ledger's size and digest, and saves it. */
function SpilledDownload({
  jobId,
  entryId,
  spilled,
}: {
  jobId: string;
  entryId: string;
  spilled: EvidenceObjectRef;
}) {
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const part = spilled.part;
  return (
    <span className="inline-flex items-center gap-2">
      <button
        type="button"
        disabled={busy}
        className="text-[11px] text-accent-strong hover:underline disabled:opacity-50"
        onClick={async () => {
          setBusy(true);
          setError(null);
          setNote(null);
          try {
            const got = await api.getEvidenceObject(jobId, entryId, part);
            const check = await spilledProblem(got.bytes, spilled, got.declaredLength);
            if (check.problem) {
              setError(check.problem);
              return;
            }
            setNote(check.unverified);
            downloadObject(
              new Blob([got.bytes], { type: got.contentType || "application/octet-stream" }),
              spilledFileName(entryId, part, got.contentType),
            );
          } catch (err) {
            setError(getErrorMessage(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        Download the full {part.replace(/_/g, " ")}
      </button>
      {error && (
        <span role="alert" className="text-[11px] text-status-red">
          {error}
        </span>
      )}
      {note && <span className="text-[11px] text-status-orange">{note}</span>}
    </span>
  );
}
