"use client";

import { Suspense, useState, useRef, useCallback, useEffect } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { ChevronRight, Upload } from "lucide-react";
import { questionsFromText } from "./jobQuestions";
import { advancedChoices, canStartAnalysis } from "./submitGate";
import { api } from "@/lib/api";
import { fetchAllPages } from "@/lib/pages";
import Button, { buttonClass } from "@/components/ui/Button";
import ShowMoreRows from "@/components/ui/ShowMoreRows";
import { ROWS_PER_STEP, visibleRows } from "@/lib/pagedRows";
import type { SampleDTO, SandboxReportDTO } from "@/lib/api";
import ReportFormatProposal from "./ReportFormatProposal";
import { isUnread, readProposal } from "./reportFormatProposal";
import { useAuth } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import { countLabel, formatBytes, formatDateTime } from "@/lib/report-utils";
import { holdJobTools, jobToolsNotice } from "@/lib/unavailableTools";
import {
  profileLabel,
  providerLabel,
} from "@/lib/providerLabels";
import DialogPanel from "@/components/ui/DialogPanel";
import { useProviderChoices } from "./useProviderChoices";

/* ── Display interface (maps from SampleDTO) ───────── */
interface SampleRow {
  id: string;
  filename: string;
  sha256: string;
  file_size: number;
  created_at: string;
}

function mapSample(s: SampleDTO): SampleRow {
  return {
    id: s.id,
    filename: s.original_filename,
    sha256: s.sha256,
    file_size: s.file_size_bytes,
    created_at: s.uploaded_at,
  };
}

/** Whether the filename is the hash, which three of the seeded samples are. */
function isNamedAfterItsHash(sample: SampleRow): boolean {
  const name = sample.filename.trim().toLowerCase();
  const base = name.replace(/\.[^.]*$/, "");
  return base === sample.sha256.trim().toLowerCase();
}

function SamplesPageContent() {
  const router = useRouter();
  const { staticProviders, sandboxProviders, profiles, staticTitles, sandboxTitles } =
    useProviderChoices();
  const [samples, setSamples] = useState<SampleRow[]>([]);
  /* Every sample is read; a long list is drawn a step at a time (`lib/pagedRows`). */
  const [shown, setShown] = useState(ROWS_PER_STEP);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [detailSample, setDetailSample] = useState<SampleDTO | null>(null);
  /** The row's Details button; none for a dialog a link opened. */
  const [detailTrigger, setDetailTrigger] = useState<HTMLElement | null>(null);
  /* Native alert() replaced by the same in-page
   * banner + toast pattern jobs/page.tsx uses, and the previously silent
   * deep-link failure now reports itself here too. */
  const [actionError, setActionError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  /* What a drop or a choice left out; it stays until the next one. */
  const [notUploaded, setNotUploaded] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const reportFileRef = useRef<HTMLInputElement>(null);

  /* ── The submit dialog ──────────────────────────────── */
  const [submitFor, setSubmitFor] = useState<SampleRow | null>(null);
  const [staticProvider, setStaticProvider] = useState("");
  const [sandboxProvider, setSandboxProvider] = useState("");
  const [profile, setProfile] = useState("");
  const [questionsText, setQuestionsText] = useState("");
  const [launchArguments, setLaunchArguments] = useState("");
  const [attachedReport, setAttachedReport] = useState<SandboxReportDTO | null>(null);
  const [reportUploading, setReportUploading] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);
  const { user: authUser } = useAuth();
  const [accepting, setAccepting] = useState(false);
  const [acceptError, setAcceptError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  /* Providers, profile, questions, launch arguments and an attached report: every choice the
   * dialog offers, folded under "Advanced" so the dialog reads as one
   * action. Closed each time the dialog opens. */
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const startRef = useRef<HTMLButtonElement>(null);
  const dropZoneRef = useRef<HTMLButtonElement>(null);
  /** What opened the dialog, so closing it can give the focus back. */
  const [submitTrigger, setSubmitTrigger] = useState<HTMLElement | null>(null);
  /* Which opening of the dialog is on screen, moved synchronously (a ref, not
   * state) by every open and close. What a request started from one opening
   * answers belongs to that opening alone: the same sample opened again is
   * another dialog, with nothing attached and nothing under way. Leaving the
   * page closes it too: a start answered later moves nobody. */
  const dialogRef = useRef(0);
  useEffect(
    () => () => {
      dialogRef.current += 1;
    },
    [],
  );
  /* Which sample's details were asked for last; only those open. */
  const detailAsk = useRef(0);
  /* Whether any dialog is open, for an upload or a sample's details that
   * arrive meanwhile: what the reader has open stays the only one. */
  const dialogOpenRef = useRef(false);
  useEffect(() => {
    dialogOpenRef.current = submitFor !== null || detailSample !== null;
  }, [submitFor, detailSample]);

  const resetSubmitDialogFields = useCallback(() => {
    setStaticProvider("");
    setSandboxProvider("");
    setProfile("");
    setQuestionsText("");
    setLaunchArguments("");
    setAttachedReport(null);
    setReportUploading(false);
    setReportError(null);
    setAccepting(false);
    setAcceptError(null);
    setSubmitting(false);
    setSubmitError(null);
    setAdvancedOpen(false);
  }, []);

  /** `trigger` is the control that opened the dialog, so closing it can put
   *  the focus back where it was taken from rather than on `<body>`. */
  const openSubmitDialog = useCallback(
    (sample: SampleRow, trigger: HTMLElement | null) => {
      dialogRef.current += 1;
      setSubmitTrigger(trigger);
      resetSubmitDialogFields();
      setSubmitFor(sample);
    },
    [resetSubmitDialogFields]
  );

  const closeSubmitDialog = useCallback(() => {
    dialogRef.current += 1;
    setSubmitFor(null);
    resetSubmitDialogFields();
  }, [resetSubmitDialogFields]);

  async function handleReportChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    // Cleared, so the same file can be chosen again after a failure.
    e.target.value = "";
    if (!file || !submitFor) return;
    const dialog = dialogRef.current;
    setReportUploading(true);
    setReportError(null);
    try {
      const report = await api.uploadSandboxReport(submitFor.id, file);
      // The dialog may have closed, or another one opened, while this request
      // was in flight: its report belongs to neither.
      if (dialogRef.current !== dialog) return;
      setAttachedReport(report);
    } catch (err) {
      if (dialogRef.current !== dialog) return;
      setReportError(getErrorMessage(err) || "Failed to upload the report.");
    } finally {
      if (dialogRef.current === dialog) setReportUploading(false);
    }
  }

  // An unread report attached without its proposal (the upload could not read
  // one): read it again from the stored report.
  useEffect(() => {
    if (!submitFor || !attachedReport || !isUnread(attachedReport.format)) return;
    if (readProposal(attachedReport.proposal)) return;
    const dialog = dialogRef.current;
    api
      .getSandboxReportProposal(submitFor.id, attachedReport.id)
      .then((read) => {
        if (dialogRef.current !== dialog) return;
        if (read.proposal) setAttachedReport(read);
      })
      .catch(() => {
        // The upload's answer stands; the proposal is advisory.
      });
  }, [submitFor, attachedReport]);

  async function acceptProposal(declaration: Record<string, unknown>) {
    if (!submitFor || !attachedReport) return;
    const dialog = dialogRef.current;
    setAccepting(true);
    setAcceptError(null);
    try {
      const read = await api.acceptSandboxReportFormat(
        submitFor.id,
        attachedReport.id,
        declaration
      );
      if (dialogRef.current !== dialog) return;
      setAttachedReport(read);
    } catch (err) {
      if (dialogRef.current !== dialog) return;
      // The API's own sentence: why the declaration was not saved.
      setAcceptError(getErrorMessage(err) || "The declaration was not accepted.");
    } finally {
      if (dialogRef.current === dialog) setAccepting(false);
    }
  }

  async function startAnalysis(sample: SampleRow) {
    if (!canStartAnalysis({ submitting, reportUploading })) return;
    const dialog = dialogRef.current;
    setSubmitting(true);
    setSubmitError(null);
    try {
      // Omitted keys mean "inherit from settings", so a submission that
      // touches nothing sends the payload this page has always sent.
      const config: Record<string, unknown> = {};
      if (staticProvider) config.static_provider = staticProvider;
      if (profile) config.profile = profile;
      // What the analyst asks of the run, answered in the report; none sends nothing.
      const questions = questionsFromText(questionsText);
      if (questions.length > 0) config.questions = questions;
      // Sent as typed, never trimmed: the sandbox starts the sample with them.
      if (launchArguments.trim()) config.sandbox_launch_arguments = launchArguments;
      if (attachedReport) {
        config.sandbox_report_id = attachedReport.id;
        config.sandbox_provider = "upload";
      } else if (sandboxProvider) {
        config.sandbox_provider = sandboxProvider;
      }
      const job = await api.createJob(
        sample.id,
        Object.keys(config).length > 0 ? config : undefined
      );
      holdJobTools(job.id, job.unavailable_tools);
      if (dialogRef.current !== dialog) {
        // The dialog was closed meanwhile: said here, the page stays put.
        setToast(`Analysis of ${sample.filename} started. ${jobToolsNotice(job.unavailable_tools)}`.trim());
        return;
      }
      // Straight to the conversation, which is where a run is watched. A
      // client-side push rather than a document load: the store, the session
      // and the socket all survive it.
      router.push(`/analysis/${job.id}/evidence/conversation`);
    } catch (err) {
      // The API's own sentence, shown as it was written: an unknown profile, a
      // disabled analyst, or a model whose probe has not passed — each names
      // what to fix and where, and rewording them here would lose that.
      const message = getErrorMessage(err) || "Failed to start analysis.";
      if (dialogRef.current !== dialog) {
        setActionError(`The analysis of ${sample.filename} was not started: ${message}`);
        return;
      }
      setSubmitError(message);
      setSubmitting(false);
    }
  }
  const advancedCount = advancedChoices({
    staticProvider,
    sandboxProvider,
    profile,
    questions: questionsFromText(questionsText),
    launchArguments,
    attachedReport: attachedReport !== null,
  });
  const searchParams = useSearchParams();
  const sampleParam = searchParams.get("sample");

  /* Fetch real samples on mount */
  useEffect(() => {
    (async () => {
      try {
        const res = await fetchAllPages((page, size) => api.getSamples(page, size));
        setSamples(res.items.map(mapSample));
      } catch (err) {
        setError(getErrorMessage(err) || "Failed to load samples.");
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(t);
  }, [toast]);

  /* Deep-link: open the detail modal when ?sample={id} is present. */
  useEffect(() => {
    if (!sampleParam) return;
    let cancelled = false;
    detailAsk.current += 1;
    const asked = detailAsk.current;
    (async () => {
      try {
        const detail = await api.getSample(sampleParam);
        if (cancelled || detailAsk.current !== asked || dialogOpenRef.current) return;
        setDetailTrigger(null);
        setDetailSample(detail);
      } catch (err) {
        if (!cancelled && detailAsk.current === asked) {
          setActionError(
            `Could not open the linked sample ${sampleParam.slice(0, 12)}: ${getErrorMessage(err)}`,
          );
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [sampleParam]);

  const handleUpload = useCallback(async (file: File) => {
    setUploading(true);
    setActionError(null);
    let uploaded: SampleRow;
    try {
      uploaded = mapSample(await api.uploadSample(file));
    } catch (err) {
      setActionError(`Upload failed: ${getErrorMessage(err) || "Unknown error"}`);
      return;
    } finally {
      setUploading(false);
    }
    // The file is stored whatever the list's own refresh answers.
    setSamples((rows) => [uploaded, ...rows.filter((row) => row.id !== uploaded.id)]);
    if (dialogOpenRef.current) {
      // What the reader has open, and typed into it, stays.
      setToast(`Uploaded ${file.name}. Choose Analyze on its row to start an analysis.`);
    } else {
      setToast(`Uploaded ${file.name}.`);
      // One drop, one dialog: the file just added is the one to analyse.
      openSubmitDialog(uploaded, dropZoneRef.current);
    }
    try {
      const res = await fetchAllPages((page, size) => api.getSamples(page, size));
      setSamples(res.items.map(mapSample));
    } catch (err) {
      setActionError(
        `${file.name} was uploaded, but the list could not be refreshed: ${getErrorMessage(err) || "Unknown error"}`,
      );
    }
  }, [openSubmitDialog]);

  /** Uploads the one file a drop or a choice can carry, and names what it leaves out. */
  const takeFiles = (files: readonly File[]) => {
    const [file, ...rest] = files;
    if (!file) {
      setNotUploaded("Nothing was uploaded: what was dropped holds no file.");
      return;
    }
    setNotUploaded(
      rest.length > 0
        ? `One file is uploaded at a time, and ${file.name} is taken. Not uploaded: ${rest.map((f) => f.name).join(", ")}.`
        : null,
    );
    void handleUpload(file);
  };

  const onDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    takeFiles(Array.from(e.dataTransfer.files));
  };

  if (loading) {
    return (
      <div className="animate-pulse space-y-6">
        <div className="h-32 bg-bg-surface border border-border rounded" />
        <div className="bg-bg-surface border border-border rounded">
          <div className="h-10 border-b border-border" />
          <div className="p-4 space-y-3">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="h-10 bg-bg-active rounded" />
            ))}
          </div>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div role="alert" className="p-4 text-sm text-status-red bg-status-red/10 border border-status-red/20 rounded">
        {error}
      </div>
    );
  }

  return (
    <div>
      <h1 className="sr-only">Samples</h1>
      {actionError && (
        <div
          role="alert"
          className="mb-4 text-xs text-status-red bg-status-red/10 border border-status-red/20 rounded px-2 py-1.5"
        >
          {actionError}
        </div>
      )}
      {notUploaded && (
        <div
          role="status"
          className="mb-4 text-xs text-status-orange bg-status-orange/10 border border-status-orange/20 rounded px-2 py-1.5 break-words"
        >
          {notUploaded}
        </div>
      )}
      {toast && (
        <div className="mb-4 text-xs text-status-green bg-status-green/10 border border-status-green/20 rounded px-2 py-1.5">
          {toast}
        </div>
      )}

      {/* Upload area. The visible zone is the button, because it was a bare
          `div onClick` with the real control hidden by `display:none` — which
          takes the input out of the accessibility tree as well as out of the
          page, so the only way to add a sample was a mouse (WCAG 2.1.1,
          4.1.2). The input keeps its place in the tree and is hidden the way
          a visually-hidden control is hidden. */}
      <button
        ref={dropZoneRef}
        type="button"
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={onDrop}
        onClick={() => fileRef.current?.click()}
        className={`mb-6 w-full border border-dashed rounded p-6 text-center ${
          dragOver
            ? "border-accent bg-accent/5"
            : "border-border hover:border-text-muted"
        }`}
      >
        <Upload size={18} aria-hidden="true" className="mx-auto mb-2 text-text-muted" />
        <span className="block text-sm text-text-primary">
          {uploading
            ? "Uploading..."
            : "Drop a file here or choose one to analyse"}
        </span>
        <span className="block text-xs text-text-muted mt-1">
          Executables, mobile apps, scripts, documents, archives. The file is uploaded and its analysis opens.
        </span>
      </button>
      <input
        ref={fileRef}
        type="file"
        aria-label="Sample to upload"
        className="sr-only"
        onChange={(e) => {
          const files = Array.from(e.target.files ?? []);
          // Cleared, so the same file can be chosen again after a failure.
          e.target.value = "";
          if (files.length > 0) takeFiles(files);
        }}
      />

      {/* Samples Table */}
      <div className="bg-bg-surface border border-border rounded">
        <div className="px-4 py-3 border-b border-border">
          <h2 className="text-xs font-medium text-text-primary uppercase tracking-wider">
            Samples &mdash; {countLabel(samples.length, "file")}
          </h2>
        </div>
        {samples.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-text-muted">
            No samples uploaded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-border">
                  <th scope="col" className="text-left text-xs text-text-muted font-normal px-4 py-2 uppercase tracking-wider">Filename</th>
                  <th scope="col" className="text-left text-xs text-text-muted font-normal px-4 py-2 uppercase tracking-wider">SHA256</th>
                  <th scope="col" className="text-left text-xs text-text-muted font-normal px-4 py-2 uppercase tracking-wider w-24">Size</th>
                  <th scope="col" className="text-left text-xs text-text-muted font-normal px-4 py-2 uppercase tracking-wider w-36">Uploaded</th>
                  <th scope="col" className="text-left text-xs text-text-muted font-normal px-4 py-2 uppercase tracking-wider w-32">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-light">
                {visibleRows(samples, shown).visible.map((s) => (
                  <tr key={s.id} className="hover:bg-bg-hover">
                    <td className="px-4 py-2.5">
                      <span className="text-sm text-text-primary">{s.filename}</span>
                    </td>
                    <td className="px-4 py-2.5">
                      {/* For a sample named after its hash the two cells held
                          the same value, the second of them cut short for no
                          reason. */}
                      {isNamedAfterItsHash(s) ? (
                        <span className="text-xs text-text-muted">same as the filename</span>
                      ) : (
                        <code
                          className="text-xs text-text-secondary font-mono"
                          title={s.sha256}
                        >
                          {s.sha256.slice(0, 16)}…
                        </code>
                      )}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className="text-xs text-text-secondary">{formatBytes(s.file_size)}</span>
                    </td>
                    <td className="px-4 py-2.5">
                      <span className="text-xs text-text-secondary">{formatDateTime(s.created_at)}</span>
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex gap-1.5">
                        <button
                          onClick={async (e) => {
                            const opener = e.currentTarget;
                            detailAsk.current += 1;
                            const asked = detailAsk.current;
                            setActionError(null);
                            try {
                              const detail = await api.getSample(s.id);
                              if (detailAsk.current !== asked || dialogOpenRef.current) return;
                              setDetailTrigger(opener);
                              setDetailSample(detail);
                            } catch (err) {
                              if (detailAsk.current !== asked) return;
                              setActionError(getErrorMessage(err) || "Failed to load sample details.");
                            }
                          }}
                          className={buttonClass("ghost", "sm")}
                        >
                          Details
                        </button>
                        {/* Secondary on every row: the page's one primary
                            action is the dialog's Start analysis. */}
                        <button
                          onClick={(e) => {
                            setActionError(null);
                            openSubmitDialog(s, e.currentTarget);
                          }}
                          className={buttonClass("secondary", "sm")}
                        >
                          Analyze
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <ShowMoreRows shown={Math.min(shown, samples.length)} total={samples.length} onShow={setShown} />
          </div>
        )}
      </div>

      {/* Sample Detail Modal */}
      {detailSample && (
        <DialogPanel
          titleId="sample-detail-title"
          title="Sample Details"
          onClose={() => setDetailSample(null)}
          returnFocusTo={detailTrigger}
        >
          <div className="space-y-3">
            <div>
              <span className="text-text-muted uppercase tracking-wider">Filename</span>
              <p className="text-text-primary mt-0.5">{detailSample.original_filename}</p>
            </div>
            <div>
              <span className="text-text-muted uppercase tracking-wider">SHA-256</span>
              <code className="block text-text-secondary font-mono mt-0.5 break-all">{detailSample.sha256}</code>
            </div>
            {detailSample.md5 && (
              <div>
                <span className="text-text-muted uppercase tracking-wider">MD5</span>
                <code className="block text-text-secondary font-mono mt-0.5 break-all">{detailSample.md5}</code>
              </div>
            )}
            <div className="flex gap-6">
              <div>
                <span className="text-text-muted uppercase tracking-wider">Size</span>
                <p className="text-text-primary mt-0.5">{formatBytes(detailSample.file_size_bytes)}</p>
              </div>
              {detailSample.mime_type && (
                <div>
                  <span className="text-text-muted uppercase tracking-wider">MIME Type</span>
                  <p className="text-text-primary mt-0.5">{detailSample.mime_type}</p>
                </div>
              )}
            </div>
            <div>
              <span className="text-text-muted uppercase tracking-wider">Uploaded</span>
              <p className="text-text-primary mt-0.5">{formatDateTime(detailSample.uploaded_at)}</p>
            </div>
          </div>
        </DialogPanel>
      )}

      {/* Submit-analysis dialog */}
      {submitFor && (
        <DialogPanel
          titleId="submit-analysis-title"
          title={`Analyze ${submitFor.filename}`}
          onClose={closeSubmitDialog}
          initialFocus={startRef}
          returnFocusTo={submitTrigger}
          footer={
            <>
              <Button variant="secondary" size="sm" onClick={closeSubmitDialog}>
                Cancel
              </Button>
              <button
                ref={startRef}
                type="button"
                data-variant="primary"
                disabled={!canStartAnalysis({ submitting, reportUploading })}
                onClick={() => startAnalysis(submitFor)}
                className={buttonClass("primary", "sm")}
              >
                Start analysis
              </button>
            </>
          }
        >
          <div className="space-y-4">
            {submitError && (
              <div
                role="alert"
                className="text-status-red bg-status-red/10 border border-status-red/20 rounded px-2 py-1.5"
              >
                {submitError}
              </div>
            )}

            <p className="text-sm text-text-secondary">
              {advancedCount === 0
                ? "The analysis runs with the platform's default providers and analyst team."
                : `The analysis runs with ${advancedCount === 1 ? "the choice" : `the ${advancedCount} choices`} made under Advanced.`}
            </p>

            <div>
              <button
                type="button"
                aria-expanded={advancedOpen}
                aria-controls="submit-advanced"
                onClick={() => setAdvancedOpen((v) => !v)}
                className="flex items-center gap-1 text-xs font-medium text-text-primary hover:underline"
              >
                <ChevronRight aria-hidden="true" className={`h-3.5 w-3.5 ${advancedOpen ? "rotate-90" : ""}`} />
                Advanced
                {advancedCount > 0 && <span className="font-normal text-text-muted">· {advancedCount} set</span>}
              </button>
              <p className="mt-0.5 pl-[18px] text-text-muted">Providers, analyst team, questions, launch arguments and a sandbox report.</p>
            </div>

            <div id="submit-advanced" hidden={!advancedOpen} className="space-y-4 border-l-2 border-border-light pl-3">
            <div>
              <label htmlFor="static-provider" className="block text-text-muted uppercase tracking-wider mb-1">
                Static provider
              </label>
              <select
                id="static-provider"
                value={staticProvider}
                onChange={(e) => setStaticProvider(e.target.value)}
                className="w-full border border-border rounded px-2 py-1.5 bg-bg-surface text-text-primary"
              >
                <option value="">Inherit from settings</option>
                {staticProviders.map((p) => (
                  <option key={p} value={p}>{providerLabel(p, staticTitles)}</option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="sandbox-provider" className="block text-text-muted uppercase tracking-wider mb-1">
                Sandbox provider
              </label>
              <select
                id="sandbox-provider"
                value={sandboxProvider}
                onChange={(e) => setSandboxProvider(e.target.value)}
                disabled={!!attachedReport}
                className="w-full border border-border rounded px-2 py-1.5 bg-bg-surface text-text-primary disabled:opacity-50"
              >
                <option value="">Inherit from settings</option>
                {sandboxProviders.map((p) => (
                  <option key={p} value={p}>{providerLabel(p, sandboxTitles)}</option>
                ))}
              </select>
              {attachedReport && (
                <p className="text-text-muted mt-1">
                  Sandbox: upload (from the attached report)
                </p>
              )}
            </div>

            <div>
              <label htmlFor="agent-profile" className="block text-text-muted uppercase tracking-wider mb-1">
                Profile
              </label>
              <select
                id="agent-profile"
                value={profile}
                onChange={(e) => setProfile(e.target.value)}
                className="w-full border border-border rounded px-2 py-1.5 bg-bg-surface text-text-primary"
              >
                <option value="">Inherit from settings</option>
                {profiles.map((p) => (
                  <option key={p} value={p}>{profileLabel(p)}</option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="job-questions" className="block text-text-muted uppercase tracking-wider mb-1">
                Questions for this run
              </label>
              <textarea
                id="job-questions"
                value={questionsText}
                onChange={(e) => setQuestionsText(e.target.value)}
                rows={3}
                placeholder="One question per line, e.g. What is the C2 address?"
                className="w-full border border-border rounded px-2 py-1.5 bg-bg-surface text-text-primary"
              />
              <p className="text-text-muted mt-1">
                The report answers each: established, partial, limited negative, not
                determinable from this run, or out of scope.
              </p>
            </div>

            <div>
              <label htmlFor="launch-arguments" className="block text-text-muted uppercase tracking-wider mb-1">
                Launch arguments
              </label>
              <input
                id="launch-arguments"
                type="text"
                value={launchArguments}
                onChange={(e) => setLaunchArguments(e.target.value)}
                maxLength={1024}
                spellCheck={false}
                autoComplete="off"
                placeholder="e.g. --password <value>"
                className="w-full border border-border rounded px-2 py-1.5 bg-bg-surface text-text-primary font-mono"
              />
              <p className="text-text-muted mt-1">
                What the sandbox starts the sample with, as typed after the program&apos;s name.
                The report says whether the sandbox could pass them.
              </p>
            </div>

            <div>
              <label htmlFor="sandbox-report" className="block text-text-muted uppercase tracking-wider mb-1">
                Attach sandbox report
              </label>
              <input
                id="sandbox-report"
                ref={reportFileRef}
                type="file"
                accept=".json,.json.gz"
                onChange={handleReportChange}
                disabled={reportUploading}
                className="sr-only"
              />
              <button
                type="button"
                disabled={reportUploading}
                onClick={() => reportFileRef.current?.click()}
                className="px-2.5 py-1.5 text-xs border border-border text-text-secondary rounded hover:bg-bg-hover disabled:text-text-disabled"
              >
                Choose a report file
              </button>
              {reportUploading && (
                <p className="text-text-muted mt-1">Uploading...</p>
              )}
              {reportError && (
                <p className="text-status-red mt-1">{reportError}</p>
              )}
              {attachedReport && (
                <p className="text-text-secondary mt-1">
                  {attachedReport.format} · task {attachedReport.task_id ?? "unknown"}
                </p>
              )}
              {attachedReport && isUnread(attachedReport.format) && attachedReport.warning && (
                <div
                  role="status"
                  data-unread-warning
                  className="mt-2 text-status-orange bg-status-orange/10 border border-status-orange/20 rounded px-2 py-1.5"
                >
                  {attachedReport.warning}
                </div>
              )}
              {attachedReport &&
                !isUnread(attachedReport.format) &&
                !attachedReport.sample_sha256_match &&
                attachedReport.warning && (
                <div
                  role="alert"
                  className="mt-2 text-status-red bg-status-red/10 border border-status-red/20 rounded px-2 py-1.5"
                >
                  {attachedReport.warning}
                </div>
              )}
              {attachedReport && (() => {
                const proposal = readProposal(attachedReport.proposal);
                return proposal ? (
                  <ReportFormatProposal
                    key={attachedReport.id}
                    proposal={proposal}
                    busy={accepting}
                    error={acceptError}
                    canAccept={authUser?.role === "admin"}
                    onAccept={acceptProposal}
                  />
                ) : null;
              })()}
            </div>
            </div>
          </div>
        </DialogPanel>
      )}
    </div>
  );
}

/* useSearchParams requires a Suspense boundary for prerendering
   (missing-suspense-with-csr-bailout). */
export default function SamplesPage() {
  return (
    <Suspense fallback={null}>
      <SamplesPageContent />
    </Suspense>
  );
}
