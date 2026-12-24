"use client";

import { useState } from "react";

import { outputPreview } from "./evidenceRows";

/** A tool's text, not data: shown as it was written, a page at a time. */
export default function OutputText({ text }: { text: string }) {
  const [full, setFull] = useState(false);
  const preview = outputPreview(text, full);
  return (
    <>
      <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded border border-border-light bg-bg-surface px-3 py-2 font-mono text-[11px] leading-5 text-text-secondary">
        {preview.text}
      </pre>
      {(preview.hidden > 0 || full) && (
        <button
          type="button"
          className="text-[11px] text-text-secondary hover:text-text-primary"
          onClick={() => setFull((value) => !value)}
        >
          {full ? "Show less" : `Show more (${preview.hidden} more characters)`}
        </button>
      )}
    </>
  );
}
