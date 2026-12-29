/**
 * How a strip of calls marks each one's outcome.
 *
 * A step the pipeline had nothing to call for (a lookup no server declares) is
 * an entry that says why, not a call that failed.
 */

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import ToolStrip from "@/components/conversation/ToolStrip";
import type { ConversationItem, ToolDetail } from "@/lib/conversation";

function call(id: string, tool: Partial<ToolDetail>): ConversationItem {
  return {
    id,
    kind: "tool_call",
    stage: "triage_pack",
    round: 0,
    speaker: "pipeline",
    displayName: "Pipeline",
    text: "",
    ts: "",
    claims: [],
    dissent: [],
    tool: { name: id, server: null, evidenceId: "", ok: false, durationMs: 0, summary: "", ...tool },
  };
}

function text(...calls: ConversationItem[]): string {
  const tone = { color: "red", wash: "red", ink: "red" };
  const props = { calls, jobId: "job", tone, defaultOpen: true };
  return renderToStaticMarkup(createElement(ToolStrip, props as never)).replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
}

describe("the mark of a call", () => {
  it("is 'not run' on a step with nothing to call for, and counts none as failed", () => {
    const said = text(call("look_up", { notRun: true }));
    expect(said).toContain("look_up not run");
    expect(said).not.toContain("failed");
  });

  it("stays 'failed' on a call that failed", () => {
    const said = text(call("look_up", { notRun: true }), call("strings", {}));
    expect(said).toContain("1 failed");
    expect(said).toContain("strings failed");
  });
});
