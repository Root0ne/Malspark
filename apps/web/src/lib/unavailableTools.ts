/**
 * The tools a job would call that the host running their server cannot run.
 *
 * `POST /jobs` names them in its answer and no later read does, so they are
 * held here from that answer until the job's own page has said them.
 */

import type { UnavailableToolDTO } from "@/lib/api";

/** The manifest's code for a setting the operator left unset. */
const NOT_CONFIGURED = "not_configured";

export function notConfigured(tool: UnavailableToolDTO): boolean {
  return tool.manifest_code === NOT_CONFIGURED;
}

/** One tool as a line: `capa on analysis: <reason>. <remedy>`, with what it
 *  still answers when it answers something. A setting left unset is said to
 *  be not configured, the operator's to set, not a fault to fix. */
export function toolLine(tool: UnavailableToolDTO): string {
  const still = tool.still_answers ? ` It still answers ${tool.still_answers}.` : "";
  if (notConfigured(tool)) {
    const set = tool.remediation ? ` To use it: ${tool.remediation}.` : "";
    return `${tool.tool} on ${tool.server} is not configured: ${tool.reason}.${still}${set}`;
  }
  const remedy = tool.remediation ? ` To fix: ${tool.remediation}.` : "";
  return `${tool.tool} on ${tool.server}: ${tool.reason}.${still}${remedy}`;
}

/** What is said of the tools an accepted job goes on without, or `""` for none. */
export function jobToolsNotice(tools: readonly UnavailableToolDTO[] | null | undefined): string {
  if (!tools || tools.length === 0) return "";
  const what = tools.length === 1 ? "1 tool it would call is" : `${tools.length} tools it would call are`;
  return `The analysis was accepted, but ${what} not available. ${tools.map(toolLine).join(" ")}`;
}

const held = new Map<string, string>();

export function holdJobTools(jobId: string, tools: readonly UnavailableToolDTO[] | null | undefined): void {
  const notice = jobToolsNotice(tools);
  if (notice) held.set(jobId, notice);
}

export function heldJobTools(jobId: string): string {
  return held.get(jobId) ?? "";
}

export function forgetJobTools(jobId: string): void {
  held.delete(jobId);
}
