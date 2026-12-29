import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Config } from "../../shared/config.js";
import type { Database } from "../../shared/db.js";
import { readLedger } from "../../shared/project-ledger.js";
import { getFinding, listFindings, reviewFinding, severityRank, summarizeFindings, type Finding, type ReviewAction } from "../../shared/findings.js";
import { parseScope, scopeSummary, type Scope } from "../../shared/scope.js";
import { atomicWrite } from "../../shared/fsutil.js";
import { codeForUrl } from "../../platforms/direct.js";
import { buildReports, type ReportBundle, type ReportOptions } from "../../report/build.js";
import { exportReports, type ExportResult } from "../../report/export.js";
import { syncWorkspaceFindings, verifyWorkspaceFindings } from "../finding-verifier.js";
import * as workspace from "./workspace.js";

export type ProjectWorkspace = { code: string; name: string; workspace: string; kind: string };

/** All task workspaces that belong to a project (from the ledger and job history). */
export function projectWorkspaces(cfg: Config, db: Database, projectId: string): ProjectWorkspace[] {
  const out = new Map<string, ProjectWorkspace>();
  for (const task of workspace.listTasks(cfg, projectId)) {
    const kind = String(task.kind || "url");
    let code = String(task.code || "").trim();
    if (!code && kind === "url") {
      try { code = codeForUrl(String(task.url || "")); } catch { code = ""; }
    }
    if (!code) continue;
    const ws = workspace.challengeWorkspace(cfg, code, projectId);
    out.set(ws, { code, name: String(task.name || code), workspace: ws, kind });
  }
  try {
    for (const job of db.listJobsForProject(projectId)) {
      const ws = String(job.workspace_path || "");
      const code = String(job.unique_code || "");
      if (!ws || out.has(ws)) continue;
      out.set(ws, { code, name: code, workspace: ws, kind: String(job.job_kind || "job") });
    }
  } catch {
    /* ignore job history failures */
  }
  return [...out.values()].filter(item => existsSync(item.workspace));
}

export type ProjectFinding = Finding & { task_code: string; workspace: string };

function statusRank(status: string): number {
  const order = ["verified", "retest_pending", "candidate", "duplicate", "false_positive"];
  const index = order.indexOf(status);
  return index < 0 ? order.length : index;
}

export function projectFindings(cfg: Config, db: Database, projectId: string): ProjectFinding[] {
  const items: ProjectFinding[] = [];
  for (const item of projectWorkspaces(cfg, db, projectId)) {
    for (const finding of listFindings(item.workspace)) {
      items.push({ ...finding, task_code: item.code, workspace: item.workspace });
    }
  }
  items.sort((a, b) => severityRank(b.severity) - severityRank(a.severity)
    || statusRank(a.status) - statusRank(b.status)
    || a.id.localeCompare(b.id));
  return items;
}

function locateFinding(cfg: Config, db: Database, projectId: string, id: string): { finding: Finding; workspace: string; code: string } | null {
  for (const item of projectWorkspaces(cfg, db, projectId)) {
    const finding = getFinding(item.workspace, id);
    if (finding) return { finding, workspace: item.workspace, code: item.code };
  }
  return null;
}

export function projectFinding(cfg: Config, db: Database, projectId: string, id: string): ProjectFinding | null {
  const found = locateFinding(cfg, db, projectId, id);
  return found ? { ...found.finding, task_code: found.code, workspace: found.workspace } : null;
}

export function reviewProjectFinding(
  cfg: Config,
  db: Database,
  projectId: string,
  id: string,
  action: ReviewAction,
  opts: { note?: string; duplicate_of?: string | null } = {},
): { ok: boolean; finding?: ProjectFinding; error?: string } {
  const found = locateFinding(cfg, db, projectId, id);
  if (!found) return { ok: false, error: "finding not found" };
  try {
    const updated = reviewFinding(found.workspace, id, action, opts);
    try { syncWorkspaceFindings(db, found.workspace, { engagementId: projectId, taskId: found.code }); } catch { /* index best effort */ }
    return { ok: true, finding: { ...updated, task_code: found.code, workspace: found.workspace } };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}

export async function verifyProjectFindings(
  cfg: Config,
  db: Database,
  projectId: string,
): Promise<{ ok: boolean; workspaces: Array<{ code: string; verified: string[]; failed: string[]; skipped: string[]; errors: string[] }> }> {
  const checks = cfg.goal.checks || {};
  const results: Array<{ code: string; verified: string[]; failed: string[]; skipped: string[]; errors: string[] }> = [];
  for (const item of projectWorkspaces(cfg, db, projectId)) {
    const res = await verifyWorkspaceFindings(item.workspace, checks, {});
    try { syncWorkspaceFindings(db, item.workspace, { engagementId: projectId, taskId: item.code }); } catch { /* ignore */ }
    results.push({ code: item.code, ...res });
  }
  return { ok: true, workspaces: results };
}

export function projectFindingsSummary(cfg: Config, db: Database, projectId: string) {
  return summarizeFindings(projectFindings(cfg, db, projectId));
}

export function projectAssets(db: Database, projectId: string): Record<string, unknown>[] {
  try { return db.listAssets(projectId); } catch { return []; }
}

export function getProjectScope(cfg: Config, projectId: string): { scope: Scope; summary: string; configured: boolean } {
  const project = readLedger(cfg).projects.find(p => String(p.id || "") === projectId) as Record<string, unknown> | undefined;
  const scope = parseScope(project?.scope);
  const configured = scope.in_scope.length + scope.out_of_scope.length + scope.oast.length > 0;
  return { scope, summary: scopeSummary(scope), configured };
}

export function saveProjectScope(
  cfg: Config,
  db: Database,
  projectId: string,
  payload: Record<string, unknown>,
): { ok: boolean; error?: string; scope?: Scope; summary?: string; synced?: number } {
  const raw = payload.scope !== undefined ? payload.scope : payload;
  let scope: Scope;
  try {
    scope = parseScope(raw);
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
  const rec = workspace.setProjectScope(cfg, projectId, scope);
  if (!rec) return { ok: false, error: "project not found" };
  let synced = 0;
  for (const item of projectWorkspaces(cfg, db, projectId)) {
    try {
      atomicWrite(join(item.workspace, "scope.json"), JSON.stringify(scope, null, 2) + "\n");
      synced += 1;
    } catch {
      /* best effort */
    }
  }
  try { db.setEngagementScope(projectId, scope, String(rec.name || projectId)); } catch { /* index best effort */ }
  return { ok: true, scope, summary: scopeSummary(scope), synced };
}

export function buildProjectReport(
  cfg: Config,
  db: Database,
  projectId: string,
  opts: ReportOptions = {},
): { ok: boolean; error?: string; report?: ReportBundle } {
  const workspaces = projectWorkspaces(cfg, db, projectId).map(item => item.workspace);
  if (!workspaces.length) return { ok: false, error: "project has no workspaces" };
  return { ok: true, report: buildReports(workspaces, opts) };
}

export function exportProjectReport(
  cfg: Config,
  db: Database,
  projectId: string,
  opts: ReportOptions & { format?: "dir" | "tar.gz" } = {},
): { ok: boolean; error?: string; result?: ExportResult } {
  const workspaces = projectWorkspaces(cfg, db, projectId).map(item => item.workspace);
  if (!workspaces.length) return { ok: false, error: "project has no workspaces" };
  const root = workspace.projectRootDir(cfg, projectId);
  if (!root) return { ok: false, error: "bad project id" };
  const result = exportReports(workspaces, { ...opts, outDir: join(root, "report") });
  return { ok: true, result };
}
