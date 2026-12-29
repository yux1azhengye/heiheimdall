import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Database } from "../shared/db.js";
import type { GoalCheck } from "../shared/goal.js";
import { applyVerifierResult, listFindings, type Finding } from "../shared/findings.js";
import { checkTarget, loadScope } from "../shared/scope.js";
import { atomicWrite } from "../shared/fsutil.js";
import { runGoalCheck } from "./goal-controller.js";

export type VerifyWorkspaceResult = { verified: string[]; failed: string[]; skipped: string[]; errors: string[] };

/** Pick the registered check for a finding: explicit id, then `finding_<category>`, then `finding`. */
export function resolveVerifierCheck(finding: Finding, checks: Record<string, GoalCheck>): { id: string; check: GoalCheck } | null {
  const candidates = [finding.verifier.check_id, `finding_${finding.category}`, "finding"].filter(Boolean) as string[];
  for (const id of candidates) {
    const check = checks[id];
    if (check) return { id, check };
  }
  return null;
}

/**
 * Run registered verifiers for candidate/retest_pending findings in a workspace.
 * A verifier is a `goal.checks` command (exit 0 = verified); candidate data is
 * passed on stdin as JSON. Scope mode=block refuses targets outside scope.
 */
export async function verifyWorkspaceFindings(
  workspace: string,
  checks: Record<string, GoalCheck>,
  opts: { signal?: AbortSignal; now?: () => number; maxAttempts?: number } = {},
): Promise<VerifyWorkspaceResult> {
  const out: VerifyWorkspaceResult = { verified: [], failed: [], skipped: [], errors: [] };
  const findings = listFindings(workspace);
  const scope = loadScope(workspace);
  const signal = opts.signal ?? new AbortController().signal;
  for (const finding of findings) {
    if (finding.status !== "candidate" && finding.status !== "retest_pending") continue;
    if (finding.verifier.exhausted) { out.skipped.push(finding.id); continue; }
    const resolved = resolveVerifierCheck(finding, checks);
    if (!resolved) { out.skipped.push(finding.id); continue; }
    if (scope && !checkTarget(scope, finding.asset.target).allowed) {
      out.skipped.push(finding.id);
      out.errors.push(`${finding.id}: out_of_scope`);
      continue;
    }
    if (signal.aborted) { out.skipped.push(finding.id); continue; }
    const at = opts.now?.() ?? Date.now();
    try {
      const passed = await runGoalCheck(resolved.check, workspace, {
        finding_id: finding.id,
        workspace,
        finding,
      }, signal);
      const updated = applyVerifierResult(workspace, finding.id, {
        check_id: resolved.id,
        passed,
        exit_code: passed ? 0 : 1,
        error: passed ? null : "verifier exited non-zero",
        at,
      }, { maxAttempts: opts.maxAttempts });
      (passed ? out.verified : out.failed).push(updated.id);
    } catch (error) {
      if (signal.aborted) { out.skipped.push(finding.id); continue; }
      try {
        const updated = applyVerifierResult(workspace, finding.id, {
          check_id: resolved.id,
          passed: false,
          exit_code: null,
          error: error instanceof Error ? error.message : String(error),
          at,
        }, { maxAttempts: opts.maxAttempts });
        out.failed.push(updated.id);
        out.errors.push(`${finding.id}: ${error instanceof Error ? error.message : String(error)}`);
      } catch (applyError) {
        out.errors.push(`${finding.id}: ${applyError instanceof Error ? applyError.message : String(applyError)}`);
      }
    }
  }
  return out;
}

/** Mirror workspace findings and assets into the SQLite index for the console. */
export function syncWorkspaceFindings(
  db: Database,
  workspace: string,
  opts: { engagementId: string; taskId: string; now?: number },
): { findings: number; assets: number } {
  const findings = listFindings(workspace);
  const now = opts.now ?? Date.now();
  const assetIds = new Set<string>();
  for (const finding of findings) {
    db.upsertFindingIndex({
      id: finding.id,
      engagementId: opts.engagementId,
      taskId: opts.taskId,
      findingKey: finding.dedupe_key,
      title: finding.title,
      category: finding.category,
      severity: finding.severity,
      status: finding.status,
      asset: finding.asset,
      evidenceRefs: finding.evidence_refs,
      verifier: finding.verifier,
      createdAt: finding.created_at,
      updatedAt: finding.updated_at,
    });
    if (opts.engagementId) {
      const protocol = finding.asset.target.startsWith("https://") ? "https" : finding.asset.target.startsWith("http://") ? "http" : null;
      assetIds.add(db.upsertAsset({
        engagementId: opts.engagementId,
        target: finding.asset.target,
        host: finding.asset.host,
        port: finding.asset.port,
        protocol,
        sourceTask: opts.taskId,
        status: finding.status === "verified" ? "finding" : "seen",
        at: now,
      }));
    }
  }
  return { findings: findings.length, assets: assetIds.size };
}

/** Cross-task seed: verified findings and known assets from the same engagement (<= 4KB). */
export function buildEngagementContext(
  db: Database,
  workspace: string,
  opts: { engagementId: string; taskId: string },
): string | null {
  if (!opts.engagementId) return null;
  const own = new Set(listFindings(workspace).map(f => f.id));
  const rows = db.listFindingIndex({ engagementId: opts.engagementId })
    .filter(row => String(row.status || "") === "verified" && !own.has(String(row.id || "")));
  const assets = db.listAssets(opts.engagementId).slice(0, 40);
  const lines: string[] = ["# Engagement context（跨任务复用；仅已验证结论）", ""];
  lines.push("## 已验证发现");
  if (!rows.length) lines.push("（暂无）");
  for (const row of rows.slice(0, 25)) {
    const asset = safeParse(row.asset_json) as { target?: string } | null;
    lines.push(`- [${String(row.severity || "medium")}] ${String(row.title || "")} @ ${asset?.target || "?"} (${String(row.id || "")})`);
  }
  lines.push("", "## 已知资产");
  if (!assets.length) lines.push("（暂无）");
  for (const asset of assets.slice(0, 30)) {
    const port = asset.port == null ? "" : `:${String(asset.port)}`;
    lines.push(`- ${String(asset.host || "")}${port} ${String(asset.protocol || "")} ${String(asset.service || "")}`.trim());
  }
  const text = lines.join("\n") + "\n";
  const bounded = text.length > 4000 ? text.slice(0, 3900) + "\n…(truncated)…\n" : text;
  try {
    atomicWrite(join(workspace, "engagement-context.md"), bounded);
  } catch {
    return null;
  }
  return bounded;
}

function safeParse(raw: unknown): unknown {
  try {
    return typeof raw === "string" ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

/** True when the workspace has at least one finding file (cheap existence check). */
export function workspaceHasFindings(workspace: string): boolean {
  return existsSync(join(workspace, "findings"));
}
