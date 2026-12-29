import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { listFindings, severityRank, summarizeFindings, type Finding } from "../shared/findings.js";
import { loadScope, type Scope } from "../shared/scope.js";
import { loadFlags } from "../shared/completion.js";
import { redactSecrets } from "./redact.js";
import { renderReportMarkdown, type ReportData, type ReportFinding } from "./template.js";

export type ReportOptions = { lang?: "zh" | "en"; title?: string; generatedAt?: number };
export type ReportBundle = { markdown: string; json: ReportData };

function readJson(path: string): Record<string, unknown> {
  try {
    const value = JSON.parse(readFileSync(path, "utf8")) as unknown;
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
  } catch {
    return {};
  }
}

function evidenceStats(workspace: string): { total: number; byProtocol: Record<string, number> } {
  const path = join(workspace, ".heimdall", "evidence", "evidence.jsonl");
  if (!existsSync(path)) return { total: 0, byProtocol: {} };
  const byProtocol: Record<string, number> = {};
  let total = 0;
  try {
    for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const row = JSON.parse(line) as Record<string, unknown>;
        total += 1;
        const protocol = String(row.protocol || "other");
        byProtocol[protocol] = (byProtocol[protocol] || 0) + 1;
      } catch {
        /* skip malformed evidence line */
      }
    }
  } catch {
    /* ignore unreadable evidence */
  }
  return { total, byProtocol };
}

function statusRank(status: string): number {
  const order = ["verified", "retest_pending", "candidate", "duplicate", "false_positive"];
  const index = order.indexOf(status);
  return index < 0 ? order.length : index;
}

function redactFinding(finding: ReportFinding): ReportFinding {
  return {
    ...finding,
    title: redactSecrets(finding.title),
    notes: redactSecrets(finding.notes),
    reproduction: {
      command: redactSecrets(finding.reproduction.command),
      expected: redactSecrets(finding.reproduction.expected),
      observed: redactSecrets(finding.reproduction.observed),
    },
  };
}

/** Build a deterministic report (no LLM calls) for one or more task workspaces. */
export function buildReports(workspaces: string[], opts: ReportOptions = {}): ReportBundle {
  const unique = [...new Set(workspaces.filter(Boolean))];
  const lang: "zh" | "en" = opts.lang === "en" ? "en" : "zh";
  const generatedAt = opts.generatedAt ?? Date.now();
  const tasks: ReportData["tasks"] = [];
  const allFindings: ReportFinding[] = [];
  let scope: Scope | null = null;
  let flagsRecorded = 0;
  let structuredEvidence = 0;
  const byProtocol: Record<string, number> = {};

  for (const workspace of unique) {
    const input = readJson(join(workspace, "input.json"));
    const code = String(input.unique_code || "");
    const rawTargets = [
      input.url,
      input.target,
      ...(Array.isArray(input.container_addr) ? input.container_addr : []),
    ].filter(Boolean).map(String);
    const targets = [...new Set(rawTargets)];
    tasks.push({
      code,
      name: String(input.name || input.title || code || workspace),
      workspace,
      targets,
      description: String(input.description || "").slice(0, 500),
    });
    if (!scope) scope = loadScope(workspace);
    const findings = listFindings(workspace);
    for (const finding of findings) allFindings.push({ ...finding, task: code || undefined });
    try {
      flagsRecorded += loadFlags(workspace).length;
    } catch {
      /* ignore malformed flags */
    }
    const ev = evidenceStats(workspace);
    structuredEvidence += ev.total;
    for (const [protocol, count] of Object.entries(ev.byProtocol)) byProtocol[protocol] = (byProtocol[protocol] || 0) + count;
  }

  const seen = new Set<string>();
  const findings = allFindings.filter(f => (seen.has(f.id) ? false : (seen.add(f.id), true)));
  findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity)
    || statusRank(a.status) - statusRank(b.status)
    || a.id.localeCompare(b.id));
  const summary = summarizeFindings(findings);
  const evidenceRefs = findings.reduce((n, f) => n + f.evidence_refs.length, 0);
  const assets = [...new Map(findings.map(f => {
    const protocol = f.asset.target.startsWith("https://") ? "https" : f.asset.target.startsWith("http://") ? "http" : null;
    return [`${f.asset.host}:${f.asset.port ?? ""}`, { host: f.asset.host, port: f.asset.port, protocol, service: null }];
  })).values()];

  const zh = lang !== "en";
  const safeFindings = findings.map(redactFinding);
  const data: ReportData = {
    schema_version: 1,
    generated_at: new Date(generatedAt).toISOString().replace("T", " ").slice(0, 19) + "Z",
    lang,
    title: opts.title || (zh ? "渗透测试报告" : "Penetration Test Report"),
    tasks,
    scope,
    summary: {
      total: summary.total,
      verified: summary.verified,
      candidate: summary.candidate,
      duplicate: summary.duplicate,
      false_positive: summary.false_positive,
      retest_pending: summary.retest_pending,
      by_severity: summary.by_severity,
      verified_by_severity: summary.verified_by_severity,
      evidence_refs: evidenceRefs,
      structured_evidence: structuredEvidence,
      flags_recorded: flagsRecorded,
    },
    findings: safeFindings,
    assets,
    evidence_by_protocol: byProtocol,
    limitations: zh
      ? [
          "本报告由 Heiheimdall 自动生成（确定性模板，未调用 LLM）。",
          "标记为 candidate（待验证）的条目尚未通过独立验证，仅供参考。",
          "证据引用中的 turn:N / receipt:... 指向任务工作区的执行记录，可按需回溯。",
          "敏感字段（Authorization/Cookie/密码/token）已脱敏。",
        ]
      : [
          "This report is generated deterministically by Heiheimdall (no LLM calls).",
          "Entries marked candidate are not independently verified yet.",
          "Evidence refs (turn:N / receipt:...) point to workspace execution records.",
          "Sensitive fields (Authorization/Cookie/password/token) are redacted.",
        ],
  };
  const markdown = redactSecrets(renderReportMarkdown(data));
  return { markdown, json: data };
}

export function buildReport(workspace: string, opts: ReportOptions = {}): ReportBundle {
  return buildReports([workspace], opts);
}

export function buildEngagementReport(workspaces: string[], opts: ReportOptions = {}): ReportBundle {
  return buildReports(workspaces, opts);
}
