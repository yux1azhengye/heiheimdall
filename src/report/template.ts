import type { Finding, FindingSeverity } from "../shared/findings.js";
import type { Scope } from "../shared/scope.js";

export type ReportFinding = Finding & { task?: string };

export type ReportTask = {
  code: string;
  name: string;
  workspace: string;
  targets: string[];
  description: string;
};

export type ReportData = {
  schema_version: number;
  generated_at: string;
  lang: "zh" | "en";
  title: string;
  tasks: ReportTask[];
  scope: Scope | null;
  summary: {
    total: number;
    verified: number;
    candidate: number;
    duplicate: number;
    false_positive: number;
    retest_pending: number;
    by_severity: Record<FindingSeverity, number>;
    verified_by_severity: Record<FindingSeverity, number>;
    evidence_refs: number;
    structured_evidence: number;
    flags_recorded: number;
  };
  findings: ReportFinding[];
  assets: Array<{ host: string; port: number | null; protocol: string | null; service: string | null }>;
  evidence_by_protocol: Record<string, number>;
  limitations: string[];
};

const SEVERITY_ORDER: FindingSeverity[] = ["critical", "high", "medium", "low", "info"];

function isoTime(ts: number): string {
  try {
    return new Date(ts).toISOString().replace("T", " ").slice(0, 19) + "Z";
  } catch {
    return String(ts);
  }
}

function codeBlock(text: string): string {
  return "```bash\n" + String(text || "").replace(/```/g, "'''") + "\n```";
}

function statusLabel(status: string, zh: boolean): string {
  const map: Record<string, [string, string]> = {
    verified: ["已验证", "verified"],
    candidate: ["待验证", "candidate"],
    retest_pending: ["待复测", "retest pending"],
    duplicate: ["重复", "duplicate"],
    false_positive: ["误报", "false positive"],
  };
  const item = map[status] || [status, status];
  return zh ? item[0] : item[1];
}

export function renderReportMarkdown(data: ReportData): string {
  const zh = data.lang !== "en";
  const t = (zhText: string, enText: string) => (zh ? zhText : enText);
  const lines: string[] = [];
  lines.push(`# ${data.title}`, "");
  lines.push(`- ${t("生成时间", "Generated at")}: ${data.generated_at}`);
  for (const task of data.tasks) {
    lines.push(`- ${t("任务", "Task")}: ${task.code || "-"}${task.name && task.name !== task.code ? ` (${task.name})` : ""}`);
    if (task.targets.length) lines.push(`- ${t("目标", "Targets")}: ${task.targets.join(", ")}`);
  }
  if (data.tasks.length > 1) lines.push(`- ${t("任务数", "Tasks")}: ${data.tasks.length}`);
  lines.push("");

  lines.push(`## 1. ${t("执行摘要", "Executive summary")}`, "");
  lines.push(`| ${t("指标", "Metric")} | ${t("数量", "Count")} |`);
  lines.push("| --- | --- |");
  lines.push(`| ${t("发现总数", "Findings total")} | ${data.summary.total} |`);
  lines.push(`| ${t("已验证", "Verified")} | ${data.summary.verified} |`);
  lines.push(`| ${t("待验证（候选）", "Candidate")} | ${data.summary.candidate} |`);
  lines.push(`| ${t("待复测", "Retest pending")} | ${data.summary.retest_pending} |`);
  lines.push(`| ${t("重复", "Duplicate")} | ${data.summary.duplicate} |`);
  lines.push(`| ${t("误报", "False positive")} | ${data.summary.false_positive} |`);
  lines.push(`| ${t("证据引用", "Evidence refs")} | ${data.summary.evidence_refs} |`);
  lines.push(`| ${t("结构化证据", "Structured evidence")} | ${data.summary.structured_evidence} |`);
  lines.push("");
  const sevLine = SEVERITY_ORDER.map(s => `${s} ${data.summary.by_severity[s] || 0}`).join(" / ");
  const verifiedSevLine = SEVERITY_ORDER.map(s => `${s} ${data.summary.verified_by_severity[s] || 0}`).join(" / ");
  lines.push(`- ${t("严重级别分布", "By severity")}: ${sevLine}`);
  lines.push(`- ${t("已验证分布", "Verified by severity")}: ${verifiedSevLine}`);
  lines.push("");

  lines.push(`## 2. ${t("授权范围", "Authorized scope")}`, "");
  if (data.scope) {
    lines.push(`- in_scope: ${data.scope.in_scope.join(", ") || "(none)"}`);
    lines.push(`- out_of_scope: ${data.scope.out_of_scope.join(", ") || "(none)"}`);
    lines.push(`- oast: ${data.scope.oast.join(", ") || "(none)"}`);
    lines.push(`- mode: ${data.scope.mode}`);
  } else {
    lines.push(t("未配置 scope（默认不限制；仅限授权目标）。", "No scope configured (unrestricted; authorized targets only)."));
  }
  lines.push("");

  lines.push(`## 3. ${t("发现详情", "Findings")}`, "");
  if (!data.findings.length) {
    lines.push(t("暂无发现记录。", "No findings recorded."), "");
  }
  data.findings.forEach((finding, index) => {
    lines.push(`### 3.${index + 1} [${finding.severity.toUpperCase()}] ${finding.title}`, "");
    lines.push(`- ${t("状态", "Status")}: ${statusLabel(finding.status, zh)} (${finding.status})`);
    lines.push(`- ${t("分类", "Category")}: ${finding.category}`);
    lines.push(`- ${t("置信度", "Confidence")}: ${finding.confidence}`);
    lines.push(`- ${t("资产", "Asset")}: ${finding.asset.target}${finding.asset.endpoint ? ` (${finding.asset.host}${finding.asset.port ? `:${finding.asset.port}` : ""}${finding.asset.endpoint})` : ""}`);
    lines.push(`- ID: ${finding.id}${finding.task ? ` · ${t("任务", "Task")}: ${finding.task}` : ""}`);
    lines.push(`- ${t("证据引用", "Evidence refs")}: ${finding.evidence_refs.join(", ") || "-"}`);
    const verifier = finding.verifier;
    if (verifier && (verifier.check_id || verifier.verified_at)) {
      const parts = [
        verifier.check_id || "-",
        verifier.exit_code == null ? "" : `exit ${verifier.exit_code}`,
        verifier.verified_at ? isoTime(verifier.verified_at) : "",
        verifier.assurance || "",
      ].filter(Boolean);
      lines.push(`- ${t("验证", "Verification")}: ${parts.join(" · ")}`);
    }
    lines.push("");
    if (finding.reproduction.command) {
      lines.push(t("**复现**", "**Reproduction**"), "");
      lines.push(codeBlock(finding.reproduction.command), "");
    }
    if (finding.reproduction.expected) lines.push(`- ${t("预期结果", "Expected")}: ${finding.reproduction.expected}`);
    if (finding.reproduction.observed) lines.push(`- ${t("实际结果", "Observed")}: ${finding.reproduction.observed}`);
    if (finding.notes) lines.push(`- ${t("备注", "Notes")}: ${finding.notes.replace(/\r?\n/g, " / ")}`);
    lines.push("");
  });

  lines.push(`## 4. ${t("附录", "Appendix")}`, "");
  lines.push(`### 4.1 ${t("资产与证据", "Assets and evidence")}`, "");
  if (data.assets.length) {
    lines.push(`| host | port | protocol |`);
    lines.push("| --- | --- | --- |");
    for (const asset of data.assets.slice(0, 100)) lines.push(`| ${asset.host} | ${asset.port ?? ""} | ${asset.protocol ?? ""} |`);
  } else {
    lines.push(t("暂无资产记录。", "No assets recorded."));
  }
  lines.push("");
  const protocols = Object.entries(data.evidence_by_protocol);
  lines.push(protocols.length
    ? `- ${t("结构化证据分布", "Structured evidence")}: ${protocols.map(([p, n]) => `${p} ${n}`).join(" / ")}`
    : t("- 结构化证据：0（未启用证据总线）", "- Structured evidence: 0 (evidence bus not enabled)"));
  lines.push(`- ${t("已记录 flag 候选", "Recorded flag candidates")}: ${data.summary.flags_recorded}`);
  lines.push("");
  lines.push(`### 4.2 ${t("说明", "Notes")}`, "");
  for (const item of data.limitations) lines.push(`- ${item}`);
  lines.push("");
  return lines.join("\n");
}
