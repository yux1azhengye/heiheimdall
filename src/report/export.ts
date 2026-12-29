import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { listFindings } from "../shared/findings.js";
import { loadScope } from "../shared/scope.js";
import { buildReports, type ReportOptions } from "./build.js";
import { redactSecrets } from "./redact.js";

export type ExportOptions = ReportOptions & { format?: "dir" | "tar.gz"; outDir?: string };
export type ExportResult = { dir: string; bundle: string; files: string[]; archive: string | null };

/** Write report.md/json and a redacted evidence bundle for one or more workspaces; optionally pack a tar.gz. */
export function exportReports(workspaces: string[], opts: ExportOptions = {}): ExportResult {
  const unique = [...new Set(workspaces.filter(Boolean))];
  const base = unique[0] || process.cwd();
  const reportDir = opts.outDir || join(base, "report");
  const bundle = join(reportDir, "bundle");
  rmSync(bundle, { recursive: true, force: true });
  mkdirSync(join(bundle, "findings"), { recursive: true });
  const built = buildReports(unique, opts);
  writeFileSync(join(reportDir, "report.md"), built.markdown, "utf8");
  writeFileSync(join(reportDir, "report.json"), JSON.stringify(built.json, null, 2) + "\n", "utf8");
  writeFileSync(join(bundle, "report.md"), built.markdown, "utf8");
  writeFileSync(join(bundle, "report.json"), JSON.stringify(built.json, null, 2) + "\n", "utf8");
  const files = ["report.md", "report.json"];

  const seen = new Set<string>();
  let scope = null as ReturnType<typeof loadScope>;
  for (const workspace of unique) {
    for (const finding of listFindings(workspace)) {
      if (seen.has(finding.id)) continue;
      seen.add(finding.id);
      const safe = {
        ...finding,
        title: redactSecrets(finding.title),
        notes: redactSecrets(finding.notes),
        reproduction: {
          command: redactSecrets(finding.reproduction.command),
          expected: redactSecrets(finding.reproduction.expected),
          observed: redactSecrets(finding.reproduction.observed),
        },
      };
      writeFileSync(join(bundle, "findings", `${finding.id}.json`), JSON.stringify(safe, null, 2) + "\n", "utf8");
      files.push(`findings/${finding.id}.json`);
    }
    if (!scope) scope = loadScope(workspace);
    const evidence = join(workspace, ".heimdall", "evidence", "evidence.jsonl");
    if (existsSync(evidence)) {
      const name = unique.length > 1 ? `evidence-${unique.indexOf(workspace)}.jsonl` : "evidence.jsonl";
      mkdirSync(join(bundle, "evidence"), { recursive: true });
      writeFileSync(join(bundle, "evidence", name), redactSecrets(readFileSync(evidence, "utf8")), "utf8");
      files.push(`evidence/${name}`);
    }
    const turns = join(workspace, ".heimdall", "traffic", "turns.md");
    if (existsSync(turns)) {
      const text = readFileSync(turns, "utf8");
      const name = unique.length > 1 ? `transcript-${unique.indexOf(workspace)}.md` : "transcript.md";
      writeFileSync(join(bundle, name), redactSecrets(text.slice(-200_000)), "utf8");
      files.push(name);
    }
  }

  if (scope) {
    writeFileSync(join(bundle, "scope.json"), JSON.stringify(scope, null, 2) + "\n", "utf8");
    files.push("scope.json");
  }

  let archive: string | null = null;
  if ((opts.format ?? "dir") === "tar.gz") {
    const target = join(reportDir, "report.tar.gz");
    try {
      const result = spawnSync("tar", ["-czf", target, "-C", reportDir, "bundle"], { stdio: "ignore" });
      if (result.status === 0 && existsSync(target)) {
        archive = target;
        files.push("report.tar.gz");
      }
    } catch {
      /* tar unavailable: keep the directory bundle */
    }
  }
  return { dir: reportDir, bundle, files, archive };
}

export function exportReport(workspace: string, opts: ExportOptions = {}): ExportResult {
  return exportReports([workspace], opts);
}
