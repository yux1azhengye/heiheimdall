import { existsSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { atomicWrite } from "./fsutil.js";

export const FINDING_SCHEMA_VERSION = 1;
export const FINDING_ID_RE = /^F-\d{8}-\d{3,}(?:-[a-z0-9]{4})?$/;
export const FINDING_CATEGORY_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export const FINDING_EVIDENCE_RE = /^(turn:[1-9][0-9]*|receipt:[a-f0-9]{64}|input:task|input:hint|ev_[A-Za-z0-9_.-]{1,64}|system:spray-dict)$/;

export const FINDING_STATUSES = ["candidate", "verified", "duplicate", "false_positive", "retest_pending"] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];
export const FINDING_SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type FindingSeverity = (typeof FINDING_SEVERITIES)[number];
export const FINDING_CONFIDENCES = ["low", "medium", "high"] as const;
export type FindingConfidence = (typeof FINDING_CONFIDENCES)[number];
export type FindingActor = "solver" | "observer" | "operator" | "verifier";

export type FindingAsset = { target: string; host: string; port: number | null; endpoint: string | null };
export type FindingReproduction = { command: string; expected: string; observed: string };
export type FindingVerifierState = {
  check_id: string | null;
  exit_code: number | null;
  verified_at: number | null;
  assurance: string | null;
  attempts: number;
  exhausted: boolean;
  last_error: string | null;
};
export type Finding = {
  schema_version: number;
  id: string;
  title: string;
  category: string;
  severity: FindingSeverity;
  asset: FindingAsset;
  status: FindingStatus;
  confidence: FindingConfidence;
  evidence_refs: string[];
  reproduction: FindingReproduction;
  verifier: FindingVerifierState;
  dedupe_key: string;
  duplicate_of: string | null;
  created_by: string;
  created_at: number;
  updated_at: number;
  notes: string;
};

export type FindingInput = {
  title: string;
  category: string;
  severity?: string;
  confidence?: string;
  asset: { target: string; host?: string | null; port?: number | null; endpoint?: string | null };
  evidence_refs?: string[];
  reproduction?: Partial<FindingReproduction>;
  verifier_check_id?: string | null;
  dedupe_key?: string | null;
  notes?: string;
  id?: string | null;
};

export type FindingCandidate = {
  title: string;
  category: string;
  severity: string;
  confidence?: string;
  asset: { target: string; endpoint?: string | null; host?: string | null; port?: number | null };
  evidenceRefs: string[];
  reproduction: { command: string; expected: string; observed: string };
};

export class FindingError extends Error {}

export function findingsDir(workspace: string): string {
  return join(workspace, "findings");
}

export function findingPath(workspace: string, id: string): string {
  return join(findingsDir(workspace), `${id}.json`);
}

export function severityRank(severity: string): number {
  return Math.max(0, FINDING_SEVERITIES.indexOf(severity as FindingSeverity));
}

export function confidenceRank(confidence: string): number {
  return Math.max(0, FINDING_CONFIDENCES.indexOf(confidence as FindingConfidence));
}

function text(value: unknown, field: string, max: number, required = true): string {
  const out = String(value ?? "").replace(/\r\n/g, "\n").trim();
  if (required && !out) throw new FindingError(`${field} is required`);
  if (out.length > max) throw new FindingError(`${field} exceeds ${max} characters`);
  return out;
}

function parseTargetInfo(target: string): { host: string; port: number | null; endpoint: string | null } {
  const raw = target.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try {
      const url = new URL(raw);
      const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : url.protocol === "http:" ? 80 : null;
      return { host: url.hostname.toLowerCase(), port, endpoint: url.pathname || "/" };
    } catch {
      throw new FindingError(`asset.target is not a valid URL: ${raw}`);
    }
  }
  const withPort = /^([^\s:/]+):(\d{1,5})$/.exec(raw);
  if (withPort) return { host: withPort[1]!.toLowerCase(), port: Number(withPort[2]), endpoint: null };
  if (!raw || /\s/.test(raw)) throw new FindingError(`asset.target is not a valid host or URL: ${raw}`);
  return { host: raw.toLowerCase(), port: null, endpoint: null };
}

/** Normalize a URL path so ids/uuids/hex segments collapse to :id. */
export function normalizeEndpoint(endpoint: string | null | undefined): string {
  const raw = String(endpoint || "").split(/[?#]/)[0]!.trim();
  if (!raw) return "";
  const parts = raw.split("/").filter(Boolean).map(part => {
    if (/^\d+$/.test(part)) return ":id";
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(part)) return ":id";
    if (/^[0-9a-f]{8,}$/i.test(part)) return ":id";
    return part.toLowerCase();
  });
  return "/" + parts.join("/");
}

export function normalizeAsset(asset: FindingInput["asset"]): FindingAsset {
  const target = text(asset?.target, "asset.target", 500);
  const parsed = parseTargetInfo(target);
  const host = (asset.host ? String(asset.host).trim().toLowerCase() : parsed.host) || parsed.host;
  if (!host) throw new FindingError("asset.host is required");
  let port: number | null = parsed.port;
  if (asset.port !== undefined && asset.port !== null && String(asset.port) !== "") {
    port = Number(asset.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new FindingError("asset.port must be 1..65535");
  }
  const rawEndpoint = asset.endpoint !== undefined && asset.endpoint !== null && String(asset.endpoint).trim()
    ? String(asset.endpoint).trim()
    : parsed.endpoint;
  const endpoint = rawEndpoint ? normalizeEndpoint(rawEndpoint) || null : null;
  return { target, host, port, endpoint };
}

export function dedupeKey(category: string, asset: FindingAsset): string {
  return [category, asset.host, asset.port ?? "", asset.endpoint ?? ""].join(":");
}

function normalizeSeverity(value: unknown): FindingSeverity {
  const raw = String(value ?? "medium").trim().toLowerCase();
  return (FINDING_SEVERITIES as readonly string[]).includes(raw) ? raw as FindingSeverity : "medium";
}

function normalizeConfidence(value: unknown): FindingConfidence {
  const raw = String(value ?? "medium").trim().toLowerCase();
  return (FINDING_CONFIDENCES as readonly string[]).includes(raw) ? raw as FindingConfidence : "medium";
}

function normalizeRefs(refs: unknown): string[] {
  const list = Array.isArray(refs) ? refs : typeof refs === "string" ? refs.split(/[\s,]+/) : [];
  const out: string[] = [];
  for (const item of list) {
    const ref = String(item ?? "").trim();
    if (!ref) continue;
    if (!FINDING_EVIDENCE_RE.test(ref)) throw new FindingError(`invalid evidence ref: ${ref}`);
    if (!out.includes(ref)) out.push(ref);
  }
  return out.slice(0, 32);
}

function normalizeReproduction(raw: Partial<FindingReproduction> | undefined, required: boolean): FindingReproduction {
  const value = raw && typeof raw === "object" ? raw : {};
  const command = text(value.command, "reproduction.command", 2000, required);
  const expected = text(value.expected, "reproduction.expected", 1200, required);
  const observed = text(value.observed, "reproduction.observed", 1200, required);
  return { command, expected, observed };
}

function normalizeVerifierCheckId(value: unknown): string | null {
  const raw = String(value ?? "").trim();
  if (!raw) return null;
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/.test(raw)) throw new FindingError(`invalid verifier check id: ${raw}`);
  return raw;
}

export function validateFinding(raw: unknown): Finding {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new FindingError("finding must be an object");
  const doc = raw as Record<string, unknown>;
  const id = String(doc.id ?? "").trim();
  if (!FINDING_ID_RE.test(id)) throw new FindingError(`invalid finding id: ${id}`);
  const category = String(doc.category ?? "").trim().toLowerCase();
  if (!FINDING_CATEGORY_RE.test(category)) throw new FindingError(`invalid finding category: ${category}`);
  const status = String(doc.status ?? "candidate").trim();
  if (!(FINDING_STATUSES as readonly string[]).includes(status)) throw new FindingError(`invalid finding status: ${status}`);
  const assetRaw = (doc.asset && typeof doc.asset === "object" ? doc.asset : {}) as Record<string, unknown>;
  const asset = normalizeAsset({
    target: String(assetRaw.target ?? ""),
    host: assetRaw.host == null ? null : String(assetRaw.host),
    port: assetRaw.port == null ? null : Number(assetRaw.port),
    endpoint: assetRaw.endpoint == null ? null : String(assetRaw.endpoint),
  });
  const verifierRaw = (doc.verifier && typeof doc.verifier === "object" ? doc.verifier : {}) as Record<string, unknown>;
  const verifier: FindingVerifierState = {
    check_id: normalizeVerifierCheckId(verifierRaw.check_id),
    exit_code: verifierRaw.exit_code == null ? null : Number(verifierRaw.exit_code),
    verified_at: verifierRaw.verified_at == null ? null : Number(verifierRaw.verified_at),
    assurance: verifierRaw.assurance == null ? null : String(verifierRaw.assurance),
    attempts: Math.max(0, Number(verifierRaw.attempts) || 0),
    exhausted: Boolean(verifierRaw.exhausted),
    last_error: verifierRaw.last_error == null ? null : String(verifierRaw.last_error),
  };
  const createdAt = Number(doc.created_at) || Date.now();
  const finding: Finding = {
    schema_version: FINDING_SCHEMA_VERSION,
    id,
    title: text(doc.title, "title", 200),
    category,
    severity: normalizeSeverity(doc.severity),
    asset,
    status: status as FindingStatus,
    confidence: normalizeConfidence(doc.confidence),
    evidence_refs: normalizeRefs(doc.evidence_refs),
    reproduction: normalizeReproduction(doc.reproduction as Partial<FindingReproduction> | undefined, false),
    verifier,
    dedupe_key: String(doc.dedupe_key || "") || dedupeKey(category, asset),
    duplicate_of: doc.duplicate_of ? String(doc.duplicate_of) : null,
    created_by: String(doc.created_by || "unknown").slice(0, 40),
    created_at: createdAt,
    updated_at: Number(doc.updated_at) || createdAt,
    notes: text(doc.notes, "notes", 4000, false),
  };
  if (finding.status === "duplicate" && finding.duplicate_of && !FINDING_ID_RE.test(finding.duplicate_of)) {
    throw new FindingError(`invalid duplicate_of: ${finding.duplicate_of}`);
  }
  return finding;
}

export function listFindings(workspace: string): Finding[] {
  const dir = findingsDir(workspace);
  if (!existsSync(dir)) return [];
  const out: Finding[] = [];
  for (const name of readdirSync(dir)) {
    if (!name.endsWith(".json")) continue;
    const id = name.slice(0, -5);
    if (!FINDING_ID_RE.test(id)) continue;
    try {
      out.push(validateFinding(JSON.parse(readFileSync(join(dir, name), "utf8"))));
    } catch {
      /* skip malformed finding files */
    }
  }
  out.sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.id.localeCompare(b.id));
  return out;
}

export function getFinding(workspace: string, id: string): Finding | null {
  if (!FINDING_ID_RE.test(id)) return null;
  const path = findingPath(workspace, id);
  if (!existsSync(path)) return null;
  try {
    return validateFinding(JSON.parse(readFileSync(path, "utf8")));
  } catch {
    return null;
  }
}

export function saveFinding(workspace: string, finding: Finding): void {
  const validated = validateFinding(finding);
  mkdirSync(findingsDir(workspace), { recursive: true });
  atomicWrite(findingPath(workspace, validated.id), JSON.stringify(validated, null, 2) + "\n");
}

export function nextFindingId(workspace: string, now = Date.now()): string {
  const day = new Date(now).toISOString().slice(0, 10).replace(/-/g, "");
  const prefix = `F-${day}-`;
  // A short workspace fingerprint keeps ids unique across tasks on the same day.
  const suffix = createHash("sha1").update(workspace).digest("hex").slice(0, 4);
  let max = 0;
  for (const f of listFindings(workspace)) {
    if (!f.id.startsWith(prefix)) continue;
    const n = Number.parseInt(f.id.slice(prefix.length).split("-")[0] || "", 10);
    if (Number.isFinite(n) && n > max) max = n;
  }
  return `${prefix}${String(max + 1).padStart(3, "0")}-${suffix}`;
}

function mergeNotes(left: string, right: string): string {
  const a = left.trim();
  const b = right.trim();
  if (!b) return a;
  if (!a) return b.slice(0, 4000);
  if (a.includes(b)) return a;
  return `${a}\n${b}`.slice(0, 4000);
}

function mergeReproduction(old: FindingReproduction, incoming: FindingReproduction): FindingReproduction {
  return {
    command: old.command || incoming.command,
    expected: old.expected || incoming.expected,
    observed: old.observed || incoming.observed,
  };
}

export type AddFindingResult = { finding: Finding; created: boolean; merged: boolean };

/**
 * Add a finding. Findings with the same dedupe key (and not closed as
 * false_positive/duplicate) are merged: evidence refs union, severity/confidence
 * take the higher value, status stays verified when already verified.
 */
export function addFinding(
  workspace: string,
  input: FindingInput,
  actor: FindingActor | string = "solver",
  opts: { merge?: boolean; now?: number } = {},
): AddFindingResult {
  const now = opts.now ?? Date.now();
  const category = String(input.category ?? "").trim().toLowerCase();
  if (!FINDING_CATEGORY_RE.test(category)) throw new FindingError(`invalid finding category: ${category}`);
  const asset = normalizeAsset(input.asset);
  const evidence = normalizeRefs(input.evidence_refs);
  if (!evidence.length) throw new FindingError("evidence_refs requires at least one reference (e.g. turn:12 or receipt:...)");
  const incoming: Finding = {
    schema_version: FINDING_SCHEMA_VERSION,
    id: String(input.id || "").trim(),
    title: text(input.title, "title", 200),
    category,
    severity: normalizeSeverity(input.severity),
    asset,
    status: "candidate",
    confidence: normalizeConfidence(input.confidence),
    evidence_refs: evidence,
    reproduction: normalizeReproduction(input.reproduction, false),
    verifier: {
      check_id: normalizeVerifierCheckId(input.verifier_check_id),
      exit_code: null,
      verified_at: null,
      assurance: null,
      attempts: 0,
      exhausted: false,
      last_error: null,
    },
    dedupe_key: String(input.dedupe_key || "").trim() || dedupeKey(category, asset),
    duplicate_of: null,
    created_by: String(actor).slice(0, 40),
    created_at: now,
    updated_at: now,
    notes: text(input.notes, "notes", 4000, false),
  };
  if (incoming.id && !FINDING_ID_RE.test(incoming.id)) throw new FindingError(`invalid finding id: ${incoming.id}`);

  const existing = listFindings(workspace).find(f =>
    f.dedupe_key === incoming.dedupe_key && f.status !== "false_positive" && f.status !== "duplicate");
  if (existing && opts.merge !== false) {
    const merged: Finding = {
      ...existing,
      title: existing.title || incoming.title,
      severity: severityRank(incoming.severity) > severityRank(existing.severity) ? incoming.severity : existing.severity,
      confidence: confidenceRank(incoming.confidence) > confidenceRank(existing.confidence) ? incoming.confidence : existing.confidence,
      evidence_refs: [...new Set([...existing.evidence_refs, ...incoming.evidence_refs])].slice(0, 32),
      reproduction: mergeReproduction(existing.reproduction, incoming.reproduction),
      verifier: existing.verifier.check_id ? existing.verifier : { ...existing.verifier, check_id: incoming.verifier.check_id },
      notes: mergeNotes(existing.notes, incoming.notes),
      updated_at: now,
    };
    saveFinding(workspace, merged);
    return { finding: merged, created: false, merged: true };
  }
  const id = incoming.id && !existsSync(findingPath(workspace, incoming.id)) ? incoming.id : nextFindingId(workspace, now);
  const finding: Finding = { ...incoming, id };
  saveFinding(workspace, finding);
  return { finding, created: true, merged: false };
}

/** Persist findings proposed by the observer (already validated against evidence refs). */
export function recordObserverFindings(
  workspace: string,
  candidates: FindingCandidate[],
  now = Date.now(),
): { ids: string[]; errors: string[] } {
  const ids: string[] = [];
  const errors: string[] = [];
  for (const [index, candidate] of (candidates || []).entries()) {
    try {
      const result = addFinding(workspace, {
        title: candidate.title,
        category: candidate.category,
        severity: candidate.severity,
        confidence: candidate.confidence || "medium",
        asset: {
          target: candidate.asset?.target || "",
          endpoint: candidate.asset?.endpoint ?? null,
          host: candidate.asset?.host ?? null,
          port: candidate.asset?.port ?? null,
        },
        evidence_refs: candidate.evidenceRefs,
        reproduction: candidate.reproduction,
      }, "observer", { now });
      ids.push(result.finding.id);
    } catch (error) {
      errors.push(`findings[${index}]: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return { ids: [...new Set(ids)], errors };
}

export type VerifierOutcome = { check_id: string; passed: boolean; exit_code: number | null; error?: string | null; at?: number };

export function applyVerifierResult(
  workspace: string,
  id: string,
  outcome: VerifierOutcome,
  opts: { maxAttempts?: number } = {},
): Finding {
  const finding = getFinding(workspace, id);
  if (!finding) throw new FindingError(`finding not found: ${id}`);
  const at = outcome.at ?? Date.now();
  const attempts = finding.verifier.attempts + 1;
  if (outcome.passed) {
    finding.status = "verified";
    finding.verifier = {
      check_id: outcome.check_id,
      exit_code: outcome.exit_code ?? 0,
      verified_at: at,
      assurance: "locally_verified",
      attempts,
      exhausted: false,
      last_error: null,
    };
  } else {
    finding.verifier = {
      ...finding.verifier,
      check_id: outcome.check_id,
      exit_code: outcome.exit_code,
      attempts,
      exhausted: attempts >= (opts.maxAttempts ?? 3),
      last_error: String(outcome.error || `verifier exited ${outcome.exit_code ?? "unknown"}`).slice(0, 500),
    };
  }
  finding.updated_at = at;
  saveFinding(workspace, finding);
  return finding;
}

export type ReviewAction = "verify" | "false_positive" | "duplicate" | "retest";

export function reviewFinding(
  workspace: string,
  id: string,
  action: ReviewAction,
  opts: { note?: string; duplicate_of?: string | null; now?: number } = {},
): Finding {
  const finding = getFinding(workspace, id);
  if (!finding) throw new FindingError(`finding not found: ${id}`);
  const at = opts.now ?? Date.now();
  if (action === "verify") {
    finding.status = "verified";
    finding.verifier = { ...finding.verifier, verified_at: at, assurance: "operator_reviewed", last_error: null, exhausted: false };
  } else if (action === "false_positive") {
    finding.status = "false_positive";
  } else if (action === "duplicate") {
    const target = opts.duplicate_of || listFindings(workspace).find(f => f.id !== id && f.dedupe_key === finding.dedupe_key && f.status !== "duplicate")?.id || null;
    if (!target || !FINDING_ID_RE.test(target)) throw new FindingError("duplicate requires duplicate_of pointing at another finding");
    finding.status = "duplicate";
    finding.duplicate_of = target;
  } else if (action === "retest") {
    finding.status = "retest_pending";
    finding.verifier = { ...finding.verifier, exhausted: false, attempts: 0, last_error: null };
  } else {
    throw new FindingError(`unknown review action: ${String(action)}`);
  }
  finding.notes = mergeNotes(finding.notes, opts.note ? `[review:${action}] ${String(opts.note).slice(0, 600)}` : "");
  finding.updated_at = at;
  saveFinding(workspace, finding);
  return finding;
}

export type FindingsSummary = {
  total: number;
  candidate: number;
  verified: number;
  duplicate: number;
  false_positive: number;
  retest_pending: number;
  by_severity: Record<FindingSeverity, number>;
  verified_by_severity: Record<FindingSeverity, number>;
};

function emptySeverityMap(): Record<FindingSeverity, number> {
  return { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
}

export function summarizeFindings(findings: Finding[]): FindingsSummary {
  const summary: FindingsSummary = {
    total: findings.length,
    candidate: 0,
    verified: 0,
    duplicate: 0,
    false_positive: 0,
    retest_pending: 0,
    by_severity: emptySeverityMap(),
    verified_by_severity: emptySeverityMap(),
  };
  for (const f of findings) {
    summary[f.status] += 1;
    summary.by_severity[f.severity] += 1;
    if (f.status === "verified") summary.verified_by_severity[f.severity] += 1;
  }
  return summary;
}

export function findingsSummary(workspace: string): FindingsSummary {
  return summarizeFindings(listFindings(workspace));
}

/** Short prompt block: schema reminder plus current finding state. */
export function renderFindingsPrompt(workspace: string, maxChars = 1500): string {
  const findings = listFindings(workspace);
  const s = summarizeFindings(findings);
  const lines: string[] = [
    "## 发现记录（findings）",
    `已记录 ${s.total} 条（已验证 ${s.verified} / 候选 ${s.candidate}）。发现真实漏洞或利用点时，用 CLI 记录，验证通过后会进入报告：`,
    "`heimdall-finding add --title \"...\" --category sqli --severity high --target http://host:port/path --evidence turn:12 --repro-command \"...\" --repro-expected \"...\" --observed \"...\"`",
    "category 用短标签（sqli/xss/ssrf/rce/lfi/idor/auth-bypass/upload/deserialization/info-leak/weak-cred/misconfig/other）；evidence 用 turn:N 或 receipt:...；不编造。",
  ];
  const recent = findings.slice(0, 6);
  if (recent.length) {
    lines.push("最近记录：");
    for (const f of recent) lines.push(`- [${f.severity}] ${f.title} (${f.status}) @ ${f.asset.target}`);
  }
  const out = lines.join("\n");
  return out.length > maxChars ? out.slice(0, maxChars) + "\n…(truncated)…" : out;
}
