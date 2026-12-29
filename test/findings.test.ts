import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  addFinding,
  applyVerifierResult,
  FINDING_ID_RE,
  getFinding,
  listFindings,
  recordObserverFindings,
  renderFindingsPrompt,
  reviewFinding,
  summarizeFindings,
} from "../src/shared/findings.js";
import { evaluateFindingsAcceptance, parseAcceptance, parseGoalConfig, pendingVerdict, type GoalRecord } from "../src/shared/goal.js";
import { resolveVerifierCheck, verifyWorkspaceFindings } from "../src/control/finding-verifier.js";
import { GoalController } from "../src/control/goal-controller.js";
import { Database } from "../src/shared/db.js";
import { emptySubmit, type Bench, type Challenge } from "../src/platforms/types.js";
import { buildUserPrompt } from "../src/agent/prompts.js";
vi.mock("node:sqlite", () => createRequire(import.meta.url)("node:sqlite"));

const dirs: string[] = [];
const controllers: GoalController[] = [];
afterEach(async () => {
  for (const c of controllers.splice(0)) await c.close();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function workspace(): string {
  const ws = mkdtempSync(join(tmpdir(), "heimdall-findings-"));
  dirs.push(ws);
  mkdirSync(join(ws, ".heimdall"), { recursive: true });
  return ws;
}

const baseInput = {
  title: "SQL injection in /user/1",
  category: "sqli",
  severity: "high",
  asset: { target: "http://app.test:8080/user/1?id=1", endpoint: "/user/1?id=1" },
  evidence_refs: ["turn:3"],
  reproduction: { command: "curl 'http://app.test:8080/user/1?id=1'", expected: "syntax error", observed: "syntax error in response" },
};

describe("findings model", () => {
  it("creates a candidate with a stable id and dedupes normalized endpoints", () => {
    const ws = workspace();
    const first = addFinding(ws, baseInput, "solver", { now: 1000 });
    expect(first.created).toBe(true);
    expect(first.finding.id).toMatch(FINDING_ID_RE);
    expect(first.finding.status).toBe("candidate");
    expect(first.finding.verifier.assurance).toBeNull();

    const second = addFinding(ws, {
      ...baseInput,
      severity: "critical",
      evidence_refs: ["turn:4"],
      asset: { target: "http://app.test:8080/user/999?id=2", endpoint: "/user/999?id=2" },
    }, "observer", { now: 2000 });
    expect(second.created).toBe(false);
    expect(second.merged).toBe(true);
    expect(second.finding.id).toBe(first.finding.id);
    expect(second.finding.severity).toBe("critical");
    expect(second.finding.evidence_refs).toEqual(["turn:3", "turn:4"]);
    expect(listFindings(ws)).toHaveLength(1);
  });

  it("rejects findings without valid evidence refs", () => {
    const ws = workspace();
    expect(() => addFinding(ws, { ...baseInput, evidence_refs: [] })).toThrow(/evidence_refs/);
    expect(() => addFinding(ws, { ...baseInput, evidence_refs: ["turn:0"] })).toThrow(/evidence/);
    expect(() => addFinding(ws, { ...baseInput, category: "Bad Category" })).toThrow(/category/);
  });

  it("marks verified only after a passing verifier and exhausts after max attempts", () => {
    const ws = workspace();
    const { finding } = addFinding(ws, baseInput);
    const failed = applyVerifierResult(ws, finding.id, { check_id: "finding_sqli", passed: false, exit_code: 1 }, { maxAttempts: 2 });
    expect(failed.status).toBe("candidate");
    expect(failed.verifier.attempts).toBe(1);
    expect(failed.verifier.exhausted).toBe(false);
    const exhausted = applyVerifierResult(ws, finding.id, { check_id: "finding_sqli", passed: false, exit_code: 1 }, { maxAttempts: 2 });
    expect(exhausted.verifier.attempts).toBe(2);
    expect(exhausted.verifier.exhausted).toBe(true);

    reviewFinding(ws, finding.id, "retest");
    const passed = applyVerifierResult(ws, finding.id, { check_id: "finding_sqli", passed: true, exit_code: 0 });
    expect(passed.status).toBe("verified");
    expect(passed.verifier.assurance).toBe("locally_verified");
    expect(passed.verifier.verified_at).not.toBeNull();
  });

  it("supports operator review transitions", () => {
    const ws = workspace();
    const a = addFinding(ws, baseInput).finding;
    expect(reviewFinding(ws, a.id, "verify", { note: "confirmed manually" }).status).toBe("verified");
    expect(reviewFinding(ws, a.id, "false_positive").status).toBe("false_positive");
    expect(() => reviewFinding(ws, a.id, "duplicate")).toThrow(/duplicate/);
    expect(reviewFinding(ws, a.id, "retest").status).toBe("retest_pending");
  });

  it("records observer candidates and reports per-item errors", () => {
    const ws = workspace();
    const res = recordObserverFindings(ws, [
      {
        title: "Reflected XSS on /search",
        category: "xss",
        severity: "medium",
        confidence: "high",
        asset: { target: "http://app.test:8080/search?q=1" },
        evidenceRefs: ["turn:5"],
        reproduction: { command: "curl 'http://app.test:8080/search?q=<script>'", expected: "reflected", observed: "reflected" },
      },
      {
        title: "Broken",
        category: "not valid!",
        severity: "low",
        asset: { target: "http://app.test" },
        evidenceRefs: ["turn:5"],
        reproduction: { command: "x", expected: "y", observed: "z" },
      },
    ]);
    expect(res.ids).toHaveLength(1);
    expect(res.errors).toHaveLength(1);
    expect(res.errors[0]).toContain("findings[1]");
  });

  it("renders a prompt block and summary", () => {
    const ws = workspace();
    addFinding(ws, baseInput);
    const summary = summarizeFindings(listFindings(ws));
    expect(summary.total).toBe(1);
    expect(summary.candidate).toBe(1);
    expect(summary.by_severity.high).toBe(1);
    const prompt = renderFindingsPrompt(ws);
    expect(prompt).toContain("heimdall-finding add");
    expect(prompt).toContain("SQL injection in /user/1");
  });
});

describe("findings acceptance", () => {
  it("parses findings acceptance options", () => {
    expect(parseAcceptance({ kind: "findings" })).toEqual({ kind: "findings", minVerified: 1 });
    expect(parseAcceptance({ kind: "findings", minVerified: 2, requireSeverity: ["high"], requiredCategories: ["sqli"] }))
      .toEqual({ kind: "findings", minVerified: 2, requireSeverity: ["high"], requiredCategories: ["sqli"] });
    expect(() => parseAcceptance({ kind: "findings", minVerified: 0 })).toThrow(/minVerified/);
    expect(() => parseAcceptance({ kind: "findings", requireSeverity: ["bogus"] })).toThrow(/severity/);
    expect(parseGoalConfig({ min_verified: 3 }).minVerified).toBe(3);
  });

  it("counts only verified findings matching severity and category filters", () => {
    const ws = workspace();
    const a = addFinding(ws, baseInput).finding;
    const b = addFinding(ws, { ...baseInput, title: "Info leak", category: "info-leak", severity: "low", asset: { target: "http://app.test/robots.txt" } }).finding;
    applyVerifierResult(ws, a.id, { check_id: "finding", passed: true, exit_code: 0 });
    const findings = listFindings(ws);
    expect(evaluateFindingsAcceptance(findings, { kind: "findings", minVerified: 1, requireSeverity: [], requiredCategories: [] }).satisfied).toBe(true);
    expect(evaluateFindingsAcceptance(findings, { kind: "findings", minVerified: 2, requireSeverity: [], requiredCategories: [] }).satisfied).toBe(false);
    expect(evaluateFindingsAcceptance(findings, { kind: "findings", minVerified: 1, requireSeverity: ["high"], requiredCategories: [] }).count).toBe(1);
    expect(evaluateFindingsAcceptance(findings, { kind: "findings", minVerified: 1, requireSeverity: [], requiredCategories: ["info-leak"] }).count).toBe(0);
    expect(b.status).toBe("candidate");
  });

  it("satisfies a goal controller once the workspace holds a verified finding", async () => {
    const dir = workspace();
    const db = new Database(":memory:");
    const challenge: Challenge = { unique_code: "task-f", description: null, difficulty: null, level: 1, total_score: 100,
      flag_count: 0, correct_flag_count: 0, is_completed: false, container_status: "available", container_addr: ["http://app.test:8080"] };
    const client: Bench = { listChallenges: vi.fn(async () => [challenge]), start: vi.fn(), close: vi.fn(), submit: vi.fn(async () => emptySubmit({})) };
    const acceptance = parseAcceptance({ kind: "findings", minVerified: 1 });
    const spec = { taskId: "task-f", revision: 1, instanceEpoch: "e1", code: "task-f", objective: "Findings",
      acceptance, persistence: "until_satisfied" as const, createdAt: Date.now(), deadlineAt: null };
    const record: GoalRecord = { spec, state: "running", verdict: pendingVerdict(spec), workspace: dir, jobId: "job-f", runOptions: { flagCount: 0 }, nextRunAt: 0, reason: "" };
    writeFileSync(join(dir, "input.json"), JSON.stringify({ job_id: "job-f", unique_code: "task-f", goal_managed: true }));
    const stop = vi.fn();
    const controller = new GoalController(db, client, parseGoalConfig({}), record, stop);
    controllers.push(controller);
    expect(controller.start()).toBe(true);
    await controller.evaluate();
    expect(record.verdict.state).toBe("unsatisfied");
    expect(stop).not.toHaveBeenCalled();

    const { finding } = addFinding(dir, baseInput);
    applyVerifierResult(dir, finding.id, { check_id: "finding", passed: true, exit_code: 0 });
    await controller.evaluate();
    expect(record.verdict.state).toBe("satisfied");
    expect(record.verdict.assurance).toBe("locally_verified");
    expect(stop).toHaveBeenCalledOnce();
  });
});

describe("finding verifier", () => {
  it("resolves explicit check id, then category check, then generic finding check", () => {
    const checks = {
      finding: { command: "a", args: [], timeoutSec: 5 },
      finding_sqli: { command: "b", args: [], timeoutSec: 5 },
      custom: { command: "c", args: [], timeoutSec: 5 },
    };
    const ws = workspace();
    const f = addFinding(ws, baseInput).finding;
    expect(resolveVerifierCheck(f, checks)?.id).toBe("finding_sqli");
    expect(resolveVerifierCheck({ ...f, verifier: { ...f.verifier, check_id: "custom" } }, checks)?.id).toBe("custom");
    expect(resolveVerifierCheck({ ...f, category: "xss" }, checks)?.id).toBe("finding");
    expect(resolveVerifierCheck(f, {})).toBeNull();
  });

  it("runs registered checks and records outcomes", async () => {
    const ws = workspace();
    const ok = addFinding(ws, baseInput).finding;
    const bad = addFinding(ws, { ...baseInput, category: "xss", asset: { target: "http://app.test:8080/search" } }).finding;
    const checks = {
      finding: { command: process.execPath, args: ["-e", "process.exit(1)"], timeoutSec: 10 },
      finding_sqli: { command: process.execPath, args: ["-e", "const d=JSON.parse(require('fs').readFileSync(0,'utf8')); process.exit(d.finding && d.finding.id ? 0 : 2)"], timeoutSec: 10 },
    };
    const res = await verifyWorkspaceFindings(ws, checks);
    expect(res.verified).toContain(ok.id);
    expect(res.failed).toContain(bad.id);
    expect(getFinding(ws, ok.id)?.status).toBe("verified");
    expect(getFinding(ws, bad.id)?.status).toBe("candidate");
    expect(getFinding(ws, bad.id)?.verifier.attempts).toBe(1);
  });

  it("injects findings context into the solver prompt only when relevant", () => {
    const ws = workspace();
    writeFileSync(join(ws, "input.json"), JSON.stringify({ unique_code: "t1", challenge_type: "web", flag_count: 1 }));
    writeFileSync(join(ws, "scope.json"), JSON.stringify({ in_scope: ["http://app.test"], out_of_scope: [], oast: [], mode: "warn" }));
    const before = buildUserPrompt({ workspace: ws, inputDoc: { unique_code: "t1" }, uniqueCode: "t1", attemptN: 1 });
    expect(before).not.toContain("heimdall-finding add");
    expect(before).toContain("in_scope: http://app.test");
    addFinding(ws, baseInput);
    const after = buildUserPrompt({ workspace: ws, inputDoc: { unique_code: "t1" }, uniqueCode: "t1", attemptN: 1 });
    expect(after).toContain("heimdall-finding add");
    expect(after).toContain("SQL injection in /user/1");
  });
});
