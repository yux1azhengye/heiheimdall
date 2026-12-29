import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkTarget, loadScope, matchTarget, parseScope, scopeSummary } from "../src/shared/scope.js";
import { scopeBlockReason, extractTargets } from "../src/observer/scope-hook.js";
import { addFinding, applyVerifierResult } from "../src/shared/findings.js";
import { redactSecrets } from "../src/report/redact.js";
import { buildReports } from "../src/report/build.js";
import { exportReports, exportReport } from "../src/report/export.js";
import { findingsEnabled, normalizeProfile } from "../src/shared/profile.js";

const dirs: string[] = [];
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

function workspace(): string {
  const ws = mkdtempSync(join(tmpdir(), "heimdall-scope-"));
  dirs.push(ws);
  mkdirSync(join(ws, ".heimdall", "evidence"), { recursive: true });
  return ws;
}

describe("scope", () => {
  const scope = parseScope({
    in_scope: ["http://app.test:8080", "*.example.com", "10.0.0.0/24"],
    out_of_scope: ["admin.example.com", "http://app.test:8080/logout"],
    oast: ["oast.test"],
    mode: "block",
  });

  it("parses lists and defaults mode to warn", () => {
    expect(parseScope({ inScope: "a.test, b.test" }).in_scope).toEqual(["a.test", "b.test"]);
    expect(parseScope({}).mode).toBe("warn");
    expect(parseScope({ mode: "BLOCK" }).mode).toBe("block");
    expect(scopeSummary(scope)).toContain("mode: block");
  });

  it("matches wildcard hosts, CIDR ranges and host:port rules", () => {
    expect(matchTarget(scope, "https://api.example.com/x").inScope).toBe(true);
    expect(matchTarget(scope, "https://example.com/x").inScope).toBe(true);
    expect(matchTarget(scope, "10.0.0.77:9000").inScope).toBe(true);
    expect(matchTarget(scope, "http://app.test:8080/login").inScope).toBe(true);
    expect(matchTarget(scope, "http://app.test:8080/logout").inScope).toBe(false);
    expect(matchTarget(scope, "admin.example.com").inScope).toBe(false);
    expect(matchTarget(scope, "http://other.test").inScope).toBe(false);
    expect(matchTarget(null, "http://anything.test").inScope).toBe(true);
  });

  it("blocks only in block mode and allows everything without rules", () => {
    const blocked = checkTarget(scope, "http://other.test");
    expect(blocked.allowed).toBe(false);
    expect(blocked.mode).toBe("block");
    const warned = checkTarget({ ...scope, mode: "warn" }, "http://other.test");
    expect(warned.allowed).toBe(true);
    expect(checkTarget({ ...scope, in_scope: [], out_of_scope: [], oast: [] }, "http://other.test").allowed).toBe(true);
  });

  it("gates shell commands only when scope mode is block", () => {
    const ws = workspace();
    writeFileSync(join(ws, "scope.json"), JSON.stringify({ in_scope: ["http://app.test:8080"], out_of_scope: [], oast: [], mode: "block" }));
    expect(extractTargets("curl -s http://app.test:8080/login -o /tmp/x").some(t => t.includes("app.test:8080"))).toBe(true);
    expect(scopeBlockReason(ws, "curl http://app.test:8080/login")).toBeNull();
    expect(scopeBlockReason(ws, "curl http://evil.test/data")).toContain("outside authorized scope");
    expect(scopeBlockReason(ws, "nmap -p 80 evil.test")).toBeNull();
    writeFileSync(join(ws, "scope.json"), JSON.stringify({ in_scope: ["http://app.test:8080"], out_of_scope: [], oast: [], mode: "warn" }));
    expect(scopeBlockReason(ws, "curl http://evil.test/data")).toBeNull();
    expect(loadScope(ws)?.mode).toBe("warn");
  });

  it("profile helpers default to ctf and gate findings by env", () => {
    expect(normalizeProfile(undefined)).toBe("ctf");
    expect(normalizeProfile("Engagement")).toBe("engagement");
    expect(findingsEnabled({}, "ctf")).toBe(false);
    expect(findingsEnabled({}, "engagement")).toBe(true);
    expect(findingsEnabled({ HEIMDALL_FINDINGS: "1" }, "ctf")).toBe(true);
    expect(findingsEnabled({ HEIMDALL_FINDINGS: "0" }, "engagement")).toBe(false);
  });
});

describe("report and bundle", () => {
  function projectWorkspace(): string {
    const ws = workspace();
    writeFileSync(join(ws, "input.json"), JSON.stringify({ unique_code: "t1", url: "http://app.test:8080", description: "demo target" }));
    writeFileSync(join(ws, "scope.json"), JSON.stringify({ in_scope: ["http://app.test:8080"], out_of_scope: [], oast: [], mode: "warn" }));
    const { finding } = addFinding(ws, {
      title: "SQL injection on /user",
      category: "sqli",
      severity: "high",
      asset: { target: "http://app.test:8080/user?id=1", endpoint: "/user?id=1" },
      evidence_refs: ["turn:2"],
      reproduction: { command: "curl -H 'Authorization: Bearer super-secret' 'http://app.test:8080/user?id=1'", expected: "error", observed: "sql error flag{secret_value}" },
    });
    applyVerifierResult(ws, finding.id, { check_id: "finding_sqli", passed: true, exit_code: 0 });
    addFinding(ws, {
      title: "Candidate XSS",
      category: "xss",
      severity: "medium",
      asset: { target: "http://app.test:8080/search?q=1" },
      evidence_refs: ["turn:3"],
    });
    writeFileSync(join(ws, ".heimdall", "evidence", "evidence.jsonl"), [
      JSON.stringify({ ts: 1, protocol: "http", method: "GET", url: "http://app.test:8080/user?id=1", headers: { Authorization: "Bearer super-secret" } }),
      JSON.stringify({ ts: 2, protocol: "http", method: "GET", url: "http://app.test:8080/search?q=1", headers: {} }),
    ].join("\n") + "\n");
    return ws;
  }

  it("redacts secrets and flags from free text", () => {
    const text = "Authorization: Bearer abc123\nCookie: session=xyz\npassword=hunter2\nflag{my_flag}";
    const out = redactSecrets(text);
    expect(out).not.toContain("abc123");
    expect(out).not.toContain("xyz");
    expect(out).not.toContain("hunter2");
    expect(out).not.toContain("flag{my_flag}");
    expect(out).toContain("[flag omitted]");
  });

  it("builds a deterministic markdown and json report", () => {
    const ws = projectWorkspace();
    const first = buildReports([ws], { lang: "zh", generatedAt: 1_700_000_000_000 });
    const second = buildReports([ws], { lang: "zh", generatedAt: 1_700_000_000_000 });
    expect(first.markdown).toBe(second.markdown);
    expect(first.json.summary.total).toBe(2);
    expect(first.json.summary.verified).toBe(1);
    expect(first.json.summary.candidate).toBe(1);
    expect(first.json.tasks[0]?.code).toBe("t1");
    expect(first.markdown).toContain("SQL injection on /user");
    expect(first.markdown).toContain("locally_verified");
    expect(first.markdown).not.toContain("super-secret");
    expect(first.markdown).not.toContain("flag{secret_value}");
    expect(JSON.stringify(first.json)).not.toContain("super-secret");
    const en = buildReports([ws], { lang: "en", generatedAt: 1 });
    expect(en.markdown).toContain("Penetration Test Report");
  });

  it("exports report files and a redacted bundle", () => {
    const ws = projectWorkspace();
    const out = exportReport(ws, { lang: "en", generatedAt: 1 });
    expect(existsSync(join(out.dir, "report.md"))).toBe(true);
    expect(existsSync(join(out.dir, "report.json"))).toBe(true);
    expect(out.files).toContain("scope.json");
    expect(out.files).toContain("evidence/evidence.jsonl");
    const bundleFindings = out.files.filter(f => f.startsWith("findings/"));
    expect(bundleFindings.length).toBe(2);
    const evidence = readFileSync(join(out.bundle, "evidence", "evidence.jsonl"), "utf8");
    expect(evidence).not.toContain("super-secret");
  });

  it("exports multiple workspaces into one project report", () => {
    const a = projectWorkspace();
    const b = projectWorkspace();
    const out = exportReports([a, b], { lang: "zh", generatedAt: 1, outDir: join(a, "project-report") });
    expect(existsSync(join(out.dir, "report.md"))).toBe(true);
    expect(out.files).toContain("evidence/evidence-0.jsonl");
    expect(out.files).toContain("evidence/evidence-1.jsonl");
  });
});
