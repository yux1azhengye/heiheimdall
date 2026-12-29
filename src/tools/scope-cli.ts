import { appendFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { checkTarget, loadScope, scopeSummary } from "../shared/scope.js";
import { flagString, parseArgs } from "./cli-args.js";

const USAGE = [
  "Usage:",
  "  heimdall-scope check <target> [--workspace DIR]   exit 0 allow, 75 blocked by scope (mode=block)",
  "  heimdall-scope show [--workspace DIR]",
].join("\n");

function out(value: unknown): void {
  console.log(JSON.stringify(value));
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  const { pos, flags } = parseArgs(argv);
  const cmd = pos[0] || "check";
  const workspace = flagString(flags, "workspace") || process.env.HEIMDALL_WORKSPACE || process.cwd();
  if (cmd === "show") {
    const scope = loadScope(workspace);
    out({ ok: true, scope, summary: scopeSummary(scope) });
    return 0;
  }
  if (cmd !== "check") {
    out({ ok: false, error: `unknown command: ${cmd}`, usage: USAGE });
    return 2;
  }
  const target = pos[1] || "";
  if (!target) {
    out({ ok: false, error: "missing target", usage: USAGE });
    return 2;
  }
  const scope = loadScope(workspace);
  const result = checkTarget(scope, target);
  if (!result.allowed && result.mode === "block") {
    out({ ok: false, ...result, error: `target outside authorized scope (${result.rule})` });
    return 75;
  }
  if (!result.allowed && result.mode === "warn") {
    try {
      const dir = join(workspace, ".heimdall", "evidence");
      mkdirSync(dir, { recursive: true });
      appendFileSync(join(dir, "scope_violations.jsonl"), JSON.stringify({
        ts: Date.now() / 1000,
        target,
        host: result.host,
        rule: result.rule,
      }) + "\n", "utf8");
    } catch {
      /* best effort */
    }
  }
  out({ ok: true, ...result });
  return 0;
}

if (/scope-cli\.(js|ts)$/.test(process.argv[1] || "")) void main().then(code => { process.exitCode = code; });
