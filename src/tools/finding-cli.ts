import {
  addFinding,
  findingsSummary,
  getFinding,
  listFindings,
  reviewFinding,
  type ReviewAction,
} from "../shared/findings.js";
import { flagString, parseArgs } from "./cli-args.js";

const USAGE = [
  "Usage:",
  "  heimdall-finding add --title T --category C --severity S --target URL --evidence turn:12[,receipt:...]",
  "      [--confidence low|medium|high] [--endpoint /path] [--repro-command CMD] [--repro-expected TEXT]",
  "      [--observed TEXT] [--verifier CHECK_ID] [--notes TEXT] [--id F-...] [--workspace DIR]",
  "  heimdall-finding list [--status S] [--severity S] [--workspace DIR]",
  "  heimdall-finding get <id> [--workspace DIR]",
  "  heimdall-finding review <id> --action verify|false_positive|duplicate|retest [--note TEXT] [--duplicate-of ID]",
  "  heimdall-finding summary [--workspace DIR]",
].join("\n");

function out(value: unknown): void {
  console.log(JSON.stringify(value));
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  const { pos, flags } = parseArgs(argv);
  const cmd = pos[0] || "list";
  const workspace = flagString(flags, "workspace") || process.env.HEIMDALL_WORKSPACE || process.cwd();
  try {
    if (cmd === "add") {
      const evidence = flagString(flags, "evidence").split(/[\s,]+/).filter(Boolean);
      const portRaw = flagString(flags, "port");
      const port = portRaw ? Number(portRaw) : null;
      const result = addFinding(workspace, {
        title: flagString(flags, "title"),
        category: flagString(flags, "category"),
        severity: flagString(flags, "severity") || undefined,
        confidence: flagString(flags, "confidence") || undefined,
        asset: {
          target: flagString(flags, "target"),
          endpoint: flagString(flags, "endpoint") || null,
          host: flagString(flags, "host") || null,
          port: port !== null && Number.isFinite(port) ? port : null,
        },
        evidence_refs: evidence,
        reproduction: {
          command: flagString(flags, "repro-command"),
          expected: flagString(flags, "repro-expected"),
          observed: flagString(flags, "observed"),
        },
        verifier_check_id: flagString(flags, "verifier") || null,
        notes: flagString(flags, "notes"),
        id: flagString(flags, "id") || null,
      }, "solver");
      out({ ok: true, created: result.created, merged: result.merged, finding: result.finding });
      return 0;
    }
    if (cmd === "list") {
      const status = flagString(flags, "status");
      const severity = flagString(flags, "severity");
      const items = listFindings(workspace)
        .filter(f => !status || f.status === status)
        .filter(f => !severity || f.severity === severity);
      out({ ok: true, items, summary: findingsSummary(workspace) });
      return 0;
    }
    if (cmd === "get") {
      const finding = getFinding(workspace, pos[1] || "");
      if (!finding) { out({ ok: false, error: `finding not found: ${pos[1] || ""}` }); return 1; }
      out({ ok: true, finding });
      return 0;
    }
    if (cmd === "review") {
      const action = flagString(flags, "action") as ReviewAction;
      const finding = reviewFinding(workspace, pos[1] || "", action, {
        note: flagString(flags, "note"),
        duplicate_of: flagString(flags, "duplicate-of") || null,
      });
      out({ ok: true, finding });
      return 0;
    }
    if (cmd === "summary") {
      out({ ok: true, summary: findingsSummary(workspace) });
      return 0;
    }
    if (cmd === "help" || cmd === "--help") {
      console.log(USAGE);
      return 0;
    }
    out({ ok: false, error: `unknown command: ${cmd}`, usage: USAGE });
    return 2;
  } catch (error) {
    out({ ok: false, error: error instanceof Error ? error.message : String(error) });
    return 1;
  }
}

if (/finding-cli\.(js|ts)$/.test(process.argv[1] || "")) void main().then(code => { process.exitCode = code; });
