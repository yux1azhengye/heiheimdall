import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildReport } from "../report/build.js";
import { exportReport } from "../report/export.js";
import { flagBool, flagString, parseArgs } from "./cli-args.js";

const USAGE = [
  "Usage:",
  "  heimdall-report build [--lang zh|en] [--out DIR] [--stdout] [--workspace DIR]",
  "  heimdall-report export [--lang zh|en] [--format dir|tar.gz] [--out DIR] [--workspace DIR]",
].join("\n");

export async function main(argv = process.argv.slice(2)): Promise<number> {
  const { pos, flags } = parseArgs(argv);
  const cmd = pos[0] || "build";
  const workspace = flagString(flags, "workspace") || process.env.HEIMDALL_WORKSPACE || process.cwd();
  const lang = flagString(flags, "lang") === "en" ? "en" : "zh";
  try {
    if (cmd === "build") {
      const built = buildReport(workspace, { lang });
      const outDir = flagString(flags, "out") || join(workspace, "report");
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, "report.md"), built.markdown, "utf8");
      writeFileSync(join(outDir, "report.json"), JSON.stringify(built.json, null, 2) + "\n", "utf8");
      if (flagBool(flags, "stdout")) {
        console.log(built.markdown);
      } else {
        console.log(JSON.stringify({ ok: true, markdown: join(outDir, "report.md"), json: join(outDir, "report.json"), summary: built.json.summary }));
      }
      return 0;
    }
    if (cmd === "export") {
      const result = exportReport(workspace, {
        lang,
        format: flagString(flags, "format") === "tar.gz" ? "tar.gz" : "dir",
        outDir: flagString(flags, "out") || undefined,
      });
      console.log(JSON.stringify({ ok: true, ...result }));
      return 0;
    }
    console.log(JSON.stringify({ ok: false, error: `unknown command: ${cmd}`, usage: USAGE }));
    return 2;
  } catch (error) {
    console.error(JSON.stringify({ ok: false, error: error instanceof Error ? error.message : String(error) }));
    return 1;
  }
}

if (/report-cli\.(js|ts)$/.test(process.argv[1] || "")) void main().then(code => { process.exitCode = code; });
