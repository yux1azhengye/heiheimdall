export type ParsedArgs = { pos: string[]; flags: Record<string, string | boolean> };

/** Minimal `--key value` / `--key=value` / `--flag` parser shared by the new CLIs. */
export function parseArgs(argv: string[]): ParsedArgs {
  const pos: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--") {
      pos.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith("--") && arg.length > 2) {
      const eq = arg.indexOf("=");
      if (eq > 2) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
        continue;
      }
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      pos.push(arg);
    }
  }
  return { pos, flags };
}

export function flagString(flags: Record<string, string | boolean>, ...names: string[]): string {
  for (const name of names) {
    const value = flags[name];
    if (typeof value === "string" && value.trim()) return value.trim();
  }
  return "";
}

export function flagBool(flags: Record<string, string | boolean>, name: string): boolean {
  const value = flags[name];
  if (value === true) return true;
  return ["1", "true", "yes", "on"].includes(String(value ?? "").trim().toLowerCase());
}
