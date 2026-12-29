import { checkTarget, loadScope } from "../shared/scope.js";

const URL_RE = /https?:\/\/[^\s'"`<>|;)]+/gi;
const HOSTPORT_RE = /(?:^|[\s'"`=@(])((?:[a-z0-9-]+\.)*[a-z0-9-]+|\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})(?=[/\s'"`),;]|$)/gi;

/** Extract concrete network targets from a command line (URLs and host:port tokens). */
export function extractTargets(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(URL_RE)) out.add(m[0].replace(/[.,;:]+$/, ""));
  for (const m of text.matchAll(HOSTPORT_RE)) out.add(`${m[1]}:${m[2]}`);
  return [...out];
}

/**
 * Scope gate for shell/curl hooks: only active when scope.json sets mode=block
 * and declares at least one rule. Returns a reason string when a target is out of scope.
 */
export function scopeBlockReason(workspace: string, text: string): string | null {
  const scope = loadScope(workspace);
  if (!scope || scope.mode !== "block") return null;
  const hasRules = scope.in_scope.length + scope.out_of_scope.length + scope.oast.length > 0;
  if (!hasRules) return null;
  for (const target of extractTargets(text)) {
    const res = checkTarget(scope, target);
    if (!res.allowed && res.mode === "block") {
      return `scope: ${target} is outside authorized scope (${res.rule})`;
    }
  }
  return null;
}
