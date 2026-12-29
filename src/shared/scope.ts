import { readFileSync } from "node:fs";
import { join } from "node:path";

export type ScopeMode = "warn" | "block";

export type Scope = {
  in_scope: string[];
  out_of_scope: string[];
  oast: string[];
  mode: ScopeMode;
};

export type TargetInfo = { raw: string; host: string; port: number | null; path: string | null };

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function emptyScope(): Scope {
  return { in_scope: [], out_of_scope: [], oast: [], mode: "warn" };
}

function stringList(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(v => String(v ?? "").trim()).filter(Boolean);
  if (typeof value === "string") return value.split(/[\s,]+/).map(v => v.trim()).filter(Boolean);
  return [];
}

export function parseScope(raw: unknown): Scope {
  const doc = raw && typeof raw === "object" && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
  const mode = String(doc.mode ?? "warn").trim().toLowerCase() === "block" ? "block" : "warn";
  return {
    in_scope: [...new Set(stringList(doc.in_scope ?? doc.inScope))],
    out_of_scope: [...new Set(stringList(doc.out_of_scope ?? doc.outOfScope))],
    oast: [...new Set(stringList(doc.oast))],
    mode,
  };
}

export function scopePath(workspace: string): string {
  return join(workspace, "scope.json");
}

export function loadScope(workspace: string): Scope | null {
  try {
    const raw = JSON.parse(readFileSync(scopePath(workspace), "utf8")) as unknown;
    return parseScope(raw);
  } catch {
    return null;
  }
}

function ipv4ToInt(host: string): number | null {
  const m = IPV4_RE.exec(host);
  if (!m) return null;
  const parts = m.slice(1).map(p => Number(p));
  if (parts.some(p => p < 0 || p > 255)) return null;
  return ((parts[0]! << 24) | (parts[1]! << 16) | (parts[2]! << 8) | parts[3]!) >>> 0;
}

function inCidr(host: string, rule: string): boolean {
  const slash = rule.indexOf("/");
  if (slash < 0) return false;
  const base = rule.slice(0, slash);
  const bits = Number(rule.slice(slash + 1));
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const ip = ipv4ToInt(host);
  const net = ipv4ToInt(base);
  if (ip === null || net === null) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ip & mask) === (net & mask);
}

/** Parse a URL, host, host:port or CIDR-ish target into host/port. */
export function parseTarget(target: string): TargetInfo | null {
  const raw = String(target || "").trim();
  if (!raw) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try {
      const url = new URL(raw);
      const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : url.protocol === "http:" ? 80 : null;
      return { raw, host: url.hostname.toLowerCase(), port, path: url.pathname || "/" };
    } catch {
      return null;
    }
  }
  const withPort = /^([^\s:/]+):(\d{1,5})$/.exec(raw);
  if (withPort) return { raw, host: withPort[1]!.toLowerCase(), port: Number(withPort[2]), path: null };
  return { raw, host: raw.toLowerCase(), port: null, path: null };
}

function stripUrlRule(rule: string): { host: string; port: number | null; path: string | null } | null {
  const info = parseTarget(rule);
  return info ? { host: info.host, port: info.port, path: info.path } : null;
}

function pathMatches(rulePath: string | null, info: TargetInfo): boolean {
  if (!rulePath || rulePath === "/") return true;
  if (!info.path) return false;
  const base = rulePath.endsWith("/") ? rulePath.slice(0, -1) : rulePath;
  return info.path === base || info.path.startsWith(`${base}/`);
}

function ruleMatches(rule: string, info: TargetInfo): boolean {
  const value = String(rule || "").trim();
  if (!value) return false;
  if (value.includes("/") && !value.includes("://")) return inCidr(info.host, value);
  const parsed = stripUrlRule(value);
  if (!parsed) return false;
  if (parsed.port !== null && info.port !== null && parsed.port !== info.port) return false;
  if (!pathMatches(parsed.path, info)) return false;
  if (parsed.host.startsWith("*.")) {
    const suffix = parsed.host.slice(2);
    return info.host === suffix || info.host.endsWith(`.${suffix}`);
  }
  return parsed.host === info.host;
}

export function matchTarget(scope: Scope | null, target: string): { inScope: boolean; rule: string } {
  const info = parseTarget(target);
  if (!scope) return { inScope: true, rule: "unscoped" };
  const hasRules = scope.in_scope.length + scope.out_of_scope.length + scope.oast.length > 0;
  if (!hasRules) return { inScope: true, rule: "unscoped" };
  if (!info) return { inScope: false, rule: "unparsable_target" };
  for (const rule of scope.out_of_scope) if (ruleMatches(rule, info)) return { inScope: false, rule: `out_of_scope:${rule}` };
  for (const rule of scope.in_scope) if (ruleMatches(rule, info)) return { inScope: true, rule: `in_scope:${rule}` };
  for (const rule of scope.oast) if (ruleMatches(rule, info)) return { inScope: true, rule: `oast:${rule}` };
  return { inScope: false, rule: "not_in_scope" };
}

export function checkTarget(scope: Scope | null, target: string): { allowed: boolean; mode: ScopeMode | "none"; rule: string; host: string } {
  const info = parseTarget(target);
  if (!scope) return { allowed: true, mode: "none", rule: "unscoped", host: info?.host || "" };
  const matched = matchTarget(scope, target);
  if (matched.inScope) return { allowed: true, mode: scope.mode, rule: matched.rule, host: info?.host || "" };
  return { allowed: scope.mode !== "block", mode: scope.mode, rule: matched.rule, host: info?.host || "" };
}

export function scopeSummary(scope: Scope | null): string {
  if (!scope) return "";
  const lines: string[] = [];
  if (scope.in_scope.length) lines.push(`in_scope: ${scope.in_scope.join(", ")}`);
  if (scope.out_of_scope.length) lines.push(`out_of_scope: ${scope.out_of_scope.join(", ")}`);
  if (scope.oast.length) lines.push(`oast: ${scope.oast.join(", ")}`);
  lines.push(`mode: ${scope.mode}`);
  return lines.join("\n");
}
