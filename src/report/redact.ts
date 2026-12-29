/** Remove secrets/credentials from free text before it lands in a report or bundle. */
export function redactSecrets(text: string): string {
  return String(text ?? "")
    .replace(/flag\{[^{}]*\}/gi, "[flag omitted]")
    .replace(/((?:proxy-)?authorization["']?\s*[:=]\s*["']?)([^"'\r\n,}]+)/gi, "$1[redacted]")
    .replace(/((?:set-)?cookie["']?\s*[:=]\s*["']?)([^"'\r\n,}]+)/gi, "$1[redacted]")
    .replace(/(\b(?:password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?token|session[_-]?id)["']?\s*[:=]\s*["']?)([^"'\s,;&}]+)/gi, "$1[redacted]");
}
