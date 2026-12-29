export type Profile = "ctf" | "engagement";

export function normalizeProfile(raw: unknown): Profile {
  const value = String(raw ?? "").trim().toLowerCase();
  return value === "engagement" ? "engagement" : "ctf";
}

/** Runtime profile. Defaults to `ctf`, which preserves every legacy default. */
export function currentProfile(env: NodeJS.ProcessEnv = process.env): Profile {
  return normalizeProfile(env.HEIMDALL_PROFILE);
}

export function isEngagement(env: NodeJS.ProcessEnv = process.env): boolean {
  return currentProfile(env) === "engagement";
}

/**
 * Findings/verification/report are always available on disk; this switch decides
 * whether the runtime wires them into prompts, verification loops and acceptance.
 */
export function findingsEnabled(env: NodeJS.ProcessEnv = process.env, profile?: Profile): boolean {
  const raw = String(env.HEIMDALL_FINDINGS ?? "").trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(raw)) return true;
  if (["0", "false", "no", "off"].includes(raw)) return false;
  return (profile ?? currentProfile(env)) === "engagement";
}
