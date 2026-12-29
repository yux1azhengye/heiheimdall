import { useCallback, useEffect, useState } from "react";
import { Button, Input, Select, Tag } from "antd";
import { useDesk } from "../store";
import { api } from "../api";

type FindingRow = {
  id: string;
  title: string;
  category: string;
  severity: string;
  status: string;
  task_code?: string;
  asset?: { target?: string; endpoint?: string | null; host?: string; port?: number | null };
  verifier?: { check_id?: string | null; attempts?: number; last_error?: string | null; assurance?: string | null };
  evidence_refs?: string[];
};

type ScopeState = { in_scope: string[]; out_of_scope: string[]; oast: string[]; mode: "warn" | "block" };
type SummaryState = { total?: number; verified?: number; candidate?: number; false_positive?: number; duplicate?: number; retest_pending?: number };

const SEV_COLOR: Record<string, string> = { critical: "red", high: "volcano", medium: "gold", low: "blue", info: "default" };
const STATUS_COLOR: Record<string, string> = { verified: "green", candidate: "gold", retest_pending: "orange", duplicate: "default", false_positive: "default" };

function splitLines(text: string): string[] {
  return text.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
}

export function FindingsPage() {
  const { t, lang, projects, currentProject, loadWorkspace } = useDesk();
  const pid = currentProject()?.id || "";
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [summary, setSummary] = useState<SummaryState>({});
  const [assets, setAssets] = useState<Record<string, unknown>[]>([]);
  const [scopeIn, setScopeIn] = useState("");
  const [scopeOut, setScopeOut] = useState("");
  const [scopeOast, setScopeOast] = useState("");
  const [scopeMode, setScopeMode] = useState<"warn" | "block">("warn");
  const [report, setReport] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => { if (!projects.length) void loadWorkspace(); }, [projects.length, loadWorkspace]);

  const load = useCallback(async () => {
    if (!pid) return;
    const [f, s, a] = await Promise.all([
      api<{ items?: FindingRow[]; summary?: SummaryState }>(`/api/projects/${pid}/findings`),
      api<{ scope?: ScopeState }>(`/api/projects/${pid}/scope`),
      api<{ items?: Record<string, unknown>[] }>(`/api/projects/${pid}/assets`),
    ]);
    setFindings(f.items || []);
    setSummary(f.summary || {});
    setAssets(a.items || []);
    const sc = s.scope;
    if (sc) {
      setScopeIn((sc.in_scope || []).join("\n"));
      setScopeOut((sc.out_of_scope || []).join("\n"));
      setScopeOast((sc.oast || []).join("\n"));
      setScopeMode(sc.mode === "block" ? "block" : "warn");
    }
  }, [pid]);

  useEffect(() => { void load(); }, [load]);

  async function review(id: string, action: string) {
    if (!pid) return;
    setBusy(true);
    try {
      const rec = await api<Record<string, unknown>>(`/api/projects/${pid}/findings/${encodeURIComponent(id)}/review`, {
        method: "POST",
        body: JSON.stringify({ action }),
      });
      setNotice(rec.ok === false ? String(rec.error || "error") : "");
    } finally {
      setBusy(false);
    }
    await load();
  }

  async function verifyAll() {
    if (!pid) return;
    setBusy(true);
    setNotice(t("findingsBusy"));
    try {
      const rec = await api<{ workspaces?: { verified?: string[]; failed?: string[] }[] }>(`/api/projects/${pid}/findings/verify`, {
        method: "POST",
        body: "{}",
      });
      let verified = 0;
      let failed = 0;
      for (const ws of rec.workspaces || []) {
        verified += (ws.verified || []).length;
        failed += (ws.failed || []).length;
      }
      setNotice(t("findingsVerifyDone", { verified, failed }));
    } finally {
      setBusy(false);
    }
    await load();
  }

  async function buildReport() {
    if (!pid) return;
    setBusy(true);
    setNotice(t("findingsBusy"));
    try {
      const built = await api<{ ok?: boolean; error?: string }>(`/api/projects/${pid}/report/build`, {
        method: "POST",
        body: JSON.stringify({ lang, format: "dir" }),
      });
      if (built.ok === false) {
        setNotice(String(built.error || "error"));
        return;
      }
      const rec = await api<{ report?: { markdown?: string } }>(`/api/projects/${pid}/report?lang=${lang}`);
      setReport(rec.report?.markdown || "");
      setNotice(t("findingsBuildDone"));
    } finally {
      setBusy(false);
    }
  }

  async function saveScope() {
    if (!pid) return;
    setBusy(true);
    try {
      const rec = await api<{ ok?: boolean; error?: string }>(`/api/projects/${pid}/scope`, {
        method: "POST",
        body: JSON.stringify({
          in_scope: splitLines(scopeIn),
          out_of_scope: splitLines(scopeOut),
          oast: splitLines(scopeOast),
          mode: scopeMode,
        }),
      });
      setNotice(rec.ok === false ? String(rec.error || "error") : t("findingsScopeSaved"));
    } finally {
      setBusy(false);
    }
    await load();
  }

  if (!pid) {
    return (
      <section className="page">
        <p className="empty-hint">{t("findingsPickProject")}</p>
      </section>
    );
  }

  return (
    <section className="page findings-page">
      <p className="page-lede">{t("findingsLede")}</p>
      <p className="findings-summary">
        {t("findingsSummary", {
          total: summary.total || 0,
          verified: summary.verified || 0,
          candidate: summary.candidate || 0,
          false_positive: summary.false_positive || 0,
          duplicate: summary.duplicate || 0,
          retest_pending: summary.retest_pending || 0,
        })}
      </p>
      <div className="findings-actions">
        <Button onClick={() => void verifyAll()} disabled={busy}>{t("findingsVerifyAll")}</Button>
        <Button type="primary" onClick={() => void buildReport()} disabled={busy}>{t("findingsBuildReport")}</Button>
        {notice ? <span className="findings-notice">{notice}</span> : null}
      </div>

      {!findings.length ? (
        <p className="empty-hint">{t("findingsEmpty")}</p>
      ) : (
        <div className="findings-table-wrap">
          <table className="findings-table">
            <thead>
              <tr>
                <th>{t("findingsColId")}</th>
                <th>{t("findingsColSev")}</th>
                <th>{t("findingsColStatus")}</th>
                <th>{t("findingsColTitle")}</th>
                <th>{t("findingsColTarget")}</th>
                <th>{t("findingsColTask")}</th>
                <th>{t("findingsColActions")}</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id}>
                  <td><code>{f.id}</code></td>
                  <td><Tag color={SEV_COLOR[f.severity] || "default"}>{f.severity}</Tag></td>
                  <td><Tag color={STATUS_COLOR[f.status] || "default"}>{f.status}</Tag></td>
                  <td>
                    <strong>{f.title}</strong>
                    <div className="findings-sub">{f.category}{f.verifier?.check_id ? ` · ${f.verifier.check_id}` : ""}{f.verifier?.assurance ? ` · ${f.verifier.assurance}` : ""}</div>
                  </td>
                  <td><code>{f.asset?.target || "—"}</code></td>
                  <td>{f.task_code || "—"}</td>
                  <td className="findings-row-actions">
                    <Button size="small" disabled={busy} onClick={() => void review(f.id, "verify")}>{t("findingsActVerify")}</Button>
                    <Button size="small" disabled={busy} onClick={() => void review(f.id, "false_positive")}>{t("findingsActFp")}</Button>
                    <Button size="small" disabled={busy} onClick={() => void review(f.id, "duplicate")}>{t("findingsActDup")}</Button>
                    <Button size="small" disabled={busy} onClick={() => void review(f.id, "retest")}>{t("findingsActRetest")}</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <section className="findings-section">
        <h3>{t("findingsScopeTitle")}</h3>
        <label className="findings-field">
          <span>{t("findingsScopeIn")}</span>
          <Input.TextArea rows={3} value={scopeIn} onChange={(e) => setScopeIn(e.target.value)} />
        </label>
        <label className="findings-field">
          <span>{t("findingsScopeOut")}</span>
          <Input.TextArea rows={2} value={scopeOut} onChange={(e) => setScopeOut(e.target.value)} />
        </label>
        <label className="findings-field">
          <span>{t("findingsScopeOast")}</span>
          <Input.TextArea rows={2} value={scopeOast} onChange={(e) => setScopeOast(e.target.value)} />
        </label>
        <label className="findings-field">
          <span>{t("findingsScopeMode")}</span>
          <Select
            style={{ maxWidth: 260 }}
            value={scopeMode}
            onChange={(v) => setScopeMode(v === "block" ? "block" : "warn")}
            options={[
              { value: "warn", label: t("findingsScopeWarn") },
              { value: "block", label: t("findingsScopeBlock") },
            ]}
          />
        </label>
        <Button onClick={() => void saveScope()} disabled={busy}>{t("findingsScopeSave")}</Button>
      </section>

      {assets.length ? (
        <section className="findings-section">
          <h3>{t("findingsAssetsTitle")}</h3>
          <ul className="findings-assets">
            {assets.map((a, i) => (
              <li key={i}>
                <code>{String(a.host || "")}{a.port != null && String(a.port) !== "" ? `:${String(a.port)}` : ""}</code>
                {a.protocol ? ` · ${String(a.protocol)}` : ""}
                {a.status ? ` · ${String(a.status)}` : ""}
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <section className="findings-section">
        <h3>{t("findingsReportTitle")}</h3>
        {report ? <pre className="findings-report">{report}</pre> : <p className="empty-hint">{t("findingsReportEmpty")}</p>}
      </section>
    </section>
  );
}
