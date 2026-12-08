import React, { useCallback, useEffect, useState } from 'react';
import { Check, Copy, Plus, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react';
import type {
  CrowdSecCaptchaAction,
  CrowdSecConfig,
  CrowdSecDecision,
  CrowdSecDecisionType,
  CrowdSecMode,
} from '../types/proxy';

interface CrowdSecRuntimeStatus {
  enabled: boolean;
  mode: 'stream' | 'live';
  lapiUrl: string;
  apiKeyConfigured: boolean;
  connected: boolean;
  lastSyncAt: string | null;
  lastError: string | null;
  liveDecisionsCount: number;
  manualDecisionsCount: number;
  blockedRequestsTotal: number;
  captchaChallengesTotal: number;
  appsecEnabled: boolean;
  appsecBlockedTotal: number;
}

interface CrowdSecViewProps {
  crowdsec: CrowdSecConfig;
  authToken: string;
  onSave: (cfg: CrowdSecConfig & { apiKey?: string }) => Promise<string | null>;
}

const ENV_VAR_RE = /^[A-Z][A-Z0-9_]*$/;

const isValidHttpUrl = (value: string): boolean => {
  try {
    const u = new URL(value.trim());
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
};

export const CrowdSecView: React.FC<CrowdSecViewProps> = ({ crowdsec, authToken, onSave }) => {
  const [form, setForm] = useState<CrowdSecConfig>({
    ...crowdsec,
    whitelistCidrs: [...crowdsec.whitelistCidrs],
    decisions: crowdsec.decisions.map((d) => ({ ...d })),
  });
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const [runtimeStatus, setRuntimeStatus] = useState<CrowdSecRuntimeStatus | null>(null);
  const [liveDecisions, setLiveDecisions] = useState<CrowdSecDecision[]>([]);
  const [syncingLapi, setSyncingLapi] = useState(false);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);

  // Formular für neue lokale Decision (cscli / manuelle Sperre)
  const [newValue, setNewValue] = useState('');
  const [newType, setNewType] = useState<CrowdSecDecisionType>('ban');
  const [newScenario, setNewScenario] = useState('crowdsecurity/http-probing');
  const [newDuration, setNewDuration] = useState('4h');

  const fetchRuntimeStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/v1/crowdsec/status', {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.ok) {
        const data = (await res.json()) as {
          status: CrowdSecRuntimeStatus;
          liveDecisions: CrowdSecDecision[];
        };
        setRuntimeStatus(data.status);
        setLiveDecisions(data.liveDecisions || []);
      }
    } catch {
      // ignore transient errors
    }
  }, [authToken]);

  useEffect(() => {
    setForm({
      ...crowdsec,
      whitelistCidrs: [...crowdsec.whitelistCidrs],
      decisions: crowdsec.decisions.map((d) => ({ ...d })),
    });
  }, [crowdsec]);

  useEffect(() => {
    void fetchRuntimeStatus();
  }, [fetchRuntimeStatus, crowdsec]);

  const bouncerCliCmd = 'docker exec crowdsec cscli bouncers add ferroproxy-bouncer -o raw';

  const handleCopyCli = () => {
    navigator.clipboard?.writeText(bouncerCliCmd).catch(() => {});
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  const persist = async (nextConfig: CrowdSecConfig, includeApiKey = false) => {
    setError(null);
    if (nextConfig.enabled) {
      if (!isValidHttpUrl(nextConfig.lapiUrl)) {
        setError('Bitte eine gültige CrowdSec LAPI-URL (http:// oder https://) angeben.');
        return;
      }
      if (!ENV_VAR_RE.test(nextConfig.apiKeyEnv.trim())) {
        setError(
          'Bitte einen gültigen Namen für die Umgebungsvariable angeben (z. B. CROWDSEC_LAPI_KEY).'
        );
        return;
      }
      if (nextConfig.appsecEnabled && !isValidHttpUrl(nextConfig.appsecUrl)) {
        setError('Bitte eine gültige CrowdSec AppSec-URL (http:// oder https://) angeben.');
        return;
      }
    }

    setSaving(true);
    const err = await onSave({
      ...nextConfig,
      lapiUrl: nextConfig.lapiUrl.trim(),
      apiKeyEnv: nextConfig.apiKeyEnv.trim(),
      appsecUrl: nextConfig.appsecUrl.trim(),
      ...(includeApiKey && apiKeyInput.trim() ? { apiKey: apiKeyInput.trim() } : {}),
    });
    setSaving(false);
    if (err) {
      setError(err);
    } else {
      if (includeApiKey && apiKeyInput.trim()) setApiKeyInput('');
      void fetchRuntimeStatus();
    }
  };

  const handleSyncNow = async () => {
    setSyncingLapi(true);
    setSyncMessage(null);
    setError(null);
    try {
      const res = await fetch('/api/v1/crowdsec/sync', {
        method: 'POST',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      const data = (await res.json()) as {
        ok?: boolean;
        message?: string;
        status?: CrowdSecRuntimeStatus;
        liveDecisions?: CrowdSecDecision[];
      };
      if (data.status) setRuntimeStatus(data.status);
      if (data.liveDecisions) setLiveDecisions(data.liveDecisions);
      if (res.ok && data.ok) {
        setSyncMessage(data.message || 'CrowdSec LAPI erfolgreich synchronisiert.');
      } else {
        setError(data.message || 'LAPI-Synchronisierung fehlgeschlagen.');
      }
    } catch {
      setError('Verbindung zum Server fehlgeschlagen.');
    } finally {
      setSyncingLapi(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void persist(form, true);
  };

  const handleAddDecision = (e: React.FormEvent) => {
    e.preventDefault();
    const val = newValue.trim();
    if (!val) return;
    const dec: CrowdSecDecision = {
      id: `cs-dec-${Date.now()}`,
      scope: val.includes('/') ? 'range' : 'ip',
      value: val,
      type: newType,
      origin: 'cscli',
      scenario: newScenario.trim() || 'manual/cscli-ban',
      duration: newDuration.trim() || '4h',
    };
    const next: CrowdSecConfig = {
      ...form,
      decisions: [dec, ...form.decisions],
    };
    setForm(next);
    setNewValue('');
    void persist(next, false);
  };

  const handleRemoveDecision = (id: string) => {
    const next: CrowdSecConfig = {
      ...form,
      decisions: form.decisions.filter((d) => d.id !== id),
    };
    setForm(next);
    void persist(next, false);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Live <strong>CrowdSec LAPI & AppSec Bouncer</strong>: synchronisiert aktive
          IP/CIDR-Sperren und Community-Blocklisten automatisch mit Ihrer CrowdSec-Instanz und
          leitet <code className="font-mono text-xs">captcha</code>-Entscheidungen direkt an den
          eingebauten <strong>SHA-256 Proof-of-Work Bot-Schutz</strong> weiter.
        </p>
        <button
          type="button"
          onClick={() => void handleSyncNow()}
          disabled={syncingLapi || !form.enabled}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:border-orange-500 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${syncingLapi ? 'animate-spin' : ''}`} />
          {syncingLapi ? 'Synchronisiere…' : 'Jetzt mit LAPI synchronisieren'}
        </button>
      </div>

      {/* Live LAPI Runtime Status Bar */}
      {runtimeStatus && (
        <section className="grid grid-cols-2 sm:grid-cols-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 text-xs">
          <div className="p-4">
            <div className="text-slate-500 dark:text-slate-400">LAPI-Verbindung</div>
            <div
              className={`mt-1 font-semibold ${
                runtimeStatus.connected
                  ? 'text-emerald-700 dark:text-emerald-400'
                  : runtimeStatus.apiKeyConfigured
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-slate-600 dark:text-slate-300'
              }`}
            >
              {runtimeStatus.connected
                ? 'Verbunden (Live)'
                : runtimeStatus.apiKeyConfigured
                  ? 'Nicht erreichbar'
                  : 'Kein API-Key'}
            </div>
            {runtimeStatus.lastSyncAt && (
              <div className="mt-0.5 text-[11px] font-mono text-slate-400 truncate">
                Sync: {new Date(runtimeStatus.lastSyncAt).toLocaleTimeString('de-DE')}
              </div>
            )}
          </div>
          <div className="p-4">
            <div className="text-slate-500 dark:text-slate-400">Live-LAPI Sperren</div>
            <div className="mt-1 text-lg font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {runtimeStatus.liveDecisionsCount}
            </div>
          </div>
          <div className="p-4">
            <div className="text-slate-500 dark:text-slate-400">Blockierte Anfragen</div>
            <div className="mt-1 text-lg font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {runtimeStatus.blockedRequestsTotal}
            </div>
          </div>
          <div className="p-4">
            <div className="text-slate-500 dark:text-slate-400">PoW-Challenges / AppSec</div>
            <div className="mt-1 text-lg font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {runtimeStatus.captchaChallengesTotal} / {runtimeStatus.appsecBlockedTotal}
            </div>
          </div>
        </section>
      )}

      {syncMessage && (
        <div className="p-3 text-xs text-emerald-800 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/40 rounded-lg border border-emerald-200 dark:border-emerald-900">
          {syncMessage}
        </div>
      )}

      {runtimeStatus?.lastError && !error && (
        <div className="p-3 text-xs text-amber-800 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/40 rounded-lg border border-amber-200 dark:border-amber-900">
          LAPI-Hinweis: {runtimeStatus.lastError}
        </div>
      )}

      {/* Bouncer Configuration */}
      <form
        onSubmit={handleSubmit}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
      >
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-4 h-4 text-orange-700 dark:text-orange-400" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              CrowdSec LAPI & AppSec Konfiguration
            </h2>
          </div>
          <label className="inline-flex items-center gap-2 text-sm font-medium text-slate-800 dark:text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={form.enabled}
              onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
              className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
            />
            CrowdSec Bouncer aktivieren
          </label>
        </div>

        <div className="p-6 space-y-5">
          {error && (
            <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 rounded-lg border border-red-200 dark:border-red-900">
              {error}
            </div>
          )}

          {/* Setup CLI Snippet */}
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Bouncer-Key auf Ihrem CrowdSec-Server erzeugen:
              </div>
              <code className="block font-mono text-xs text-slate-800 dark:text-slate-200 mt-0.5 break-all">
                {bouncerCliCmd}
              </code>
            </div>
            <button
              type="button"
              onClick={handleCopyCli}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:border-orange-500 rounded-md text-slate-700 dark:text-slate-200 shrink-0"
            >
              {copiedCmd ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedCmd ? 'Kopiert' : 'Kopieren'}
            </button>
          </div>

          <div
            className={`space-y-4 ${!form.enabled ? 'opacity-50 pointer-events-none' : ''}`}
          >
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  CrowdSec LAPI-URL
                </span>
                <input
                  type="text"
                  value={form.lapiUrl}
                  onChange={(e) => setForm({ ...form, lapiUrl: e.target.value })}
                  placeholder="http://crowdsec:8080"
                  className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  LAPI-Key Umgebungsvariable
                </span>
                <input
                  type="text"
                  value={form.apiKeyEnv}
                  onChange={(e) => setForm({ ...form, apiKeyEnv: e.target.value })}
                  placeholder="CROWDSEC_LAPI_KEY"
                  className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Optional: LAPI-Key direkt hinterlegen
                </span>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  placeholder={
                    runtimeStatus?.apiKeyConfigured
                      ? '•••••••• (bereits konfiguriert)'
                      : 'Leer = aus Umgebungsvariable'
                  }
                  className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Bouncer-Modus
                </span>
                <select
                  value={form.mode}
                  onChange={(e) => setForm({ ...form, mode: e.target.value as CrowdSecMode })}
                  className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                >
                  <option value="stream">Stream (Empfohlen · lokaler Cache)</option>
                  <option value="live">Live (LAPI pro Anfrage)</option>
                </select>
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Sync-Intervall (Sek.)
                </span>
                <input
                  type="number"
                  min={5}
                  max={300}
                  value={form.updateFrequencySecs}
                  onChange={(e) =>
                    setForm({ ...form, updateFrequencySecs: Number(e.target.value) || 10 })
                  }
                  className="w-full px-3 py-2 font-mono text-xs tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  HTTP-Status bei Ban
                </span>
                <select
                  value={form.banHttpStatus}
                  onChange={(e) =>
                    setForm({ ...form, banHttpStatus: Number(e.target.value) === 429 ? 429 : 403 })
                  }
                  className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                >
                  <option value={403}>403 Forbidden</option>
                  <option value={429}>429 Too Many Requests</option>
                </select>
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Aktion bei „captcha“
                </span>
                <select
                  value={form.captchaAction}
                  onChange={(e) =>
                    setForm({ ...form, captchaAction: e.target.value as CrowdSecCaptchaAction })
                  }
                  className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                >
                  <option value="pow_challenge">SHA-256 PoW (lokal)</option>
                  <option value="ban">Wie Ban blockieren</option>
                </select>
              </label>
            </div>

            <label className="block">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Whitelist IPs / CIDRs (werden nie von CrowdSec blockiert)
              </span>
              <input
                type="text"
                value={form.whitelistCidrs.join(', ')}
                onChange={(e) =>
                  setForm({
                    ...form,
                    whitelistCidrs: e.target.value
                      .split(/[\s,;]+/)
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
                placeholder="127.0.0.1/32, ::1/128, 10.8.0.0/24, 192.168.0.0/16"
                className="w-full px-3 py-2 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
              />
            </label>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
              <label className="flex items-start gap-2.5 p-3 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.failOpen}
                  onChange={(e) => setForm({ ...form, failOpen: e.target.checked })}
                  className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                />
                <span>
                  <span className="block text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Fail-Open bei LAPI-Ausfall
                  </span>
                  <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                    Wenn CrowdSec kurz neu startet, bleibt der Proxy erreichbar (empfohlen).
                  </span>
                </span>
              </label>

              <div className="p-3 border border-slate-200 dark:border-slate-800 rounded-lg space-y-2">
                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.appsecEnabled}
                    onChange={(e) => setForm({ ...form, appsecEnabled: e.target.checked })}
                    className="mt-0.5 rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  <span>
                    <span className="block text-xs font-semibold text-slate-900 dark:text-slate-100">
                      CrowdSec AppSec (WAF / Virtual Patching) aktivieren
                    </span>
                    <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                      Prüft Anfragen live gegen die CrowdSec AppSec-Engine (Port 7422).
                    </span>
                  </span>
                </label>
                {form.appsecEnabled && (
                  <input
                    type="text"
                    value={form.appsecUrl}
                    onChange={(e) => setForm({ ...form, appsecUrl: e.target.value })}
                    placeholder="http://crowdsec:7422"
                    className="w-full px-2.5 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                  />
                )}
              </div>
            </div>
          </div>
        </div>

        <div className="px-6 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900 flex items-center justify-between gap-3">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Wird sofort live in der Proxy-Engine übernommen und dauerhaft gespeichert.
          </span>
          <button
            type="submit"
            disabled={saving}
            className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
          >
            {saving ? 'Speichere…' : 'Einstellungen speichern'}
          </button>
        </div>
      </form>

      {/* Live LAPI Decisions (read-only snapshot from CrowdSec server) */}
      {liveDecisions.length > 0 && (
        <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Synchronisierte LAPI Decisions ({liveDecisions.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Automatisch von der verbundenen CrowdSec-Instanz bezogene Sperren.
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">IP / Bereich</th>
                  <th className="py-3 px-4">Aktion</th>
                  <th className="py-3 px-4">Quelle</th>
                  <th className="py-3 px-4">Szenario</th>
                  <th className="py-3 px-5">Dauer</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                {liveDecisions.map((dec) => (
                  <tr key={dec.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-5 font-mono font-medium text-slate-900 dark:text-slate-100">
                      {dec.value}
                    </td>
                    <td className="py-3 px-4 font-mono">
                      <span
                        className={
                          dec.type === 'ban'
                            ? 'font-semibold text-red-700 dark:text-red-400'
                            : 'font-semibold text-amber-700 dark:text-amber-400'
                        }
                      >
                        {dec.type === 'ban'
                          ? `ban (${form.banHttpStatus})`
                          : form.captchaAction === 'pow_challenge'
                            ? 'captcha → PoW'
                            : `captcha → ban (${form.banHttpStatus})`}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400">{dec.origin}</td>
                    <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300">{dec.scenario}</td>
                    <td className="py-3 px-5 font-mono tabular-nums text-slate-600 dark:text-slate-400">
                      {dec.duration}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Local / Manual Decisions */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Lokale Sperrliste ({form.decisions.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Zusätzliche lokale IP/CIDR-Sperren, die unmittelbar live im Proxy greifen.
            </p>
          </div>
        </div>

        <form
          onSubmit={handleAddDecision}
          className="px-6 py-4 bg-slate-50/60 dark:bg-slate-950/40 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-2.5"
        >
          <input
            type="text"
            value={newValue}
            onChange={(e) => setNewValue(e.target.value)}
            placeholder="IP oder CIDR (z. B. 198.51.100.99 oder 203.0.113.0/24)"
            className="flex-1 min-w-[200px] px-3 py-1.5 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md"
          />
          <select
            value={newType}
            onChange={(e) => setNewType(e.target.value as CrowdSecDecisionType)}
            className="px-2.5 py-1.5 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md"
          >
            <option value="ban">ban</option>
            <option value="captcha">captcha (→ PoW)</option>
          </select>
          <input
            type="text"
            value={newScenario}
            onChange={(e) => setNewScenario(e.target.value)}
            placeholder="Szenario (z. B. crowdsecurity/http-probing)"
            className="w-56 px-3 py-1.5 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md"
          />
          <input
            type="text"
            value={newDuration}
            onChange={(e) => setNewDuration(e.target.value)}
            placeholder="4h"
            className="w-20 px-2.5 py-1.5 font-mono text-xs bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 dark:bg-slate-700 hover:bg-slate-800 rounded-md whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            Decision hinzufügen
          </button>
        </form>

        {form.decisions.length === 0 ? (
          <div className="py-10 px-6 text-center text-xs text-slate-500 dark:text-slate-400">
            Aktuell keine lokalen Decisions hinterlegt.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">IP / Bereich</th>
                  <th className="py-3 px-4">Aktion</th>
                  <th className="py-3 px-4">Quelle</th>
                  <th className="py-3 px-4">Szenario</th>
                  <th className="py-3 px-4">Restdauer</th>
                  <th className="py-3 px-5 text-right">Entfernen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                {form.decisions.map((dec) => (
                  <tr
                    key={dec.id}
                    className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-3 px-5 font-mono font-medium text-slate-900 dark:text-slate-100">
                      {dec.value}
                    </td>
                    <td className="py-3 px-4 font-mono">
                      <span
                        className={
                          dec.type === 'ban'
                            ? 'font-semibold text-red-700 dark:text-red-400'
                            : 'font-semibold text-amber-700 dark:text-amber-400'
                        }
                      >
                        {dec.type === 'ban'
                          ? `ban (${form.banHttpStatus})`
                          : form.captchaAction === 'pow_challenge'
                            ? 'captcha → PoW'
                            : `captcha → ban (${form.banHttpStatus})`}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-400">
                      {dec.origin}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700 dark:text-slate-300">
                      {dec.scenario}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-400">
                      {dec.duration}
                    </td>
                    <td className="py-3 px-5 text-right">
                      <button
                        type="button"
                        onClick={() => handleRemoveDecision(dec.id)}
                        aria-label="Decision entfernen"
                        className="p-1.5 text-slate-400 hover:text-red-600 rounded-md"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
