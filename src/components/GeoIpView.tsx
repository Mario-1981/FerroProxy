import React, { useEffect, useMemo, useState } from 'react';
import { Globe, MapPin, Plus, Search } from 'lucide-react';
import {
  GEO_COUNTRIES,
  GEO_REGION_PRESETS,
  GEO_TEST_SAMPLES,
  getCountryName,
  simulateGeoLookup,
} from '../data/geoipCatalog';
import type {
  GeoIpBlockStatus,
  GeoIpConfig,
  GeoIpMode,
  GeoIpProvider,
  GeoIpUnknownAction,
} from '../types/proxy';
import { matchesCidr } from '../utils/requestTracer';

interface GeoIpViewProps {
  geoIp: GeoIpConfig;
  onSave: (cfg: GeoIpConfig) => Promise<string | null>;
}

const MMDB_PATH_RE = /^[A-Za-z0-9_./-]+\.mmdb$/;
const HEADER_NAME_RE = /^[A-Za-z0-9-]{1,64}$/;

const parseAsns = (raw: string): number[] =>
  Array.from(
    new Set(
      raw
        .split(/[\s,;]+/)
        .map((t) => Number(t.replace(/^AS/i, '').trim()))
        .filter((n) => Number.isInteger(n) && n >= 1 && n <= 4294967295)
    )
  );

export const GeoIpView: React.FC<GeoIpViewProps> = ({ geoIp, onSave }) => {
  const [form, setForm] = useState<GeoIpConfig>({
    ...geoIp,
    countries: [...geoIp.countries],
    blockedAsns: [...geoIp.blockedAsns],
    bypassCidrs: [...geoIp.bypassCidrs],
  });
  const [search, setSearch] = useState('');
  const [manualIso, setManualIso] = useState('');
  const [asnInput, setAsnInput] = useState(geoIp.blockedAsns.map((n) => `AS${n}`).join(', '));
  const [testIp, setTestIp] = useState('114.114.114.114');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setForm({
      ...geoIp,
      countries: [...geoIp.countries],
      blockedAsns: [...geoIp.blockedAsns],
      bypassCidrs: [...geoIp.bypassCidrs],
    });
    setAsnInput(geoIp.blockedAsns.map((n) => `AS${n}`).join(', '));
  }, [geoIp]);

  const filteredCountries = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return GEO_COUNTRIES;
    return GEO_COUNTRIES.filter(
      (c) =>
        c.code.toLowerCase().includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.region.toLowerCase().includes(q)
    );
  }, [search]);

  const toggleCountry = (code: string) => {
    const upper = code.toUpperCase();
    setForm((prev) => ({
      ...prev,
      countries: prev.countries.includes(upper)
        ? prev.countries.filter((c) => c !== upper)
        : [...prev.countries, upper].sort(),
    }));
  };

  const addManualIso = () => {
    const codes = manualIso
      .split(/[\s,;]+/)
      .map((s) => s.trim().toUpperCase())
      .filter((s) => /^[A-Z]{2}$/.test(s));
    if (codes.length === 0) return;
    setForm((prev) => ({
      ...prev,
      countries: Array.from(new Set([...prev.countries, ...codes])).sort(),
    }));
    setManualIso('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const dbPath = form.dbPath.trim();
    const asnDbPath = form.asnDbPath.trim();
    const headerName = form.countryHeaderName.trim();

    if (form.enabled && (dbPath.includes('..') || !MMDB_PATH_RE.test(dbPath))) {
      setError('Bitte einen sicheren .mmdb-Pfad ohne ".." angeben.');
      return;
    }
    if (asnDbPath && (asnDbPath.includes('..') || !MMDB_PATH_RE.test(asnDbPath))) {
      setError('Bitte einen sicheren .mmdb-Pfad für die ASN-Datenbank angeben.');
      return;
    }
    if (!HEADER_NAME_RE.test(headerName)) {
      setError('Ungültiger Header-Name (nur Buchstaben, Ziffern und Bindestrich).');
      return;
    }

    setSaving(true);
    const err = await onSave({
      ...form,
      dbPath,
      asnDbPath,
      countryHeaderName: headerName,
      blockedAsns: parseAsns(asnInput),
    });
    setSaving(false);
    if (err) setError(err);
  };

  const sim = useMemo(() => {
    const ip = testIp.trim();
    const lookup = simulateGeoLookup(ip);
    const asns = parseAsns(asnInput);
    if (!form.enabled) return { lookup, blocked: false, reason: 'GeoIP-Blocker deaktiviert.' };
    const bypass = form.bypassCidrs.find((c) => matchesCidr(ip, c));
    if (bypass) return { lookup, blocked: false, reason: `Bypass-CIDR (${bypass}).` };
    if (lookup.isPrivate && form.allowPrivateIps) {
      return { lookup, blocked: false, reason: 'Privates/lokales Netz immer erlaubt.' };
    }
    if (lookup.asn && asns.includes(lookup.asn)) {
      return { lookup, blocked: true, reason: `AS${lookup.asn} auf ASN-Sperrliste.` };
    }
    if (!lookup.countryCode) {
      const blk = form.unknownCountryAction === 'block';
      return { lookup, blocked: blk, reason: blk ? 'Unbekannte IP blockiert.' : 'Unbekannte IP erlaubt.' };
    }
    const hit = form.countries.includes(lookup.countryCode);
    const blocked = form.mode === 'blocklist' ? hit : !hit;
    return {
      lookup,
      blocked,
      reason: blocked
        ? `${lookup.countryCode} durch ${form.mode === 'allowlist' ? 'Allowlist' : 'Blocklist'} gesperrt.`
        : `${lookup.countryCode} freigegeben.`,
    };
  }, [testIp, form, asnInput]);

  return (
    <div className="space-y-5">
      <p className="text-sm text-slate-600 dark:text-slate-400">
        Lokaler <strong>GeoIP-Blocker</strong> in Rust via Zero-Copy <code className="font-mono text-xs">mmap</code> (MaxMind GeoLite2 / DB-IP Lite <code className="font-mono text-xs">.mmdb</code>) — ohne externe API-Aufrufe und mit minimalem RAM-Bedarf.
      </p>

      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
      >
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <MapPin className="w-4 h-4 text-orange-700 dark:text-orange-400" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Globale GeoIP-Richtlinie
            </h2>
          </div>
          <label className="inline-flex items-center gap-2 text-sm font-medium text-slate-800 dark:text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={form.enabled}
              onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
              className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
            />
            Aktiviert
          </label>
        </div>

        <div className="p-5 space-y-4">
          {error && (
            <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 rounded-lg border border-red-200 dark:border-red-900">
              {error}
            </div>
          )}

          <div className={`space-y-4 ${!form.enabled ? 'opacity-50 pointer-events-none' : ''}`}>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Datenbank-Quelle
                </span>
                <select
                  value={form.provider}
                  onChange={(e) => {
                    const provider = e.target.value as GeoIpProvider;
                    setForm({
                      ...form,
                      provider,
                      dbPath:
                        provider === 'dbip_lite'
                          ? '/data/geoip/dbip-country-lite.mmdb'
                          : '/data/geoip/GeoLite2-Country.mmdb',
                    });
                  }}
                  className="w-full px-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                >
                  <option value="maxmind_geolite2">MaxMind GeoLite2 (.mmdb)</option>
                  <option value="dbip_lite">DB-IP Lite (.mmdb · ohne Account)</option>
                  <option value="custom_mmdb">Eigene MMDB-Datei</option>
                </select>
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Länder-MMDB Pfad
                </span>
                <input
                  type="text"
                  value={form.dbPath}
                  onChange={(e) => setForm({ ...form, dbPath: e.target.value })}
                  className="w-full px-3 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Optional: ASN-MMDB Pfad
                </span>
                <input
                  type="text"
                  value={form.asnDbPath}
                  onChange={(e) => setForm({ ...form, asnDbPath: e.target.value })}
                  placeholder="/data/geoip/GeoLite2-ASN.mmdb"
                  className="w-full px-3 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Modus
                </span>
                <select
                  value={form.mode}
                  onChange={(e) => setForm({ ...form, mode: e.target.value as GeoIpMode })}
                  className="w-full px-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                >
                  <option value="blocklist">Blocklist (Länder sperren)</option>
                  <option value="allowlist">Allowlist (nur Länder zulassen)</option>
                </select>
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  HTTP-Status
                </span>
                <select
                  value={form.blockHttpStatus}
                  onChange={(e) =>
                    setForm({ ...form, blockHttpStatus: Number(e.target.value) as GeoIpBlockStatus })
                  }
                  className="w-full px-3 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                >
                  <option value={403}>403 Forbidden</option>
                  <option value={451}>451 Unavailable For Legal Reasons</option>
                  <option value={429}>429 Too Many Requests</option>
                </select>
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Unbekannte IPs
                </span>
                <select
                  value={form.unknownCountryAction}
                  onChange={(e) =>
                    setForm({ ...form, unknownCountryAction: e.target.value as GeoIpUnknownAction })
                  }
                  className="w-full px-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                >
                  <option value="allow">Zulassen (Fail-Open)</option>
                  <option value="block">Blockieren (Strikt)</option>
                </select>
              </label>
            </div>

            {/* Compact Country Selector */}
            <div className="border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {form.mode === 'allowlist' ? 'Erlaubte' : 'Gesperrte'} Länder ({form.countries.length})
                  {form.countries.length > 0 && (
                    <span className="ml-2 font-mono font-normal text-slate-500">
                      {form.countries.join(', ')}
                    </span>
                  )}
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(GEO_REGION_PRESETS).map(([key, preset]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() =>
                        setForm({
                          ...form,
                          mode: key === 'high_bot' ? 'blocklist' : 'allowlist',
                          countries: [...preset.codes],
                        })
                      }
                      className="px-2 py-1 text-[11px] font-medium border border-slate-200 dark:border-slate-700 rounded hover:border-orange-500"
                    >
                      {preset.label}
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={() => setForm({ ...form, countries: [] })}
                    className="px-2 py-1 text-[11px] text-slate-500 border border-slate-200 dark:border-slate-700 rounded hover:text-red-600"
                  >
                    Leeren
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <div className="relative flex-1 min-w-[180px]">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="search"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Land oder ISO suchen…"
                    className="w-full pl-8 pr-2.5 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                  />
                </div>
                <div className="flex gap-1.5">
                  <input
                    type="text"
                    value={manualIso}
                    onChange={(e) => setManualIso(e.target.value)}
                    placeholder="ISO (z. B. RO, BG)"
                    className="w-32 px-2.5 py-1.5 font-mono text-xs uppercase bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-md"
                  />
                  <button
                    type="button"
                    onClick={addManualIso}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium bg-slate-900 dark:bg-slate-700 text-white rounded-md"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    ISO
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-1.5 max-h-48 overflow-y-auto">
                {filteredCountries.map((c) => {
                  const active = form.countries.includes(c.code);
                  return (
                    <button
                      key={c.code}
                      type="button"
                      onClick={() => toggleCountry(c.code)}
                      className={`flex items-center justify-between px-2.5 py-1.5 text-xs rounded border text-left transition-colors ${
                        active
                          ? form.mode === 'allowlist'
                            ? 'border-emerald-600 bg-emerald-50/80 text-emerald-900 dark:bg-emerald-950/50 dark:text-emerald-200'
                            : 'border-red-600 bg-red-50/80 text-red-900 dark:bg-red-950/50 dark:text-red-200'
                          : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                      }`}
                    >
                      <span className="truncate">{c.name}</span>
                      <span className="font-mono text-[11px] font-semibold opacity-80">{c.code}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  ASN-Sperrliste (optional, z. B. AS14061, AS9009)
                </span>
                <input
                  type="text"
                  value={asnInput}
                  onChange={(e) => setAsnInput(e.target.value)}
                  placeholder="AS14061, AS9009"
                  className="w-full px-3 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Bypass IPs / CIDRs
                </span>
                <input
                  type="text"
                  value={form.bypassCidrs.join(', ')}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      bypassCidrs: e.target.value
                        .split(/[\s,;]+/)
                        .map((s) => s.trim())
                        .filter(Boolean),
                    })
                  }
                  className="w-full px-3 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="flex items-start gap-2 p-2.5 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer text-xs">
                <input
                  type="checkbox"
                  checked={form.allowPrivateIps}
                  onChange={(e) => setForm({ ...form, allowPrivateIps: e.target.checked })}
                  className="mt-0.5 rounded border-slate-300 text-orange-700"
                />
                <span>
                  <strong className="block">Private Netze erlauben</strong>
                  <span className="text-[11px] text-slate-500">RFC1918, Loopback & VPN</span>
                </span>
              </label>

              <div className="p-2.5 border border-slate-200 dark:border-slate-800 rounded-lg space-y-1.5 text-xs">
                <label className="flex items-start gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.injectCountryHeader}
                    onChange={(e) => setForm({ ...form, injectCountryHeader: e.target.checked })}
                    className="mt-0.5 rounded border-slate-300 text-orange-700"
                  />
                  <span>
                    <strong className="block">Header an Upstream</strong>
                    <span className="text-[11px] text-slate-500">inkl. Anti-Spoofing</span>
                  </span>
                </label>
                {form.injectCountryHeader && (
                  <input
                    type="text"
                    value={form.countryHeaderName}
                    onChange={(e) => setForm({ ...form, countryHeaderName: e.target.value })}
                    className="w-full px-2 py-1 font-mono text-[11px] bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded"
                  />
                )}
              </div>

              <label className="flex items-start gap-2 p-2.5 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer text-xs">
                <input
                  type="checkbox"
                  checked={form.autoUpdateContainer}
                  onChange={(e) => setForm({ ...form, autoUpdateContainer: e.target.checked })}
                  className="mt-0.5 rounded border-slate-300 text-orange-700"
                />
                <span>
                  <strong className="block">Docker geoipupdate</strong>
                  <span className="text-[11px] text-slate-500">Optionaler Auto-Updater</span>
                </span>
              </label>
            </div>
          </div>
        </div>

        <div className="px-5 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-900 flex items-center justify-between gap-3">
          <span className="text-xs text-slate-500">
            Zero-Copy <code className="font-mono">mmap</code> in <code className="font-mono">src/geoip.rs</code>
          </span>
          <button
            type="submit"
            disabled={saving}
            className="px-4 py-1.5 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 rounded-lg disabled:opacity-50"
          >
            {saving ? 'Speichere…' : 'Speichern'}
          </button>
        </div>
      </form>

      {/* Compact Live Lookup Strip */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <Globe className="w-4 h-4 text-orange-700 dark:text-orange-400" />
            Schnelltest (GeoIP-Lookup)
          </div>
          <div className="flex flex-wrap gap-1.5">
            {GEO_TEST_SAMPLES.map((s) => (
              <button
                key={s.ip}
                type="button"
                onClick={() => setTestIp(s.ip)}
                className="px-2 py-0.5 text-[11px] font-mono border border-slate-200 dark:border-slate-700 rounded hover:border-orange-500"
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>
        <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-center">
          <input
            type="text"
            value={testIp}
            onChange={(e) => setTestIp(e.target.value)}
            className="sm:w-52 px-3 py-1.5 font-mono text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
          />
          <div className="flex-1 flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 text-xs">
            <span className="text-slate-700 dark:text-slate-300">
              <strong className="font-mono">
                {sim.lookup.isPrivate
                  ? 'Privat'
                  : sim.lookup.countryCode
                    ? `${sim.lookup.countryCode} (${getCountryName(sim.lookup.countryCode)})`
                    : 'Unbekannt'}
              </strong>{' '}
              — {sim.reason}
            </span>
            <span
              className={`font-mono font-bold ${
                sim.blocked ? 'text-red-700 dark:text-red-400' : 'text-emerald-700 dark:text-emerald-400'
              }`}
            >
              {sim.blocked ? `HTTP ${form.blockHttpStatus}` : 'PASS'}
            </span>
          </div>
        </div>
      </section>
    </div>
  );
};
