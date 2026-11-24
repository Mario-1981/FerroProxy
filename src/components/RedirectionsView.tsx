import React, { useState } from 'react';
import { ArrowRightLeft, Edit3, Plus, Trash2, X } from 'lucide-react';
import { RedirectCode, RedirectionHost, TlsCertificate } from '../types/proxy';

interface RedirectionsViewProps {
  redirections: RedirectionHost[];
  certificates: TlsCertificate[];
  onSave: (item: RedirectionHost) => void;
  onDelete: (id: string) => void;
  onToggle: (id: string) => void;
}

const emptyRedirection = (): RedirectionHost => ({
  id: `redir-${Date.now()}`,
  domainNames: [],
  forwardScheme: 'https',
  forwardDomainName: '',
  httpCode: 301,
  preservePath: true,
  certificateId: null,
  forceSsl: true,
  blockExploits: true,
  enabled: true,
  createdAt: new Date().toISOString().slice(0, 10),
});

export const RedirectionsView: React.FC<RedirectionsViewProps> = ({
  redirections,
  certificates,
  onSave,
  onDelete,
  onToggle,
}) => {
  const [editing, setEditing] = useState<RedirectionHost | null>(null);
  const [domainInput, setDomainInput] = useState('');
  const [error, setError] = useState<string | null>(null);

  const openEditor = (item?: RedirectionHost) => {
    const target = item ? { ...item, domainNames: [...item.domainNames] } : emptyRedirection();
    setEditing(target);
    setDomainInput(target.domainNames.join(', '));
    setError(null);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    const domains = domainInput
      .split(/[\s,;]+/)
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean);
    if (domains.length === 0 || !editing.forwardDomainName.trim()) {
      setError('Bitte Quell-Domain(s) und Ziel-Domain angeben.');
      return;
    }
    onSave({ ...editing, domainNames: domains });
    setEditing(null);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Leiten Sie komplette Domains dauerhaft oder temporär (HTTP 301–308) an eine neue Zieladresse weiter.
        </p>
        <button
          onClick={() => openEditor()}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4" />
          Weiterleitung hinzufügen
        </button>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        {redirections.length === 0 ? (
          <div className="py-16 px-6 text-center space-y-3">
            <ArrowRightLeft className="w-8 h-8 text-slate-400 mx-auto" />
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Keine Weiterleitungen konfiguriert
            </div>
            <button
              onClick={() => openEditor()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
            >
              <Plus className="w-3.5 h-3.5" />
              Erste Weiterleitung anlegen
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">Quell-Domains</th>
                  <th className="py-3 px-4">Ziel</th>
                  <th className="py-3 px-4">HTTP-Code</th>
                  <th className="py-3 px-4">Optionen</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-5 text-right">Aktionen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {redirections.map((item) => (
                  <tr
                    key={item.id}
                    className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-3.5 px-5 font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100">
                      {item.domainNames.join(', ')}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {item.forwardScheme}://{item.forwardDomainName}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs font-semibold tabular-nums text-slate-800 dark:text-slate-200">
                      {item.httpCode}
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400">
                      {item.preservePath ? 'Pfad erhalten' : 'Nur Stamm-URL'}
                      {item.certificateId ? ' · TLS' : ''}
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <button
                        onClick={() => onToggle(item.id)}
                        className={`text-xs font-medium hover:underline ${
                          item.enabled
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {item.enabled ? 'Aktiv' : 'Deaktiviert'}
                      </button>
                    </td>
                    <td className="py-3.5 px-5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <button
                          onClick={() => openEditor(item)}
                          aria-label="Bearbeiten"
                          className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
                        >
                          <Edit3 className="w-4 h-4" />
                        </button>
                        <button
                          onClick={() => onDelete(item.id)}
                          aria-label="Löschen"
                          className="p-2 text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-md"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={handleSubmit}
            className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Weiterleitung konfigurieren
              </h2>
              <button type="button" onClick={() => setEditing(null)} className="p-1 text-slate-500">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-6 space-y-4">
              {error && (
                <div className="p-3 text-xs text-red-700 dark:text-red-300 bg-red-50 dark:bg-red-950/50 rounded-lg border border-red-200 dark:border-red-900">
                  {error}
                </div>
              )}

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Quell-Domains
                </span>
                <input
                  type="text"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  placeholder="www.meinedomain.de, meinedomain.de"
                  className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <div className="grid grid-cols-12 gap-3">
                <label className="col-span-4 block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Schema
                  </span>
                  <select
                    value={editing.forwardScheme}
                    onChange={(e) =>
                      setEditing({
                        ...editing,
                        forwardScheme: e.target.value as 'http' | 'https' | '$scheme',
                      })
                    }
                    className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  >
                    <option value="https">https</option>
                    <option value="http">http</option>
                    <option value="$scheme">$scheme</option>
                  </select>
                </label>
                <label className="col-span-8 block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Ziel-Domain / Pfad
                  </span>
                  <input
                    type="text"
                    value={editing.forwardDomainName}
                    onChange={(e) => setEditing({ ...editing, forwardDomainName: e.target.value })}
                    placeholder="app.meinedomain.de"
                    className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    HTTP-Statuscode
                  </span>
                  <select
                    value={editing.httpCode}
                    onChange={(e) =>
                      setEditing({ ...editing, httpCode: Number(e.target.value) as RedirectCode })
                    }
                    className="w-full px-3 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  >
                    <option value={301}>301 — Moved Permanently</option>
                    <option value={302}>302 — Found</option>
                    <option value={307}>307 — Temporary Redirect</option>
                    <option value={308}>308 — Permanent Redirect</option>
                  </select>
                </label>

                <label className="block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    TLS-Zertifikat
                  </span>
                  <select
                    value={editing.certificateId ?? ''}
                    onChange={(e) =>
                      setEditing({ ...editing, certificateId: e.target.value || null })
                    }
                    className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  >
                    <option value="">Keines</option>
                    {certificates.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.niceName}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="space-y-2 pt-1">
                <label className="flex items-center gap-2.5 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editing.preservePath}
                    onChange={(e) => setEditing({ ...editing, preservePath: e.target.checked })}
                    className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  Pfad und Query-Parameter beibehalten
                </label>
                <label className="flex items-center gap-2.5 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editing.blockExploits}
                    onChange={(e) => setEditing({ ...editing, blockExploits: e.target.checked })}
                    className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  Exploit-Muster vor Weiterleitung blockieren
                </label>
              </div>
            </div>
            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-3 bg-slate-50/60 dark:bg-slate-900">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="px-4 py-2 text-sm font-medium text-slate-600 dark:text-slate-300"
              >
                Abbrechen
              </button>
              <button
                type="submit"
                className="px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
              >
                Speichern
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
