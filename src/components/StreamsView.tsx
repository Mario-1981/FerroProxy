import React, { useState } from 'react';
import { Edit3, Network, Plus, Trash2, X } from 'lucide-react';
import { StreamRule } from '../types/proxy';

interface StreamsViewProps {
  streams: StreamRule[];
  onSave: (stream: StreamRule) => void;
  onDelete: (id: string) => void;
  onToggle: (id: string) => void;
}

const emptyStream = (): StreamRule => ({
  id: `stream-${Date.now()}`,
  name: '',
  incomingPort: 5432,
  forwardingHost: '10.0.1.10',
  forwardingPort: 5432,
  tcpForwarding: true,
  udpForwarding: false,
  enabled: true,
  createdAt: new Date().toISOString().slice(0, 10),
});

export const StreamsView: React.FC<StreamsViewProps> = ({
  streams,
  onSave,
  onDelete,
  onToggle,
}) => {
  const [editing, setEditing] = useState<StreamRule | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    if (!editing.name.trim() || !editing.forwardingHost.trim()) {
      setError('Bitte Bezeichnung und Ziel-Host angeben.');
      return;
    }
    if (!editing.tcpForwarding && !editing.udpForwarding) {
      setError('Mindestens TCP oder UDP muss aktiviert sein.');
      return;
    }
    onSave(editing);
    setEditing(null);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Leiten Sie TCP- und UDP-Traffic auf Layer 4 direkt weiter (z. B. PostgreSQL, SSH, WireGuard, MQTT).
          Konfigurierte Ports erscheinen automatisch auch in der generierten <code className="font-mono text-xs">docker-compose.yml</code>.
        </p>
        <button
          onClick={() => {
            setEditing(emptyStream());
            setError(null);
          }}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4" />
          Stream hinzufügen
        </button>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        {streams.length === 0 ? (
          <div className="py-16 px-6 text-center space-y-3">
            <Network className="w-8 h-8 text-slate-400 mx-auto" />
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Keine TCP/UDP-Streams vorhanden
            </div>
            <button
              onClick={() => setEditing(emptyStream())}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-orange-700 hover:bg-orange-800 rounded-lg"
            >
              <Plus className="w-3.5 h-3.5" />
              Ersten Stream anlegen
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">Dienst</th>
                  <th className="py-3 px-4">Eingangs-Port</th>
                  <th className="py-3 px-4">Weiterleitung an</th>
                  <th className="py-3 px-4">Protokoll</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-5 text-right">Aktionen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {streams.map((s) => {
                  const protos = [
                    s.tcpForwarding ? 'TCP' : null,
                    s.udpForwarding ? 'UDP' : null,
                  ].filter(Boolean);
                  return (
                    <tr
                      key={s.id}
                      className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="py-3.5 px-5 font-medium text-slate-900 dark:text-slate-100">
                        {s.name}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs font-semibold tabular-nums text-slate-800 dark:text-slate-200">
                        :{s.incomingPort}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300">
                        {s.forwardingHost}:{s.forwardingPort}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs text-slate-600 dark:text-slate-400">
                        {protos.join(' / ')}
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <button
                          onClick={() => onToggle(s.id)}
                          className={`text-xs font-medium hover:underline ${
                            s.enabled
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-slate-500 dark:text-slate-400'
                          }`}
                        >
                          {s.enabled ? 'Aktiv' : 'Deaktiviert'}
                        </button>
                      </td>
                      <td className="py-3.5 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={() => {
                              setEditing({ ...s });
                              setError(null);
                            }}
                            aria-label="Bearbeiten"
                            className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md"
                          >
                            <Edit3 className="w-4 h-4" />
                          </button>
                          <button
                            onClick={() => onDelete(s.id)}
                            aria-label="Löschen"
                            className="p-2 text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-md"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {editing && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[1px]">
          <form
            onSubmit={handleSubmit}
            className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden"
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                TCP/UDP-Stream konfigurieren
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
                  Bezeichnung
                </span>
                <input
                  type="text"
                  value={editing.name}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  placeholder="z. B. PostgreSQL Primär"
                  className="w-full px-3.5 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <label className="block">
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Eingehender Port (FerroProxy)
                </span>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={editing.incomingPort}
                  onChange={(e) =>
                    setEditing({ ...editing, incomingPort: Number(e.target.value) || 1 })
                  }
                  className="w-full px-3.5 py-2 font-mono text-sm tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                />
              </label>

              <div className="grid grid-cols-12 gap-3">
                <label className="col-span-8 block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Ziel-Host / IP
                  </span>
                  <input
                    type="text"
                    value={editing.forwardingHost}
                    onChange={(e) => setEditing({ ...editing, forwardingHost: e.target.value })}
                    className="w-full px-3.5 py-2 font-mono text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
                <label className="col-span-4 block">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Ziel-Port
                  </span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={editing.forwardingPort}
                    onChange={(e) =>
                      setEditing({ ...editing, forwardingPort: Number(e.target.value) || 1 })
                    }
                    className="w-full px-3 py-2 font-mono text-sm tabular-nums bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-700 rounded-lg"
                  />
                </label>
              </div>

              <div className="flex items-center gap-6 pt-1">
                <label className="inline-flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editing.tcpForwarding}
                    onChange={(e) => setEditing({ ...editing, tcpForwarding: e.target.checked })}
                    className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  TCP-Forwarding
                </label>
                <label className="inline-flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editing.udpForwarding}
                    onChange={(e) => setEditing({ ...editing, udpForwarding: e.target.checked })}
                    className="rounded border-slate-300 text-orange-700 focus:ring-orange-600"
                  />
                  UDP-Forwarding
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
