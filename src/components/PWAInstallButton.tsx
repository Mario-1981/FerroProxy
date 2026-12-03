import React, { useState } from 'react';
import { Download, PlusSquare, Share, Smartphone, X } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';

export const PWAInstallButton: React.FC = () => {
  const { isInstallable, isInstalled, isIOS, isIPad, isIOSSafari, install } = usePWAInstall();
  const [showIOSGuide, setShowIOSGuide] = useState(false);

  if (isInstalled) {
    return null;
  }

  // Chromium / Android / Desktop native install prompt
  if (isInstallable) {
    return (
      <button
        type="button"
        onClick={() => void install()}
        title="FerroProxy als Web-App installieren"
        className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
      >
        <Download className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400" />
        <span className="hidden sm:inline">App installieren</span>
      </button>
    );
  }

  // iPhone & iPad Safari install guide
  if (isIOS) {
    const deviceLabel = isIPad ? 'iPad' : 'iPhone';
    return (
      <>
        <button
          type="button"
          onClick={() => setShowIOSGuide(true)}
          title={`FerroProxy auf dem ${deviceLabel} installieren`}
          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
        >
          <Smartphone className="w-3.5 h-3.5 text-orange-600 dark:text-orange-400" />
          <span>App installieren</span>
        </button>

        {showIOSGuide && (
          <div
            className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-slate-950/60 backdrop-blur-xs p-4"
            role="dialog"
            aria-modal="true"
            aria-labelledby="ios-pwa-title"
            onClick={() => setShowIOSGuide(false)}
          >
            <div
              className="w-full max-w-md rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-xl space-y-4"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-3">
                  <img
                    src="/apple-touch-icon.png"
                    alt="FerroProxy App-Icon"
                    className="w-11 h-11 rounded-xl border border-slate-200 dark:border-slate-700 shrink-0"
                  />
                  <div>
                    <h3
                      id="ios-pwa-title"
                      className="font-display font-semibold text-base text-slate-900 dark:text-slate-100"
                    >
                      Auf {deviceLabel} installieren
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      FerroProxy im Vollbild wie eine native App nutzen
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setShowIOSGuide(false)}
                  aria-label="Schließen"
                  className="p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 rounded-lg"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              {!isIOSSafari && (
                <div className="rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/60 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-300">
                  Hinweis: Öffne diese Seite in <strong>Safari</strong>, um FerroProxy direkt zum
                  Home-Bildschirm hinzuzufügen.
                </div>
              )}

              <ol className="space-y-3 text-sm text-slate-700 dark:text-slate-300">
                <li className="flex items-start gap-3">
                  <span className="w-6 h-6 rounded-md bg-orange-100 dark:bg-orange-950/60 text-orange-700 dark:text-orange-400 font-semibold text-xs flex items-center justify-center shrink-0 mt-0.5">
                    1
                  </span>
                  <span>
                    Tippe in der Safari-Leiste auf das{' '}
                    <span className="inline-flex items-center gap-1 font-medium text-slate-900 dark:text-slate-100">
                      <Share className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400" />
                      Teilen
                    </span>
                    -Symbol.
                  </span>
                </li>
                <li className="flex items-start gap-3">
                  <span className="w-6 h-6 rounded-md bg-orange-100 dark:bg-orange-950/60 text-orange-700 dark:text-orange-400 font-semibold text-xs flex items-center justify-center shrink-0 mt-0.5">
                    2
                  </span>
                  <span>
                    Wähle im Menü{' '}
                    <span className="inline-flex items-center gap-1 font-medium text-slate-900 dark:text-slate-100">
                      <PlusSquare className="w-3.5 h-3.5 text-slate-600 dark:text-slate-300" />
                      Zum Home-Bildschirm
                    </span>
                    .
                  </span>
                </li>
                <li className="flex items-start gap-3">
                  <span className="w-6 h-6 rounded-md bg-orange-100 dark:bg-orange-950/60 text-orange-700 dark:text-orange-400 font-semibold text-xs flex items-center justify-center shrink-0 mt-0.5">
                    3
                  </span>
                  <span>
                    Bestätige oben rechts mit <strong>Hinzufügen</strong>.
                  </span>
                </li>
              </ol>

              <button
                type="button"
                onClick={() => setShowIOSGuide(false)}
                className="w-full py-2.5 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors"
              >
                Verstanden
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
};
