import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2, FolderOpen } from 'lucide-react';
import { buildRustProjectFiles } from '../rust/rustSources';
import { ProxyState } from '../types/proxy';
import { triggerFileDownload } from '../utils/zipBuilder';
import { SyntaxCodeBlock } from './SyntaxCodeBlock';

interface RustCodeExplorerViewProps {
  state: ProxyState;
  onDownloadZip: () => void;
}

export const RustCodeExplorerView: React.FC<RustCodeExplorerViewProps> = ({
  state,
  onDownloadZip,
}) => {
  const files = useMemo(() => buildRustProjectFiles(state), [state]);
  const [selectedPath, setSelectedPath] = useState<string>('ferroproxy.toml');
  const [copied, setCopied] = useState(false);

  const activeFile = files.find((f) => f.path === selectedPath) ?? files[0];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback ignored if clipboard blocked
    }
  };

  const handleDownloadSingle = () => {
    const filename = activeFile.path.split('/').pop() ?? 'file.txt';
    const blob = new Blob([activeFile.content], { type: 'text/plain;charset=utf-8' });
    triggerFileDownload(blob, filename);
  };

  return (
    <div className="space-y-5">
      {/* Header Strip */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Vollständiges Rust Cargo-Projekt (FerroProxy)
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Leichtgewichtiges Rust-Projekt mit minimalen Cargo-Features (<code className="font-mono">opt-level="z"</code>,{' '}
            <code className="font-mono">lto="fat"</code>, <code className="font-mono">panic="abort"</code>),{' '}
            Zero-Copy <code className="font-mono">mmap</code>-GeoIP,{' '}
            All-in-One <code className="font-mono">alpine:3.24</code>-Dockerfile (non-root, <code className="font-mono">tini</code>, <code className="font-mono">cap_net_bind_service</code>) und live aktualisierter{' '}
            <code className="font-mono">ferroproxy.toml</code>.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            onClick={onDownloadZip}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-orange-700 hover:bg-orange-800 dark:bg-orange-600 dark:hover:bg-orange-500 rounded-lg transition-colors whitespace-nowrap"
          >
            <Download className="w-4 h-4" />
            Komplettes Projekt (.zip) laden
          </button>
        </div>
      </div>

      {/* Quickstart Commands */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
            1. Lokal mit Cargo kompilieren & starten
          </div>
          <pre className="font-mono text-xs text-slate-800 dark:text-slate-200 overflow-x-auto pt-1">
            {`unzip ferroproxy-rust.zip -d ferroproxy && cd ferroproxy\ncargo build --release\nsudo ./target/release/ferroproxy --config ./ferroproxy.toml`}
          </pre>
        </div>
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
            2. Alternativ mit Docker Compose starten
          </div>
          <pre className="font-mono text-xs text-slate-800 dark:text-slate-200 overflow-x-auto pt-1">
            {`unzip ferroproxy-rust.zip -d ferroproxy && cd ferroproxy\ndocker compose up -d --build\ncurl http://127.0.0.1:${state.adminPort}/api/v1/health`}
          </pre>
        </div>
      </div>

      {/* Multi-File Explorer + Editor */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden grid grid-cols-1 lg:grid-cols-12 min-h-[560px]">
        {/* File Tree */}
        <aside className="lg:col-span-3 border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-3">
          <div className="flex items-center gap-2 px-2.5 py-2 text-xs font-semibold text-slate-600 dark:text-slate-400">
            <FolderOpen className="w-4 h-4 text-orange-700 dark:text-orange-400" />
            <span>ferroproxy/</span>
          </div>
          <ul className="space-y-0.5 mt-1">
            {files.map((file) => {
              const isSelected = file.path === activeFile.path;
              const isLiveSynced =
                file.path === 'ferroproxy.toml' || file.path === 'docker-compose.yml';
              return (
                <li key={file.path}>
                  <button
                    onClick={() => setSelectedPath(file.path)}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 text-left text-xs font-mono rounded-lg transition-colors ${
                      isSelected
                        ? 'bg-orange-50 text-orange-800 font-semibold dark:bg-orange-950/60 dark:text-orange-300'
                        : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                    }`}
                  >
                    <span className="flex items-center gap-2 truncate">
                      <FileCode2 className="w-3.5 h-3.5 shrink-0 opacity-70" />
                      <span className="truncate">{file.path}</span>
                    </span>
                    {isLiveSynced && (
                      <span className="text-[10px] font-sans text-orange-700 dark:text-orange-400 shrink-0">
                        Live
                      </span>
                    )}
                  </button>
                </li>
              );
            })}
          </ul>
        </aside>

        {/* File Viewer */}
        <div className="lg:col-span-9 flex flex-col min-w-0">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                {activeFile.path}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {activeFile.description}
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors whitespace-nowrap"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Kopiert' : 'Kopieren'}
              </button>
              <button
                onClick={handleDownloadSingle}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                Datei laden
              </button>
            </div>
          </div>

          <div className="flex-1 max-h-[620px] overflow-auto py-3 bg-white dark:bg-slate-950/60">
            <SyntaxCodeBlock code={activeFile.content} language={activeFile.language} />
          </div>
        </div>
      </div>
    </div>
  );
};
