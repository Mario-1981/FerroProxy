import React, { useMemo } from 'react';

interface SyntaxCodeBlockProps {
  code: string;
  language: 'rust' | 'toml' | 'dockerfile' | 'yaml' | 'markdown' | 'shell';
}

const RUST_KEYWORDS = new Set([
  'as', 'async', 'await', 'break', 'const', 'continue', 'crate', 'else', 'enum',
  'extern', 'false', 'fn', 'for', 'if', 'impl', 'in', 'let', 'loop', 'match',
  'mod', 'move', 'mut', 'pub', 'ref', 'return', 'self', 'Self', 'static',
  'struct', 'super', 'trait', 'true', 'type', 'unsafe', 'use', 'where', 'while',
]);

const RUST_TYPES = new Set([
  'Arc', 'ArcSwap', 'Result', 'Option', 'String', 'Vec', 'HashMap', 'SocketAddr',
  'PathBuf', 'Path', 'Bytes', 'StatusCode', 'Request', 'Response', 'HeaderMap',
  'HeaderName', 'HeaderValue', 'IpAddr', 'IpNet', 'DashMap', 'Mutex', 'AppConfig',
  'ProxyHost', 'RedirectionHost', 'StreamRule', 'TlsCertificate', 'AccessList',
  'CustomLocation', 'ProxyContext', 'DynamicCertResolver', 'StreamManager',
  'CertifiedKey', 'CancellationToken', 'u16', 'u64', 'usize', 'bool', 'str',
]);

function highlightRustLine(line: string): React.ReactNode[] {
  const commentIdx = line.indexOf('//');
  const codePart = commentIdx >= 0 ? line.slice(0, commentIdx) : line;
  const commentPart = commentIdx >= 0 ? line.slice(commentIdx) : '';

  const tokens: React.ReactNode[] = [];
  const regex = /("(?:[^"\\]|\\.)*"|#[a-zA-Z0-9_[\]()":=\s.,-]+|\b[a-zA-Z_][a-zA-Z0-9_]*!?|\b\d+\b)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = regex.exec(codePart)) !== null) {
    if (match.index > lastIndex) {
      tokens.push(codePart.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith('"')) {
      tokens.push(
        <span key={idx++} className="text-emerald-700 dark:text-emerald-400">
          {token}
        </span>
      );
    } else if (token.startsWith('#[')) {
      tokens.push(
        <span key={idx++} className="text-amber-700 dark:text-amber-400">
          {token}
        </span>
      );
    } else if (token.endsWith('!')) {
      tokens.push(
        <span key={idx++} className="text-orange-700 dark:text-orange-400 font-medium">
          {token}
        </span>
      );
    } else if (RUST_KEYWORDS.has(token)) {
      tokens.push(
        <span key={idx++} className="text-orange-700 dark:text-orange-400 font-medium">
          {token}
        </span>
      );
    } else if (RUST_TYPES.has(token)) {
      tokens.push(
        <span key={idx++} className="text-sky-700 dark:text-sky-300">
          {token}
        </span>
      );
    } else if (/^\d+$/.test(token)) {
      tokens.push(
        <span key={idx++} className="text-indigo-700 dark:text-indigo-300">
          {token}
        </span>
      );
    } else {
      tokens.push(token);
    }
    lastIndex = regex.lastIndex;
  }

  if (lastIndex < codePart.length) {
    tokens.push(codePart.slice(lastIndex));
  }
  if (commentPart) {
    tokens.push(
      <span key="c" className="text-slate-400 dark:text-slate-500 italic">
        {commentPart}
      </span>
    );
  }
  return tokens;
}

function highlightTomlOrYamlLine(line: string): React.ReactNode {
  const trimmed = line.trim();
  if (trimmed.startsWith('#')) {
    return <span className="text-slate-400 dark:text-slate-500 italic">{line}</span>;
  }
  if (trimmed.startsWith('[')) {
    return <span className="text-orange-700 dark:text-orange-400 font-semibold">{line}</span>;
  }
  const eqIdx = line.indexOf('=');
  if (eqIdx > 0) {
    const key = line.slice(0, eqIdx);
    const val = line.slice(eqIdx + 1);
    return (
      <>
        <span className="text-sky-700 dark:text-sky-300">{key}</span>
        <span className="text-slate-400">=</span>
        <span className="text-emerald-700 dark:text-emerald-400">{val}</span>
      </>
    );
  }
  const colonIdx = line.indexOf(':');
  if (colonIdx > 0 && !trimmed.startsWith('-')) {
    const key = line.slice(0, colonIdx);
    const val = line.slice(colonIdx + 1);
    return (
      <>
        <span className="text-sky-700 dark:text-sky-300">{key}</span>
        <span className="text-slate-400">:</span>
        <span className="text-emerald-700 dark:text-emerald-400">{val}</span>
      </>
    );
  }
  return line;
}

export const SyntaxCodeBlock: React.FC<SyntaxCodeBlockProps> = ({ code, language }) => {
  const lines = useMemo(() => code.split('\n'), [code]);

  return (
    <div className="overflow-auto font-mono text-[12.5px] leading-6 text-slate-800 dark:text-slate-200">
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((line, i) => (
            <tr
              key={i}
              className="hover:bg-slate-100/80 dark:hover:bg-slate-800/50 transition-colors"
            >
              <td className="select-none text-right pr-4 pl-4 py-0 text-slate-400 dark:text-slate-600 tabular-nums w-12 align-top border-r border-slate-200/70 dark:border-slate-800/80">
                {i + 1}
              </td>
              <td className="pl-4 pr-6 py-0 whitespace-pre">
                {language === 'rust'
                  ? highlightRustLine(line)
                  : language === 'toml' || language === 'yaml'
                    ? highlightTomlOrYamlLine(line)
                    : line}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
};
