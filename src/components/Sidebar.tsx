import React from 'react';
import {
  Activity,
  ArrowRightLeft,
  Code2,
  FileCode2,
  Globe,
  LayoutDashboard,
  LayoutTemplate,
  LogOut,
  MapPin,
  Network,
  ShieldAlert,
  ShieldCheck,
  ShieldEllipsis,
  Users,
  X,
} from 'lucide-react';
import type { AdminUser, NavSection, ProxyState } from '../types/proxy';

interface SidebarProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  state: ProxyState;
  currentUser: AdminUser;
  clientIp: string;
  onLogout: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeSection,
  onSelectSection,
  state,
  currentUser,
  clientIp,
  onLogout,
  mobileOpen,
  onCloseMobile,
}) => {
  const navGroups: {
    label: string;
    items: {
      id: NavSection;
      label: string;
      icon: React.FC<{ className?: string }>;
      count?: number;
    }[];
  }[] = [
    {
      label: 'Verwaltung',
      items: [
        { id: 'overview', label: 'Übersicht', icon: LayoutDashboard },
        {
          id: 'hosts',
          label: 'Proxy-Hosts',
          icon: Globe,
          count: state.proxyHosts.length,
        },
        {
          id: 'redirections',
          label: 'Weiterleitungen',
          icon: ArrowRightLeft,
          count: state.redirectionHosts.length,
        },
        {
          id: 'streams',
          label: 'TCP/UDP-Streams',
          icon: Network,
          count: state.streams.length,
        },
        {
          id: 'well-known',
          label: 'Well-Known',
          icon: FileCode2,
          count: (state.wellKnownEntries || []).length,
        },
        {
          id: 'default-page',
          label: 'Default-Seite',
          icon: LayoutTemplate,
        },
      ],
    },
    {
      label: 'Sicherheit & Zugriff',
      items: [
        {
          id: 'certificates',
          label: 'SSL-Zertifikate',
          icon: ShieldCheck,
          count: state.certificates.length,
        },
        {
          id: 'access',
          label: 'Zugriffslisten',
          icon: ShieldEllipsis,
          count: state.accessLists.length,
        },
        {
          id: 'crowdsec',
          label: 'CrowdSec Bouncer',
          icon: ShieldAlert,
          count: state.crowdsec.enabled ? state.crowdsec.decisions.length : 0,
        },
        {
          id: 'geoip',
          label: 'GeoIP-Blocker',
          icon: MapPin,
          count: state.geoIp.enabled ? state.geoIp.countries.length : 0,
        },
        {
          id: 'users',
          label: 'Admins, 2FA & IPs',
          icon: Users,
          count: state.users.length,
        },
      ],
    },
    {
      label: 'Werkzeuge & Rust',
      items: [
        { id: 'tester', label: 'Routing-Tester', icon: Activity },
        {
          id: 'rust-code',
          label: 'Rust-Quellcode',
          icon: Code2,
        },
      ],
    },
  ];

  const handleSelect = (id: NavSection) => {
    onSelectSection(id);
    onCloseMobile();
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800">
      {/* Brand Header */}
      <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 shrink-0">
        <button
          onClick={() => handleSelect('overview')}
          className="flex items-center gap-2.5 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-600 rounded-md"
        >
          <svg
            width="28"
            height="28"
            viewBox="0 0 28 28"
            fill="none"
            aria-hidden="true"
            className="shrink-0"
          >
            <rect width="28" height="28" rx="6" className="fill-orange-700 dark:fill-orange-600" />
            <path
              d="M8 9.5H20M8 14H16.5M8 18.5H13"
              stroke="white"
              strokeWidth="2.2"
              strokeLinecap="round"
            />
            <circle cx="19" cy="18.5" r="2.2" fill="white" />
          </svg>
          <span className="font-display font-bold text-base tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
            FerroProxy
          </span>
        </button>
        <button
          onClick={onCloseMobile}
          aria-label="Navigation schließen"
          className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 rounded-md"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 overflow-y-auto px-3 py-5 space-y-6" aria-label="Hauptnavigation">
        {navGroups.map((group) => (
          <div key={group.label}>
            <div className="px-3 mb-2 text-xs font-medium text-slate-500 dark:text-slate-400">
              {group.label}
            </div>
            <ul className="space-y-0.5">
              {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeSection === item.id;
                  return (
                    <li key={item.id}>
                      <button
                        onClick={() => handleSelect(item.id)}
                        className={`w-full flex items-center justify-between px-3 py-2 text-sm rounded-lg transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-orange-600 ${
                          isActive
                            ? 'bg-orange-50 text-orange-800 font-semibold dark:bg-orange-950/50 dark:text-orange-300'
                            : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100/80 dark:text-slate-300 dark:hover:text-white dark:hover:bg-slate-800/70 font-medium'
                        }`}
                      >
                        <span className="flex items-center gap-2.5 truncate">
                          <Icon
                            className={`w-4 h-4 shrink-0 ${
                              isActive
                                ? 'text-orange-700 dark:text-orange-400'
                                : 'text-slate-400 dark:text-slate-500'
                            }`}
                          />
                          <span className="truncate">{item.label}</span>
                        </span>
                        {item.count !== undefined && (
                          <span
                            className={`font-mono text-xs tabular-nums ${
                              isActive
                                ? 'text-orange-700 dark:text-orange-300'
                                : 'text-slate-400 dark:text-slate-500'
                            }`}
                          >
                            {item.count}
                          </span>
                        )}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
        ))}
      </nav>

      {/* Signed-in Account & Logout Footer */}
      <div className="px-4 py-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
              {currentUser.name}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
              Admin · <span className="font-mono">{clientIp}</span>
            </div>
          </div>
          <button
            onClick={onLogout}
            title="Abmelden"
            aria-label="Abmelden"
            className="p-2 text-slate-500 hover:text-red-700 dark:text-slate-400 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors shrink-0"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
        <div className="text-[11px] text-slate-400 dark:text-slate-500 font-mono tabular-nums">
          HTTP :{state.httpPort} · HTTPS :{state.httpsPort} · API :{state.adminPort}
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-64 shrink-0 h-screen sticky top-0">
        {sidebarContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/50 backdrop-blur-[1px]"
            onClick={onCloseMobile}
          />
          <aside className="relative w-64 max-w-[80vw] h-full z-10">{sidebarContent}</aside>
        </div>
      )}
    </>
  );
};
