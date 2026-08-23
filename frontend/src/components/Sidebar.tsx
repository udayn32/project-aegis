'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Activity,
  AlertTriangle,
  FileSearch,
  FolderUp,
  LayoutDashboard,
  Lock,
  Search,
  Shield,
} from 'lucide-react';

const navItems = [
  { href: '/', label: 'Home', icon: Shield, desc: 'Welcome & Overview' },
  { href: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, desc: 'Analytics & Stats' },
  { href: '/ingest', label: 'Ingest Logs', icon: FolderUp, desc: 'Upload & Parse' },
  { href: '/logs', label: 'Log Analyzer', icon: FileSearch, desc: 'Threat Analysis' },
  { href: '/search', label: 'Search', icon: Search, desc: 'Full-text Query' },
  { href: '/alerts', label: 'Alerts', icon: AlertTriangle, desc: 'Detection Results' },
  { href: '/integrity', label: 'Integrity', icon: Lock, desc: 'Merkle & Custody' },
];

export default function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="w-[260px] bg-aegis-panel/80 backdrop-blur-xl border-r border-aegis-border flex flex-col">
      {/* Logo */}
      <div className="p-5 pb-6 border-b border-aegis-border">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-blue-500 to-cyan-400 flex items-center justify-center text-white shadow-glow">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h1 className="text-base font-bold text-white tracking-tight">Project Aegis</h1>
            <p className="text-[10px] text-aegis-muted font-medium tracking-widest uppercase">
              Air-Gap Log Analyzer
            </p>
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 px-3 py-4 space-y-0.5">
        <p className="px-3 mb-2 text-[10px] font-semibold text-aegis-muted/60 uppercase tracking-[0.15em]">
          Navigation
        </p>
        {navItems.map((item) => {
          const isActive = pathname === item.href;
          const Icon = item.icon;

          return (
            <Link
              key={item.href}
              href={item.href}
              className={`group flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition-all duration-200 ${
                isActive
                  ? 'bg-gradient-to-r from-aegis-accent/15 to-transparent text-white border-l-2 border-aegis-accent shadow-sm'
                  : 'text-aegis-muted hover:text-white hover:bg-white/[0.04]'
              }`}
            >
              <div
                className={`p-1.5 rounded-md transition-colors ${
                  isActive
                    ? 'bg-aegis-accent/20 text-aegis-accent'
                    : 'text-aegis-muted group-hover:text-white'
                }`}
              >
                <Icon className="w-4 h-4" />
              </div>
              <div className="flex-1 min-w-0">
                <p className={`text-[13px] font-medium ${isActive ? 'text-white' : ''}`}>
                  {item.label}
                </p>
                <p className="text-[10px] text-aegis-muted/60 truncate">{item.desc}</p>
              </div>
              {isActive && (
                <div className="w-1.5 h-1.5 rounded-full bg-aegis-accent animate-pulse" />
              )}
            </Link>
          );
        })}
      </nav>

      {/* Footer Status */}
      <div className="p-3 border-t border-aegis-border">
        <div className="bg-gradient-to-br from-aegis-elevated to-aegis-bg rounded-xl p-3 border border-aegis-border">
          <div className="flex items-center gap-2 mb-1.5">
            <div className="w-2 h-2 bg-aegis-success rounded-full animate-pulse" />
            <span className="text-[10px] text-aegis-success font-bold tracking-wider uppercase">
              Offline Mode
            </span>
          </div>
          <p className="text-[10px] text-aegis-muted leading-relaxed">
            Air-gapped network — no external connections active
          </p>
          <div className="mt-2 flex items-center gap-1.5">
            <Activity className="w-3 h-3 text-aegis-muted" />
            <span className="text-[10px] font-mono text-aegis-muted">NTRO SIH-25235</span>
          </div>
        </div>
      </div>
    </aside>
  );
}
