'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

const navItems = [
  { href: '/', label: 'Dashboard', icon: '📊' },
  { href: '/ingest', label: 'Ingest Logs', icon: '📥' },
  { href: '/logs', label: 'Log Explorer', icon: '📋' },
  { href: '/search', label: 'Search', icon: '🔍' },
  { href: '/alerts', label: 'Alerts', icon: '🚨' },
  { href: '/integrity', label: 'Integrity', icon: '🔐' },
];

export default function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="w-64 bg-aegis-panel border-r border-aegis-border flex flex-col">
      {/* Logo */}
      <div className="p-6 border-b border-aegis-border">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 bg-aegis-accent rounded-lg flex items-center justify-center text-white font-bold text-lg">
            A
          </div>
          <div>
            <h1 className="text-lg font-bold text-white">Project Aegis</h1>
            <p className="text-xs text-aegis-muted">Air-Gap Log Analyzer</p>
          </div>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 p-4 space-y-1">
        {navItems.map((item) => {
          const isActive = pathname === item.href;
          return (
            <Link
              key={item.href}
              href={item.href}
              className={`flex items-center gap-3 px-4 py-3 rounded-lg text-sm font-medium transition-all ${
                isActive
                  ? 'bg-aegis-accent/20 text-aegis-accent border border-aegis-accent/30'
                  : 'text-aegis-muted hover:text-white hover:bg-white/5'
              }`}
            >
              <span className="text-lg">{item.icon}</span>
              {item.label}
            </Link>
          );
        })}
      </nav>

      {/* Status Footer */}
      <div className="p-4 border-t border-aegis-border">
        <div className="bg-aegis-bg rounded-lg p-3">
          <div className="flex items-center gap-2 mb-2">
            <div className="w-2 h-2 bg-aegis-success rounded-full animate-pulse" />
            <span className="text-xs text-aegis-success font-medium">OFFLINE MODE</span>
          </div>
          <p className="text-xs text-aegis-muted">
            Isolated network • No external connections
          </p>
        </div>
      </div>
    </aside>
  );
}
