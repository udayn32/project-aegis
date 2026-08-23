'use client';

import { useEffect, useState } from 'react';
import { getHealthCheck } from '@/lib/api';
import { Database, Wifi, Clock, LogOut } from 'lucide-react';
import { logout } from '@/lib/auth';

export default function Header() {
  const [health, setHealth] = useState<{
    status: string;
    total_events: number;
    database_size?: string;
  } | null>(null);
  const [time, setTime] = useState('');

  useEffect(() => {
    const tick = () => setTime(new Date().toLocaleTimeString());
    tick();
    const timer = setInterval(tick, 1000);

    const refreshHealth = () => {
      getHealthCheck()
        .then(setHealth)
        .catch(() => setHealth({ status: 'disconnected', total_events: 0 }));
    };

    refreshHealth();
    const healthTimer = setInterval(refreshHealth, 15000);

    return () => {
      clearInterval(timer);
      clearInterval(healthTimer);
    };
  }, []);

  const isHealthy = health?.status === 'healthy';

  return (
    <header className="h-12 bg-aegis-panel/60 backdrop-blur-lg border-b border-aegis-border flex items-center justify-between px-6">
      <div className="flex items-center gap-3">
        <span className="text-xs font-medium text-aegis-muted">
          NTRO Portable Analysis Engine
        </span>
        <span className="text-[10px] font-mono px-2 py-0.5 bg-aegis-accent/10 text-aegis-accent rounded border border-aegis-accent/20">
          SIH-25235
        </span>
      </div>

      <div className="flex items-center gap-4">
        {/* Backend Status */}
        <div className="flex items-center gap-2 px-2.5 py-1 rounded-lg bg-aegis-bg/50 border border-aegis-border">
          <div
            className={`w-1.5 h-1.5 rounded-full ${
              isHealthy ? 'bg-aegis-success animate-pulse' : 'bg-aegis-danger'
            }`}
          />
          <Wifi className={`w-3 h-3 ${isHealthy ? 'text-aegis-success' : 'text-aegis-danger'}`} />
          <span className="text-[10px] font-medium text-aegis-muted">
            {health?.status || 'checking...'}
          </span>
        </div>

        {/* Event Count */}
        {health && (
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-aegis-bg/50 border border-aegis-border">
            <Database className="w-3 h-3 text-aegis-accent" />
            <span className="text-[10px] font-mono text-white font-medium">
              {health.total_events.toLocaleString()}
            </span>
            <span className="text-[10px] text-aegis-muted">events</span>
          </div>
        )}

        {/* DB Size */}
        {health?.database_size && (
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-aegis-bg/50 border border-aegis-border">
            <span className="text-[10px] text-aegis-muted">DB:</span>
            <span className="text-[10px] font-mono text-white font-medium">
              {health.database_size}
            </span>
          </div>
        )}

        {/* Time */}
        <div className="flex items-center gap-1.5 text-[10px] font-mono text-aegis-muted border-r border-aegis-border pr-4">
          <Clock className="w-3 h-3" />
          {time}
        </div>

        {/* Logout */}
        <button 
          onClick={() => logout()}
          className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-red-500/10 hover:bg-red-500/20 text-red-400 border border-red-500/20 transition-colors text-xs font-semibold"
        >
          <LogOut className="w-3.5 h-3.5" />
          Secure Logout
        </button>
      </div>
    </header>
  );
}
