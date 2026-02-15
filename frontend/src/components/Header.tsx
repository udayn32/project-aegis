'use client';

import { useEffect, useState } from 'react';
import { getHealthCheck } from '@/lib/api';

export default function Header() {
  const [health, setHealth] = useState<{ status: string; total_events: number } | null>(null);
  const [time, setTime] = useState('');

  useEffect(() => {
    const tick = () => setTime(new Date().toLocaleTimeString());
    tick();
    const timer = setInterval(tick, 1000);

    getHealthCheck()
      .then(setHealth)
      .catch(() => setHealth({ status: 'disconnected', total_events: 0 }));

    return () => clearInterval(timer);
  }, []);

  return (
    <header className="h-14 bg-aegis-panel border-b border-aegis-border flex items-center justify-between px-6">
      <div className="flex items-center gap-4">
        <span className="text-sm text-aegis-muted">
          NTRO Portable Analysis Engine • SIH-25235
        </span>
      </div>

      <div className="flex items-center gap-6">
        {/* Connection Status */}
        <div className="flex items-center gap-2">
          <div
            className={`w-2 h-2 rounded-full ${
              health?.status === 'healthy' ? 'bg-aegis-success' : 'bg-aegis-danger'
            }`}
          />
          <span className="text-xs text-aegis-muted">
            Backend: {health?.status || 'checking...'}
          </span>
        </div>

        {/* Event Counter */}
        {health && (
          <div className="text-xs text-aegis-muted">
            Events: <span className="text-white font-mono">{health.total_events.toLocaleString()}</span>
          </div>
        )}

        {/* Clock */}
        <div className="text-xs font-mono text-aegis-muted">{time}</div>
      </div>
    </header>
  );
}
