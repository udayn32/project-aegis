'use client';

import { useEffect, useState } from 'react';
import { getDashboardStats, type DashboardStats } from '@/lib/api';
import DashboardCharts, { StatCard } from '@/components/DashboardCharts';

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getDashboardStats()
      .then(setStats)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="w-8 h-8 border-2 border-aegis-accent border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-aegis-danger/10 border border-aegis-danger/30 rounded-xl p-6 text-center">
        <p className="text-aegis-danger mb-2">Failed to load dashboard</p>
        <p className="text-sm text-aegis-muted">{error}</p>
        <p className="text-xs text-aegis-muted mt-2">
          Ensure the Python backend is running: <code className="bg-aegis-bg px-2 py-0.5 rounded">python run.py</code>
        </p>
      </div>
    );
  }

  if (!stats) return null;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold">Security Dashboard</h2>
        <p className="text-sm text-aegis-muted">
          Project Aegis — Portable Log Analysis for Air-Gapped Networks
        </p>
      </div>

      {/* Stat Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Total Events" value={stats.total_events} icon="📊" />
        <StatCard
          label="Critical Alerts"
          value={stats.critical_alerts}
          color="text-aegis-critical"
          icon="🚨"
        />
        <StatCard
          label="High Alerts"
          value={stats.high_alerts}
          color="text-orange-400"
          icon="⚠️"
        />
        <StatCard label="Total Alerts" value={stats.total_alerts} icon="🔔" />
      </div>

      {/* Charts */}
      <DashboardCharts stats={stats} />

      {/* Top Users & Recent Ingestions */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Top Users */}
        <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5">
          <h3 className="text-sm font-semibold text-aegis-muted mb-4">TOP USERS BY ACTIVITY</h3>
          <div className="space-y-2">
            {stats.top_users.map((u, i) => (
              <div key={i} className="flex items-center justify-between py-2 border-b border-aegis-border last:border-0">
                <span className="text-sm font-mono">{u.user_name || 'SYSTEM'}</span>
                <span className="text-sm font-mono text-aegis-muted">{u.count.toLocaleString()}</span>
              </div>
            ))}
            {stats.top_users.length === 0 && (
              <p className="text-sm text-aegis-muted text-center py-4">No user data yet</p>
            )}
          </div>
        </div>

        {/* Recent Ingestions */}
        <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5">
          <h3 className="text-sm font-semibold text-aegis-muted mb-4">RECENT INGESTIONS</h3>
          <div className="space-y-2">
            {stats.ingestion_history.map((ing, i) => (
              <div key={i} className="flex items-center justify-between py-2 border-b border-aegis-border last:border-0">
                <div>
                  <p className="text-sm">{ing.file_name}</p>
                  <p className="text-xs text-aegis-muted">{ing.event_count.toLocaleString()} events</p>
                </div>
                <span className="text-xs font-mono text-aegis-muted">
                  {ing.events_per_sec.toLocaleString()} eps
                </span>
              </div>
            ))}
            {stats.ingestion_history.length === 0 && (
              <p className="text-sm text-aegis-muted text-center py-4">No files ingested yet</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
