'use client';

import { useEffect, useState } from 'react';
import {
  Activity, AlertTriangle, Bell, FileSpreadsheet,
  ShieldAlert, Users, Zap, TrendingUp, Shield, Eye,
} from 'lucide-react';
import DashboardCharts, { StatCard, SeverityBadge } from '@/components/DashboardCharts';
import { getDashboardStats, type DashboardStats } from '@/lib/api';

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedFile, setSelectedFile] = useState('');

  useEffect(() => {
    setLoading(true);
    setError(null);
    getDashboardStats(selectedFile || undefined)
      .then(setStats)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, [selectedFile]);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-center">
          <div className="w-10 h-10 border-2 border-aegis-accent border-t-transparent rounded-full animate-spin mx-auto mb-3" />
          <p className="text-sm text-aegis-muted">Loading dashboard...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="bg-aegis-danger/10 border border-aegis-danger/30 rounded-xl p-8 text-center max-w-lg mx-auto mt-12">
        <ShieldAlert className="w-10 h-10 text-aegis-danger mx-auto mb-3" />
        <p className="text-aegis-danger font-semibold mb-2">Failed to load dashboard</p>
        <p className="text-sm text-aegis-muted mb-3">{error}</p>
        <p className="text-xs text-aegis-muted">
          Ensure the Python backend is running:{' '}
          <code className="bg-aegis-bg px-2 py-0.5 rounded font-mono">python run.py</code>
        </p>
      </div>
    );
  }

  if (!stats) return null;

  const logFileOptions = Array.from(
    new Set([
      ...(stats.available_log_files ?? []),
      ...stats.ingestion_history.map((item) => item.file_name).filter(Boolean),
    ])
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex justify-between items-end">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <h2 className="text-2xl font-bold tracking-tight">Security Dashboard</h2>
            <span className="px-2 py-0.5 bg-aegis-accent/10 text-aegis-accent text-[10px] font-bold rounded-full border border-aegis-accent/20 uppercase tracking-wider">
              Live
            </span>
          </div>
          <p className="text-sm text-aegis-muted">
            Forensic Log Analysis Platform for Air-Gapped Networks
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs font-mono text-aegis-muted bg-aegis-panel px-3 py-1.5 rounded-lg border border-aegis-border">
          <div className="w-2 h-2 rounded-full bg-aegis-success animate-pulse" />
          SYSTEM ONLINE
        </div>
      </div>

      {/* File Filter */}
      <div className="glass-panel rounded-xl p-4 flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-aegis-accent/10 rounded-lg">
            <Eye className="w-4 h-4 text-aegis-accent" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">Log File Filter</h3>
            <p className="text-[11px] text-aegis-muted">
              Select a file to scope dashboard analytics
            </p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <select
            value={selectedFile}
            onChange={(e) => setSelectedFile(e.target.value)}
            className="min-w-[280px] bg-aegis-bg border border-aegis-border rounded-lg px-3 py-2 text-sm text-white"
          >
            <option value="">All ingested log files</option>
            {logFileOptions.map((file) => (
              <option key={file} value={file}>{file}</option>
            ))}
          </select>
          {selectedFile && (
            <button
              onClick={() => setSelectedFile('')}
              className="px-3 py-2 rounded-lg border border-aegis-border text-sm text-aegis-muted hover:text-white hover:border-aegis-accent/60 transition-colors"
            >
              Clear
            </button>
          )}
        </div>
      </div>

      {/* Stat Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Total Events"
          value={stats.total_events}
          icon={<Activity className="w-5 h-5" />}
          gradient="from-blue-500/20 to-cyan-500/5"
          iconColor="text-blue-400"
        />
        <StatCard
          label="Critical Alerts"
          value={stats.critical_alerts}
          icon={<ShieldAlert className="w-5 h-5" />}
          gradient="from-red-500/20 to-orange-500/5"
          iconColor="text-red-400"
          valueColor="text-red-400"
        />
        <StatCard
          label="High Alerts"
          value={stats.high_alerts}
          icon={<AlertTriangle className="w-5 h-5" />}
          gradient="from-orange-500/20 to-yellow-500/5"
          iconColor="text-orange-400"
          valueColor="text-orange-400"
        />
        <StatCard
          label="Total Alerts"
          value={stats.total_alerts}
          icon={<Bell className="w-5 h-5" />}
          gradient="from-purple-500/20 to-pink-500/5"
          iconColor="text-purple-400"
          valueColor="text-purple-400"
        />
      </div>

      {selectedFile && (
        <p className="text-xs text-aegis-muted -mt-2">
          Showing analytics for{' '}
          <span className="font-mono text-white">{selectedFile}</span>
        </p>
      )}

      {/* Charts */}
      <DashboardCharts stats={stats} />

      {/* Bottom Panels */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pb-6">
        {/* Top Users */}
        <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5 shadow-card">
          <div className="flex items-center gap-2 mb-4">
            <Users className="w-4 h-4 text-aegis-accent" />
            <h3 className="text-xs font-bold text-aegis-muted uppercase tracking-wider">
              Top Users by Activity
            </h3>
          </div>
          <div className="space-y-1">
            {stats.top_users.map((u, i) => (
              <div
                key={i}
                className="flex items-center justify-between py-2.5 border-b border-aegis-border/40 last:border-0 hover:bg-aegis-bg/30 px-3 rounded-lg transition-colors"
              >
                <div className="flex items-center gap-3">
                  <span className="text-[10px] font-mono text-aegis-muted w-4">{i + 1}</span>
                  <span className="text-sm font-medium text-gray-200">
                    {u.user_name || 'SYSTEM'}
                  </span>
                </div>
                <div className="flex items-center gap-3">
                  <div className="w-20 h-1.5 bg-aegis-bg rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-blue-500 to-cyan-400 rounded-full"
                      style={{
                        width: `${Math.max(5, (u.count / stats.top_users[0].count) * 100)}%`,
                      }}
                    />
                  </div>
                  <span className="text-xs font-mono text-aegis-muted w-10 text-right">
                    {u.count.toLocaleString()}
                  </span>
                </div>
              </div>
            ))}
            {stats.top_users.length === 0 && (
              <p className="text-sm text-aegis-muted text-center py-6">No user data yet</p>
            )}
          </div>
        </div>

        {/* Recent Ingestions */}
        <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5 shadow-card">
          <div className="flex items-center gap-2 mb-4">
            <FileSpreadsheet className="w-4 h-4 text-aegis-accent" />
            <h3 className="text-xs font-bold text-aegis-muted uppercase tracking-wider">
              Recent Log Ingestions
            </h3>
          </div>
          <div className="space-y-1">
            {stats.ingestion_history.map((ing, i) => (
              <div
                key={i}
                className="flex items-center justify-between py-2.5 border-b border-aegis-border/40 last:border-0 hover:bg-aegis-bg/30 px-3 rounded-lg transition-colors"
              >
                <div className="flex items-center gap-3">
                  <div className="p-1.5 bg-emerald-500/10 rounded-md">
                    <Zap className="w-3.5 h-3.5 text-emerald-400" />
                  </div>
                  <div>
                    <p
                      className="text-sm font-medium text-gray-200 truncate max-w-[180px]"
                      title={ing.file_name}
                    >
                      {ing.file_name}
                    </p>
                    <p className="text-[10px] text-aegis-muted">
                      {ing.event_count.toLocaleString()} events •{' '}
                      {ing.duration_sec}s
                    </p>
                  </div>
                </div>
                <span className="text-[10px] font-mono text-emerald-400 bg-emerald-500/10 px-2 py-1 rounded-md border border-emerald-500/20">
                  {ing.events_per_sec.toLocaleString()} eps
                </span>
              </div>
            ))}
            {stats.ingestion_history.length === 0 && (
              <p className="text-sm text-aegis-muted text-center py-6">No files ingested yet</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
