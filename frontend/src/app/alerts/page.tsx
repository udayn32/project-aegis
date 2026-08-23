'use client';

import { useEffect, useState } from 'react';
import { Shield, Zap, Brain, GitBranch, AlertTriangle, Activity } from 'lucide-react';
import AlertCard from '@/components/AlertCard';
import {
  getAlerts,
  getAlertSummary,
  runDetection,
  updateAlertStatus,
  type Alert,
  type AlertSummary,
  type DetectionResult,
} from '@/lib/api';

const SEVERITY_CONFIG: Record<string, { color: string; gradient: string; icon: string }> = {
  critical: { color: 'text-red-400', gradient: 'from-red-500/20 to-red-500/5', icon: '🔴' },
  high: { color: 'text-orange-400', gradient: 'from-orange-500/20 to-orange-500/5', icon: '🟠' },
  medium: { color: 'text-yellow-400', gradient: 'from-yellow-500/20 to-yellow-500/5', icon: '🟡' },
  low: { color: 'text-blue-400', gradient: 'from-blue-500/20 to-blue-500/5', icon: '🔵' },
};

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [summary, setSummary] = useState<AlertSummary | null>(null);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [detecting, setDetecting] = useState(false);
  const [detectionResult, setDetectionResult] = useState<DetectionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState({ severity: '', status: 'all', source: '' });

  const loadAlerts = async () => {
    setLoading(true);
    setError(null);
    try {
      const [alertsData, summaryData] = await Promise.all([
        getAlerts(filter),
        getAlertSummary(),
      ]);
      setAlerts(alertsData.alerts);
      setTotal(alertsData.total);
      setSummary(summaryData);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load alerts');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadAlerts(); }, [filter.severity, filter.status, filter.source]);

  const handleRunDetection = async () => {
    setDetecting(true);
    setError(null);
    try {
      const result = await runDetection();
      setDetectionResult(result);
      await loadAlerts();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Detection failed');
    } finally {
      setDetecting(false);
    }
  };

  const handleStatusChange = async (alertId: string, status: string) => {
    await updateAlertStatus(alertId, status);
    await loadAlerts();
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <h2 className="text-2xl font-bold tracking-tight">Threat Alerts</h2>
            {total > 0 && (
              <span className="px-2.5 py-0.5 bg-red-500/15 text-red-400 text-xs font-bold rounded-full border border-red-500/20">
                {total} active
              </span>
            )}
          </div>
          <p className="text-sm text-aegis-muted">
            Detection results from Sigma rules, anomaly detection, and sequence analysis
          </p>
        </div>
        <button
          onClick={handleRunDetection}
          disabled={detecting}
          className="px-5 py-2.5 bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-500 hover:to-orange-500 text-white rounded-lg text-sm font-semibold transition-all disabled:opacity-50 flex items-center gap-2 shadow-lg shadow-red-500/20"
        >
          {detecting ? (
            <>
              <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
              Running Detection...
            </>
          ) : (
            <>
              <Zap className="w-4 h-4" />
              Run Full Detection
            </>
          )}
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-5 py-3 text-sm text-red-400 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          {error}
        </div>
      )}

      {/* Detection Results Panel */}
      {detectionResult && (
        <div className="bg-gradient-to-br from-aegis-accent/5 to-transparent border border-aegis-accent/20 rounded-xl p-5 slide-up">
          <div className="flex items-center gap-2 mb-4">
            <Shield className="w-5 h-5 text-aegis-accent" />
            <h3 className="text-sm font-bold text-white">Detection Pipeline Complete</h3>
            <span className="text-xs text-aegis-muted ml-auto">
              {detectionResult.total_alerts} alerts generated
            </span>
          </div>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <ResultCard
              label="Total Alerts"
              value={detectionResult.total_alerts}
              icon={<AlertTriangle className="w-4 h-4" />}
              color="text-white"
              bg="bg-aegis-accent/10"
            />
            <ResultCard
              label="Sigma Rules"
              value={detectionResult.results.sigma.alerts.length}
              icon={<Shield className="w-4 h-4" />}
              color="text-blue-400"
              bg="bg-blue-500/10"
            />
            <ResultCard
              label="Anomalies"
              value={detectionResult.results.anomaly.alerts.length}
              icon={<Brain className="w-4 h-4" />}
              color="text-amber-400"
              bg="bg-amber-500/10"
            />
            <ResultCard
              label="Sequences"
              value={detectionResult.results.sequence.alerts.length}
              icon={<GitBranch className="w-4 h-4" />}
              color="text-red-400"
              bg="bg-red-500/10"
            />
          </div>
        </div>
      )}

      {/* Severity Summary Cards */}
      {summary && summary.by_severity.length > 0 && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {summary.by_severity.map((s) => {
            const config = SEVERITY_CONFIG[s.severity] || SEVERITY_CONFIG.low;
            const isActive = filter.severity === s.severity;
            return (
              <div
                key={s.severity}
                className={`bg-gradient-to-br ${config.gradient} border rounded-xl p-4 cursor-pointer transition-all hover:scale-[1.02] ${
                  isActive ? 'border-white/20 ring-1 ring-white/10' : 'border-aegis-border'
                }`}
                onClick={() =>
                  setFilter((f) => ({ ...f, severity: f.severity === s.severity ? '' : s.severity }))
                }
              >
                <div className="flex items-center justify-between">
                  <span className="text-lg">{config.icon}</span>
                  <p className={`text-2xl font-bold font-mono ${config.color}`}>{s.count}</p>
                </div>
                <p className="text-[10px] font-bold text-aegis-muted uppercase tracking-wider mt-2">
                  {s.severity}
                </p>
              </div>
            );
          })}
        </div>
      )}

      {/* Filters */}
      <div className="flex gap-3 flex-wrap items-center">
        <div className="flex items-center gap-2 text-xs text-aegis-muted">
          <Activity className="w-3.5 h-3.5" />
          Filters:
        </div>
        <select
          value={filter.status}
          onChange={(e) => setFilter((f) => ({ ...f, status: e.target.value }))}
          className="bg-aegis-bg border border-aegis-border rounded-lg px-3 py-2 text-sm text-white"
        >
          <option value="all">All Status</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="false_positive">False Positive</option>
          <option value="resolved">Resolved</option>
        </select>
        <select
          value={filter.source}
          onChange={(e) => setFilter((f) => ({ ...f, source: e.target.value }))}
          className="bg-aegis-bg border border-aegis-border rounded-lg px-3 py-2 text-sm text-white"
        >
          <option value="">All Sources</option>
          <option value="sigma">Sigma Rules</option>
          <option value="anomaly_zscore">Z-Score Anomaly</option>
          <option value="anomaly_entropy">Entropy Anomaly</option>
          <option value="anomaly_benford">Benford&apos;s Law</option>
          <option value="sequence">Sequence Analysis</option>
        </select>
        {(filter.severity || filter.source || filter.status !== 'all') && (
          <button
            onClick={() => setFilter({ severity: '', status: 'all', source: '' })}
            className="px-3 py-2 rounded-lg border border-aegis-border text-xs text-aegis-muted hover:text-white transition-colors"
          >
            Clear all
          </button>
        )}
      </div>

      {/* Alert Cards Grid */}
      {loading ? (
        <div className="flex justify-center py-16">
          <div className="text-center">
            <div className="w-10 h-10 border-2 border-aegis-accent border-t-transparent rounded-full animate-spin mx-auto mb-3" />
            <p className="text-sm text-aegis-muted">Loading alerts...</p>
          </div>
        </div>
      ) : alerts.length > 0 ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pb-6">
          {alerts.map((alert) => (
            <AlertCard
              key={alert.alert_id}
              alert={alert}
              onStatusChange={handleStatusChange}
            />
          ))}
        </div>
      ) : (
        <div className="bg-aegis-panel border border-aegis-border rounded-xl p-14 text-center">
          <Shield className="w-12 h-12 text-aegis-muted/40 mx-auto mb-3" />
          <p className="text-aegis-muted font-medium mb-1">No alerts found</p>
          <p className="text-xs text-aegis-muted">
            Ingest logs and run the detection pipeline to identify threats.
          </p>
        </div>
      )}
    </div>
  );
}

function ResultCard({
  label, value, icon, color, bg,
}: {
  label: string;
  value: number;
  icon: React.ReactNode;
  color: string;
  bg: string;
}) {
  return (
    <div className={`${bg} rounded-lg p-4 border border-aegis-border/40`}>
      <div className="flex items-center gap-2 mb-1">
        <span className={color}>{icon}</span>
        <span className="text-[10px] text-aegis-muted uppercase font-semibold">{label}</span>
      </div>
      <p className={`text-2xl font-bold font-mono ${color}`}>{value}</p>
    </div>
  );
}
