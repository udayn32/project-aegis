'use client';

import { useEffect, useState } from 'react';
import {
  getAlerts, getAlertSummary, runDetection, updateAlertStatus,
  type Alert, type AlertSummary, type DetectionResult,
} from '@/lib/api';
import AlertCard from '@/components/AlertCard';

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [summary, setSummary] = useState<AlertSummary | null>(null);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [detecting, setDetecting] = useState(false);
  const [detectionResult, setDetectionResult] = useState<DetectionResult | null>(null);
  const [filter, setFilter] = useState({ severity: '', status: 'all', source: '' });

  const loadAlerts = async () => {
    setLoading(true);
    try {
      const [alertsData, summaryData] = await Promise.all([
        getAlerts(filter),
        getAlertSummary(),
      ]);
      setAlerts(alertsData.alerts);
      setTotal(alertsData.total);
      setSummary(summaryData);
    } catch {
      /* backend not running */
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadAlerts(); }, [filter.severity, filter.status, filter.source]);

  const handleRunDetection = async () => {
    setDetecting(true);
    try {
      const result = await runDetection();
      setDetectionResult(result);
      await loadAlerts();
    } catch {
      /* error */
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
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold">Threat Alerts</h2>
          <p className="text-sm text-aegis-muted">{total} alerts detected</p>
        </div>
        <button
          onClick={handleRunDetection}
          disabled={detecting}
          className="px-5 py-2.5 bg-aegis-danger hover:bg-aegis-danger/80 text-white rounded-lg text-sm font-medium transition-colors disabled:opacity-50 flex items-center gap-2"
        >
          {detecting ? (
            <>
              <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
              Running Detection...
            </>
          ) : (
            '🔍 Run Full Detection'
          )}
        </button>
      </div>

      {/* Detection Result Banner */}
      {detectionResult && (
        <div className="bg-aegis-panel border border-aegis-accent/30 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-3">Detection Complete</h3>
          <div className="grid grid-cols-4 gap-4">
            <div className="bg-aegis-bg rounded-lg p-3 text-center">
              <p className="text-xs text-aegis-muted">Total Alerts</p>
              <p className="text-2xl font-bold font-mono">{detectionResult.total_alerts}</p>
            </div>
            <div className="bg-aegis-bg rounded-lg p-3 text-center">
              <p className="text-xs text-aegis-muted">Sigma Rules</p>
              <p className="text-2xl font-bold font-mono text-blue-400">
                {detectionResult.results.sigma.alerts.length}
              </p>
            </div>
            <div className="bg-aegis-bg rounded-lg p-3 text-center">
              <p className="text-xs text-aegis-muted">Anomalies</p>
              <p className="text-2xl font-bold font-mono text-yellow-400">
                {detectionResult.results.anomaly.alerts.length}
              </p>
            </div>
            <div className="bg-aegis-bg rounded-lg p-3 text-center">
              <p className="text-xs text-aegis-muted">Sequences</p>
              <p className="text-2xl font-bold font-mono text-red-400">
                {detectionResult.results.sequence.alerts.length}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Summary Cards */}
      {summary && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {summary.by_severity.map((s) => (
            <div
              key={s.severity}
              className={`bg-aegis-panel border border-aegis-border rounded-xl p-4 cursor-pointer hover:border-aegis-accent/50 transition-colors ${
                filter.severity === s.severity ? 'border-aegis-accent' : ''
              }`}
              onClick={() => setFilter((f) => ({
                ...f,
                severity: f.severity === s.severity ? '' : s.severity,
              }))}
            >
              <p className="text-xs text-aegis-muted uppercase">{s.severity}</p>
              <p className="text-2xl font-bold font-mono">{s.count}</p>
            </div>
          ))}
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex gap-3">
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
      </div>

      {/* Alert List */}
      {loading ? (
        <div className="flex justify-center py-12">
          <div className="w-8 h-8 border-2 border-aegis-accent border-t-transparent rounded-full animate-spin" />
        </div>
      ) : alerts.length > 0 ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {alerts.map((alert) => (
            <AlertCard
              key={alert.alert_id}
              alert={alert}
              onStatusChange={handleStatusChange}
            />
          ))}
        </div>
      ) : (
        <div className="bg-aegis-panel border border-aegis-border rounded-xl p-10 text-center">
          <p className="text-aegis-muted">
            No alerts found. Ingest logs and run detection to find threats.
          </p>
        </div>
      )}
    </div>
  );
}
