'use client';

import { SeverityBadge } from './DashboardCharts';
import type { Alert } from '@/lib/api';

interface Props {
  alert: Alert;
  onStatusChange?: (alertId: string, status: string) => void;
}

export default function AlertCard({ alert, onStatusChange }: Props) {
  const isCritical = alert.severity === 'critical';

  return (
    <div
      className={`bg-aegis-panel border rounded-xl p-5 ${
        isCritical ? 'border-aegis-critical/50 alert-critical' : 'border-aegis-border'
      }`}
    >
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center gap-3">
          <SeverityBadge severity={alert.severity} />
          <span className="text-xs px-2 py-0.5 bg-aegis-bg rounded text-aegis-muted">
            {alert.rule_source}
          </span>
        </div>
        <span className="text-xs text-aegis-muted">
          {new Date(alert.alert_time).toLocaleString()}
        </span>
      </div>

      <h4 className="text-sm font-semibold text-white mb-2">{alert.rule_name}</h4>
      <p className="text-xs text-aegis-muted mb-3 leading-relaxed">{alert.description}</p>

      {/* MITRE Info */}
      {(alert.mitre_tactic || alert.mitre_technique) && (
        <div className="flex gap-2 mb-3">
          {alert.mitre_tactic && (
            <span className="text-xs px-2 py-0.5 bg-purple-500/10 text-purple-400 rounded border border-purple-500/20">
              {alert.mitre_tactic}
            </span>
          )}
          {alert.mitre_technique && (
            <span className="text-xs px-2 py-0.5 bg-red-500/10 text-red-400 rounded border border-red-500/20">
              {alert.mitre_technique}
            </span>
          )}
        </div>
      )}

      {/* Risk Score Bar */}
      <div className="mb-3">
        <div className="flex justify-between text-xs text-aegis-muted mb-1">
          <span>Risk Score</span>
          <span>{alert.risk_score.toFixed(0)}/100</span>
        </div>
        <div className="h-2 bg-aegis-bg rounded-full overflow-hidden">
          <div
            className="h-full rounded-full transition-all"
            style={{
              width: `${alert.risk_score}%`,
              backgroundColor:
                alert.risk_score > 75 ? '#ef4444' :
                alert.risk_score > 50 ? '#f59e0b' :
                alert.risk_score > 25 ? '#3b82f6' : '#10b981',
            }}
          />
        </div>
      </div>

      {/* Status & Actions */}
      <div className="flex items-center justify-between pt-3 border-t border-aegis-border">
        <span className={`text-xs font-medium ${
          alert.status === 'open' ? 'text-aegis-warning' :
          alert.status === 'investigating' ? 'text-aegis-accent' :
          alert.status === 'resolved' ? 'text-aegis-success' :
          'text-aegis-muted'
        }`}>
          {alert.status.toUpperCase()}
        </span>

        {onStatusChange && (
          <div className="flex gap-1">
            {['investigating', 'false_positive', 'resolved'].map((status) => (
              <button
                key={status}
                onClick={() => onStatusChange(alert.alert_id, status)}
                className="text-xs px-2 py-1 rounded bg-aegis-bg hover:bg-aegis-accent/20 text-aegis-muted hover:text-white transition-colors"
              >
                {status.replace('_', ' ')}
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
