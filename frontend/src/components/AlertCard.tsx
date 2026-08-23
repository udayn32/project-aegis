'use client';

import { SeverityBadge } from './DashboardCharts';
import type { Alert } from '@/lib/api';
import { Clock, Target, Gauge } from 'lucide-react';

const SEVERITY_ICONS: Record<string, string> = {
  critical: '🔴',
  high: '🟠',
  medium: '🟡',
  low: '🔵',
  info: '⚪',
};

interface Props {
  alert: Alert;
  onStatusChange?: (alertId: string, status: string) => void;
}

export default function AlertCard({ alert, onStatusChange }: Props) {
  const isCritical = alert.severity === 'critical';
  const isHigh = alert.severity === 'high';

  const riskColor =
    alert.risk_score > 75 ? '#ef4444' :
    alert.risk_score > 50 ? '#f59e0b' :
    alert.risk_score > 25 ? '#3b82f6' : '#10b981';

  return (
    <div
      className={`bg-aegis-panel border rounded-xl overflow-hidden shadow-card transition-all duration-200 hover:shadow-lg hover:border-aegis-border/80 ${
        isCritical ? 'border-red-500/40 alert-critical' :
        isHigh ? 'border-orange-500/30' :
        'border-aegis-border'
      }`}
    >
      {/* Color accent bar */}
      <div
        className="h-1"
        style={{
          background: `linear-gradient(90deg, ${riskColor}, ${riskColor}66, transparent)`,
        }}
      />

      <div className="p-5">
        {/* Header */}
        <div className="flex items-start justify-between mb-3">
          <div className="flex items-center gap-2.5 flex-wrap">
            <span className="text-lg">{SEVERITY_ICONS[alert.severity] || '⚪'}</span>
            <SeverityBadge severity={alert.severity} />
            <span className="text-[10px] px-2 py-0.5 bg-aegis-bg rounded-md text-aegis-muted font-mono border border-aegis-border">
              {alert.rule_source}
            </span>
          </div>
          <div className="flex items-center gap-1.5 text-[10px] text-aegis-muted shrink-0">
            <Clock className="w-3 h-3" />
            {new Date(alert.alert_time).toLocaleString()}
          </div>
        </div>

        {/* Title */}
        <h4 className="text-sm font-bold text-white mb-1.5 leading-snug">{alert.rule_name}</h4>
        <p className="text-xs text-aegis-muted mb-3 leading-relaxed line-clamp-2">{alert.description}</p>

        {/* MITRE Tags */}
        {(alert.mitre_tactic || alert.mitre_technique) && (
          <div className="flex gap-2 mb-3 flex-wrap">
            {alert.mitre_tactic && (
              <span className="inline-flex items-center gap-1 text-[10px] px-2 py-1 bg-purple-500/10 text-purple-400 rounded-md border border-purple-500/20 font-medium">
                <Target className="w-3 h-3" />
                {alert.mitre_tactic}
              </span>
            )}
            {alert.mitre_technique && (
              <span className="text-[10px] px-2 py-1 bg-red-500/10 text-red-400 rounded-md border border-red-500/20 font-mono font-medium">
                {alert.mitre_technique}
              </span>
            )}
          </div>
        )}

        {/* Risk Score */}
        <div className="mb-4">
          <div className="flex items-center justify-between text-[10px] text-aegis-muted mb-1.5">
            <span className="flex items-center gap-1">
              <Gauge className="w-3 h-3" />
              Risk Score
            </span>
            <span className="font-mono font-bold" style={{ color: riskColor }}>
              {alert.risk_score.toFixed(0)}/100
            </span>
          </div>
          <div className="h-1.5 bg-aegis-bg rounded-full overflow-hidden">
            <div
              className="h-full rounded-full transition-all duration-500"
              style={{
                width: `${Math.max(alert.risk_score, 3)}%`,
                background: `linear-gradient(90deg, ${riskColor}, ${riskColor}aa)`,
              }}
            />
          </div>
        </div>

        {/* Footer Action Bar */}
        <div className="flex items-center justify-between pt-3 border-t border-aegis-border/50">
          <span
            className={`inline-flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider px-2 py-1 rounded-md ${
              alert.status === 'open' ? 'text-amber-400 bg-amber-500/10' :
              alert.status === 'investigating' ? 'text-blue-400 bg-blue-500/10' :
              alert.status === 'resolved' ? 'text-emerald-400 bg-emerald-500/10' :
              'text-aegis-muted bg-aegis-bg'
            }`}
          >
            <div className={`w-1.5 h-1.5 rounded-full ${
              alert.status === 'open' ? 'bg-amber-400 animate-pulse' :
              alert.status === 'investigating' ? 'bg-blue-400' :
              alert.status === 'resolved' ? 'bg-emerald-400' : 'bg-aegis-muted'
            }`} />
            {alert.status.replace('_', ' ')}
          </span>

          {onStatusChange && (
            <div className="flex gap-1">
              {['investigating', 'false_positive', 'resolved'].map((status) => (
                <button
                  key={status}
                  onClick={() => onStatusChange(alert.alert_id, status)}
                  disabled={alert.status === status}
                  className="text-[10px] px-2.5 py-1 rounded-md bg-aegis-bg/80 hover:bg-aegis-accent/15 text-aegis-muted hover:text-white transition-all disabled:opacity-30 disabled:cursor-not-allowed border border-transparent hover:border-aegis-accent/20"
                >
                  {status.replace('_', ' ')}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
