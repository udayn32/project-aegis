'use client';

import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  AreaChart, Area, ResponsiveContainer,
} from 'recharts';
import type { DashboardStats } from '@/lib/api';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#3b82f6',
  info: '#6b7280',
};

const PIE_COLORS = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899'];

interface Props {
  stats: DashboardStats;
}

function compactEventClasses(data: DashboardStats['top_event_classes']) {
  const sorted = [...data].sort((a, b) => b.count - a.count);
  const primary = sorted.slice(0, 6);
  const remaining = sorted.slice(6);
  const otherCount = remaining.reduce((sum, item) => sum + item.count, 0);

  if (otherCount > 0) {
    primary.push({ event_class: 'other', count: otherCount });
  }

  return primary;
}

const customTooltip = {
  contentStyle: {
    background: 'rgba(13, 19, 33, 0.95)',
    border: '1px solid #1a2744',
    borderRadius: 10,
    color: '#e2e8f0',
    boxShadow: '0 8px 32px rgba(0,0,0,0.4)',
    fontSize: 12,
  },
  labelStyle: { color: '#7a8ba8' },
};

export default function DashboardCharts({ stats }: Props) {
  const eventClassData = compactEventClasses(stats.top_event_classes);
  const eventClassTotal = eventClassData.reduce((sum, item) => sum + item.count, 0);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Events Timeline */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5 shadow-card">
        <h3 className="text-xs font-bold text-aegis-muted mb-4 uppercase tracking-wider">
          Event Volume Timeline
        </h3>
        <ResponsiveContainer width="100%" height={260}>
          <AreaChart data={stats.events_timeline}>
            <defs>
              <linearGradient id="colorVol" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.25} />
                <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1a2744" />
            <XAxis
              dataKey="hour"
              tick={{ fontSize: 10, fill: '#7a8ba8' }}
              tickFormatter={(v) => new Date(v).toLocaleTimeString([], { hour: '2-digit' })}
            />
            <YAxis tick={{ fontSize: 10, fill: '#7a8ba8' }} />
            <Tooltip {...customTooltip} />
            <Area
              type="monotone"
              dataKey="count"
              stroke="#3b82f6"
              strokeWidth={2}
              fill="url(#colorVol)"
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      {/* Event Classes Distribution */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5 shadow-card">
        <h3 className="text-xs font-bold text-aegis-muted mb-4 uppercase tracking-wider">
          Event Classes
        </h3>
        <div className="space-y-2.5">
          {eventClassData.map((item, i) => {
            const pct = eventClassTotal > 0 ? (item.count / eventClassTotal) * 100 : 0;
            const color = PIE_COLORS[i % PIE_COLORS.length];
            return (
              <div
                key={`${item.event_class}-${i}`}
                className="rounded-lg border border-aegis-border/50 bg-aegis-bg/40 px-4 py-3 hover:border-aegis-border transition-colors"
              >
                <div className="flex items-center justify-between gap-4 mb-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="h-2 w-2 rounded-full shrink-0" style={{ backgroundColor: color }} />
                    <span className="text-sm font-medium text-gray-200 truncate capitalize">
                      {item.event_class}
                    </span>
                  </div>
                  <div className="text-right shrink-0">
                    <div className="text-sm font-mono text-white">{item.count.toLocaleString()}</div>
                    <div className="text-[10px] text-aegis-muted">{pct.toFixed(1)}%</div>
                  </div>
                </div>
                <div className="h-1.5 rounded-full bg-aegis-bg overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all duration-500"
                    style={{
                      width: `${Math.max(pct, item.count > 0 ? 1.5 : 0)}%`,
                      background: `linear-gradient(90deg, ${color}, ${color}aa)`,
                    }}
                  />
                </div>
              </div>
            );
          })}
          {eventClassData.length === 0 && (
            <p className="text-sm text-aegis-muted text-center py-6">No event class data yet</p>
          )}
        </div>
      </div>

      {/* Top Source IPs */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5 shadow-card">
        <h3 className="text-xs font-bold text-aegis-muted mb-4 uppercase tracking-wider">
          Top Source IPs
        </h3>
        <ResponsiveContainer width="100%" height={260}>
          <BarChart data={stats.top_source_ips} layout="vertical">
            <defs>
              <linearGradient id="barBlue" x1="0" y1="0" x2="1" y2="0">
                <stop offset="0%" stopColor="#3b82f6" />
                <stop offset="100%" stopColor="#60a5fa" />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1a2744" />
            <XAxis type="number" tick={{ fontSize: 10, fill: '#7a8ba8' }} />
            <YAxis dataKey="src_ip" type="category" tick={{ fontSize: 10, fill: '#7a8ba8' }} width={120} />
            <Tooltip {...customTooltip} />
            <Bar dataKey="count" fill="url(#barBlue)" radius={[0, 6, 6, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* MITRE ATT&CK Heatmap */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5 shadow-card">
        <h3 className="text-xs font-bold text-aegis-muted mb-4 uppercase tracking-wider">
          MITRE ATT&CK Coverage
        </h3>
        <ResponsiveContainer width="100%" height={260}>
          <BarChart data={stats.alerts_by_mitre}>
            <defs>
              <linearGradient id="barRed" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#ef4444" />
                <stop offset="100%" stopColor="#dc2626" />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1a2744" />
            <XAxis dataKey="mitre_tactic" tick={{ fontSize: 9, fill: '#7a8ba8' }} angle={-30} />
            <YAxis tick={{ fontSize: 10, fill: '#7a8ba8' }} />
            <Tooltip {...customTooltip} />
            <Bar dataKey="count" fill="url(#barRed)" radius={[6, 6, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const color = SEVERITY_COLORS[severity] || SEVERITY_COLORS.info;
  return (
    <span
      className="inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-bold uppercase tracking-wider"
      style={{ backgroundColor: `${color}18`, color, border: `1px solid ${color}30` }}
    >
      {severity}
    </span>
  );
}

export function StatCard({
  label, value, icon, gradient = 'from-blue-500/20 to-blue-500/5',
  iconColor = 'text-aegis-accent', valueColor = 'text-white',
}: {
  label: string;
  value: string | number;
  icon: React.ReactNode;
  gradient?: string;
  iconColor?: string;
  valueColor?: string;
}) {
  return (
    <div className={`relative bg-gradient-to-br ${gradient} border border-aegis-border rounded-xl p-5 shadow-card stat-card hover:border-aegis-border/80 transition-all group`}>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-[10px] font-bold text-aegis-muted uppercase tracking-wider mb-2">{label}</p>
          <p className={`text-3xl font-bold font-mono ${valueColor} tracking-tight`}>
            {typeof value === 'number' ? value.toLocaleString() : value}
          </p>
        </div>
        <div className={`p-2.5 rounded-lg bg-aegis-bg/50 ${iconColor} group-hover:scale-110 transition-transform`}>
          {icon}
        </div>
      </div>
    </div>
  );
}
