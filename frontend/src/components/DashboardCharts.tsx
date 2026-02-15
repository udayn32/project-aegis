'use client';

import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  PieChart, Pie, Cell, AreaChart, Area, ResponsiveContainer,
} from 'recharts';
import type { DashboardStats } from '@/lib/api';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#dc2626',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#3b82f6',
  info: '#6b7280',
};

const PIE_COLORS = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899'];

interface Props {
  stats: DashboardStats;
}

export default function DashboardCharts({ stats }: Props) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Events Timeline */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-aegis-muted mb-4">EVENT VOLUME TIMELINE</h3>
        <ResponsiveContainer width="100%" height={250}>
          <AreaChart data={stats.events_timeline}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis
              dataKey="hour"
              tick={{ fontSize: 10, fill: '#94a3b8' }}
              tickFormatter={(v) => new Date(v).toLocaleTimeString([], { hour: '2-digit' })}
            />
            <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} />
            <Tooltip
              contentStyle={{ background: '#111827', border: '1px solid #1e293b', borderRadius: 8 }}
              labelStyle={{ color: '#94a3b8' }}
            />
            <Area type="monotone" dataKey="count" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.2} />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      {/* Event Classes Distribution */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-aegis-muted mb-4">EVENT CLASSES</h3>
        <ResponsiveContainer width="100%" height={250}>
          <PieChart>
            <Pie
              data={stats.top_event_classes}
              dataKey="count"
              nameKey="event_class"
              cx="50%"
              cy="50%"
              outerRadius={90}
              label={({ event_class, count }) => `${event_class}: ${count}`}
              labelLine={{ stroke: '#94a3b8' }}
            >
              {stats.top_event_classes.map((_, i) => (
                <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={{ background: '#111827', border: '1px solid #1e293b', borderRadius: 8 }}
            />
          </PieChart>
        </ResponsiveContainer>
      </div>

      {/* Top Source IPs */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-aegis-muted mb-4">TOP SOURCE IPs</h3>
        <ResponsiveContainer width="100%" height={250}>
          <BarChart data={stats.top_source_ips} layout="vertical">
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis type="number" tick={{ fontSize: 10, fill: '#94a3b8' }} />
            <YAxis dataKey="src_ip" type="category" tick={{ fontSize: 10, fill: '#94a3b8' }} width={120} />
            <Tooltip
              contentStyle={{ background: '#111827', border: '1px solid #1e293b', borderRadius: 8 }}
            />
            <Bar dataKey="count" fill="#3b82f6" radius={[0, 4, 4, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* MITRE ATT&CK Heatmap */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-aegis-muted mb-4">MITRE ATT&CK COVERAGE</h3>
        <ResponsiveContainer width="100%" height={250}>
          <BarChart data={stats.alerts_by_mitre}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis dataKey="mitre_tactic" tick={{ fontSize: 9, fill: '#94a3b8' }} angle={-30} />
            <YAxis tick={{ fontSize: 10, fill: '#94a3b8' }} />
            <Tooltip
              contentStyle={{ background: '#111827', border: '1px solid #1e293b', borderRadius: 8 }}
            />
            <Bar dataKey="count" fill="#ef4444" radius={[4, 4, 0, 0]} />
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
      className="px-2 py-0.5 rounded-full text-xs font-medium uppercase"
      style={{ backgroundColor: `${color}20`, color, border: `1px solid ${color}40` }}
    >
      {severity}
    </span>
  );
}

export function StatCard({
  label, value, color = 'text-white', icon,
}: {
  label: string; value: string | number; color?: string; icon: string;
}) {
  return (
    <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5 flex items-center gap-4">
      <div className="text-3xl">{icon}</div>
      <div>
        <p className="text-xs text-aegis-muted uppercase tracking-wider">{label}</p>
        <p className={`text-2xl font-bold font-mono ${color}`}>
          {typeof value === 'number' ? value.toLocaleString() : value}
        </p>
      </div>
    </div>
  );
}
