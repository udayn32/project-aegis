'use client';

import { SeverityBadge } from './DashboardCharts';
import type { LogEvent } from '@/lib/api';

interface Props {
  events: LogEvent[];
  onEventClick?: (event: LogEvent) => void;
}

const SEVERITY_LABELS: Record<number, string> = {
  0: 'info',
  1: 'low',
  2: 'medium',
  3: 'high',
  4: 'critical',
};

export default function LogTable({ events, onEventClick }: Props) {
  if (events.length === 0) {
    return (
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-10 text-center">
        <p className="text-aegis-muted">No events to display. Upload a log file to get started.</p>
      </div>
    );
  }

  return (
    <div className="bg-aegis-panel border border-aegis-border rounded-xl overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-aegis-bg/50 text-aegis-muted text-xs uppercase tracking-wider">
              <th className="px-4 py-3 text-left">Time</th>
              <th className="px-4 py-3 text-left">Severity</th>
              <th className="px-4 py-3 text-left">Class</th>
              <th className="px-4 py-3 text-left">User</th>
              <th className="px-4 py-3 text-left">Source IP</th>
              <th className="px-4 py-3 text-left">Process</th>
              <th className="px-4 py-3 text-left">Command</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-aegis-border">
            {events.map((event) => (
              <tr
                key={event.event_id}
                className="log-row cursor-pointer transition-colors"
                onClick={() => onEventClick?.(event)}
              >
                <td className="px-4 py-3 font-mono text-xs text-aegis-muted whitespace-nowrap">
                  {formatTime(event.event_time)}
                </td>
                <td className="px-4 py-3">
                  <SeverityBadge severity={SEVERITY_LABELS[event.severity] || 'info'} />
                </td>
                <td className="px-4 py-3">
                  <span className="px-2 py-0.5 bg-aegis-accent/10 text-aegis-accent rounded text-xs">
                    {event.event_class}
                  </span>
                </td>
                <td className="px-4 py-3 text-xs">{event.user_name || '—'}</td>
                <td className="px-4 py-3 font-mono text-xs">{event.src_ip || '—'}</td>
                <td className="px-4 py-3 text-xs truncate max-w-[150px]">
                  {event.process_name || '—'}
                </td>
                <td className="px-4 py-3 font-mono text-xs truncate max-w-[250px] text-aegis-muted">
                  {event.process_cmd || '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function formatTime(ts: string): string {
  try {
    return new Date(ts).toLocaleString();
  } catch {
    return ts;
  }
}

export function EventDetail({ event, onClose }: { event: LogEvent; onClose: () => void }) {
  return (
    <div className="fixed inset-0 bg-black/60 z-50 flex items-center justify-center p-4">
      <div className="bg-aegis-panel border border-aegis-border rounded-xl w-full max-w-3xl max-h-[80vh] overflow-y-auto">
        <div className="flex items-center justify-between p-5 border-b border-aegis-border">
          <h3 className="text-lg font-semibold">Event Detail</h3>
          <button onClick={onClose} className="text-aegis-muted hover:text-white text-xl">✕</button>
        </div>
        <div className="p-5 space-y-4">
          <div className="grid grid-cols-2 gap-4">
            {Object.entries(event).map(([key, value]) => {
              if (key === 'raw_log' || value === null || value === undefined) return null;
              return (
                <div key={key} className="bg-aegis-bg rounded-lg p-3">
                  <p className="text-xs text-aegis-muted uppercase">{key}</p>
                  <p className="text-sm font-mono mt-1 break-all">{String(value)}</p>
                </div>
              );
            })}
          </div>
          {event.raw_log && (
            <div className="bg-aegis-bg rounded-lg p-4">
              <p className="text-xs text-aegis-muted uppercase mb-2">Raw Log</p>
              <pre className="text-xs font-mono text-aegis-muted overflow-x-auto whitespace-pre-wrap">
                {event.raw_log}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
