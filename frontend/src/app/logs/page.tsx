'use client';
import React from 'react';

import { useEffect, useState, useCallback } from 'react';
import {
  analyzeEvents,
  getSourceFiles,
  type LogEvent,
  type AnalyzeResponse,
} from '@/lib/api';
import { SeverityBadge } from '@/components/DashboardCharts';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, PieChart, Pie, Cell,
} from 'recharts';

const SEVERITY_LABELS: Record<number, string> = {
  0: 'info', 1: 'low', 2: 'medium', 3: 'high', 4: 'critical',
};

const THREAT_COLORS = {
  clean: '#10b981',
  suspicious: '#f59e0b',
  malicious: '#ef4444',
};

const PIE_COLORS = ['#10b981', '#f59e0b', '#ef4444'];

export default function LogsPage() {
  const [data, setData] = useState<AnalyzeResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<LogEvent | null>(null);
  const [sourceFiles, setSourceFiles] = useState<{ log_source_file: string; event_count: number }[]>([]);
  const [selectedFile, setSelectedFile] = useState('');
  const [filterLevel, setFilterLevel] = useState<string>('all');
  const [page, setPage] = useState(0);
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const pageSize = 200;

  // Load source files
  useEffect(() => {
    getSourceFiles()
      .then((res) => setSourceFiles(res.files))
      .catch(() => {});
  }, []);

  // Load analyzed events
  const loadAnalysis = useCallback(async () => {
    setLoading(true);
    try {
      const res = await analyzeEvents({
        limit: pageSize,
        offset: page * pageSize,
        log_source_file: selectedFile || undefined,
      });
      setData(res);
    } catch {
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [selectedFile, page]);

  useEffect(() => { loadAnalysis(); }, [loadAnalysis]);

  const filteredEvents = data?.events.filter((ev) =>
    filterLevel === 'all' || ev.threat_level === filterLevel
  ) || [];

  const summary = data?.summary || { clean: 0, suspicious: 0, malicious: 0, total: 0 };
  const pieData = [
    { name: 'Clean', value: summary.clean },
    { name: 'Suspicious', value: summary.suspicious },
    { name: 'Malicious', value: summary.malicious },
  ].filter((d) => d.value > 0);

  // Aggregate MITRE tags across all events
  const mitreAgg: Record<string, number> = {};
  (data?.events || []).forEach((ev) => {
    (ev.mitre_tags || []).forEach((tag) => {
      const short = typeof tag === 'string' ? tag.split(' ')[0] : String(tag);
      mitreAgg[short] = (mitreAgg[short] || 0) + 1;
    });
  });
  const mitreData = Object.entries(mitreAgg)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([tag, count]) => ({ tag, count }));

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold tracking-tight">Log Analyzer</h2>
          <p className="text-sm text-aegis-muted mt-1">
            Per-event threat analysis — every log line classified as Clean, Suspicious, or Malicious
          </p>
        </div>
        <button
          onClick={loadAnalysis}
          disabled={loading}
          className="px-5 py-2.5 bg-aegis-accent hover:bg-aegis-accent/80 text-white rounded-lg text-sm font-semibold 
                     transition-all disabled:opacity-40 flex items-center gap-2 shadow-lg shadow-aegis-accent/20"
        >
          {loading ? (
            <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
          ) : (
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
            </svg>
          )}
          Re-Analyze
        </button>
      </div>

      {/* Source File Selector */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-4">
        <div className="flex flex-wrap items-center gap-4">
          <div className="flex items-center gap-2">
            <svg className="w-4 h-4 text-aegis-muted" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
            </svg>
            <span className="text-sm font-medium text-gray-300">Log Source:</span>
          </div>
          <select
            value={selectedFile}
            onChange={(e) => { setSelectedFile(e.target.value); setPage(0); }}
            className="flex-1 min-w-[280px] bg-aegis-bg border border-aegis-border rounded-lg px-3 py-2 text-sm text-white"
          >
            <option value="">All Log Files ({sourceFiles.reduce((s, f) => s + f.event_count, 0)} events)</option>
            {sourceFiles.map((f) => {
              const name = f.log_source_file.split(/[/\\]/).pop() || f.log_source_file;
              return (
                <option key={f.log_source_file} value={f.log_source_file}>
                  {name} — {f.event_count} events
                </option>
              );
            })}
          </select>
          {selectedFile && (
            <button
              onClick={() => { setSelectedFile(''); setPage(0); }}
              className="px-3 py-2 border border-aegis-border rounded-lg text-sm text-aegis-muted hover:text-white hover:border-aegis-accent/60 transition-colors"
            >
              Clear
            </button>
          )}
        </div>
      </div>

      {/* Summary Cards */}
      {data && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <SummaryCard
            label="Total Analyzed"
            value={summary.total}
            color="text-white"
            bgColor="bg-aegis-accent/10"
            borderColor="border-aegis-accent/30"
            icon={
              <svg className="w-5 h-5 text-aegis-accent" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                  d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2" />
              </svg>
            }
          />
          <SummaryCard
            label="Clean"
            value={summary.clean}
            color="text-emerald-400"
            bgColor="bg-emerald-500/10"
            borderColor="border-emerald-500/30"
            icon={
              <svg className="w-5 h-5 text-emerald-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
            }
            onClick={() => setFilterLevel(filterLevel === 'clean' ? 'all' : 'clean')}
            active={filterLevel === 'clean'}
          />
          <SummaryCard
            label="Suspicious"
            value={summary.suspicious}
            color="text-amber-400"
            bgColor="bg-amber-500/10"
            borderColor="border-amber-500/30"
            icon={
              <svg className="w-5 h-5 text-amber-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                  d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-2.5L13.732 4c-.77-.833-1.964-.833-2.732 0L4.082 16.5c-.77.833.192 2.5 1.732 2.5z" />
              </svg>
            }
            onClick={() => setFilterLevel(filterLevel === 'suspicious' ? 'all' : 'suspicious')}
            active={filterLevel === 'suspicious'}
          />
          <SummaryCard
            label="Malicious"
            value={summary.malicious}
            color="text-red-400"
            bgColor="bg-red-500/10"
            borderColor="border-red-500/30"
            icon={
              <svg className="w-5 h-5 text-red-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2}
                  d="M12 15v.01M12 12a1 1 0 110-2 1 1 0 010 2zm0 0v.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
            }
            onClick={() => setFilterLevel(filterLevel === 'malicious' ? 'all' : 'malicious')}
            active={filterLevel === 'malicious'}
          />
        </div>
      )}

      {/* Charts Row */}
      {data && summary.total > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Threat Distribution Pie */}
          <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5">
            <h3 className="text-sm font-semibold text-aegis-muted mb-4 uppercase tracking-wider">
              Threat Distribution
            </h3>
            <div className="flex items-center gap-6">
              <ResponsiveContainer width="50%" height={200}>
                <PieChart>
                  <Pie
                    data={pieData}
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={80}
                    paddingAngle={3}
                    dataKey="value"
                  >
                    {pieData.map((_, i) => (
                      <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      background: '#111827',
                      border: '1px solid #1e293b',
                      borderRadius: 8,
                      color: '#e2e8f0',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="space-y-3 flex-1">
                {pieData.map((entry, i) => {
                  const pct = summary.total > 0 ? ((entry.value / summary.total) * 100).toFixed(1) : '0';
                  return (
                    <div key={entry.name} className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <div
                          className="w-3 h-3 rounded-full"
                          style={{ backgroundColor: PIE_COLORS[i] }}
                        />
                        <span className="text-sm text-gray-300">{entry.name}</span>
                      </div>
                      <span className="text-sm font-mono text-white">{entry.value} ({pct}%)</span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* MITRE ATT&CK Coverage */}
          <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5">
            <h3 className="text-sm font-semibold text-aegis-muted mb-4 uppercase tracking-wider">
              MITRE ATT&CK Techniques Detected
            </h3>
            {mitreData.length > 0 ? (
              <ResponsiveContainer width="100%" height={200}>
                <BarChart data={mitreData} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" tick={{ fontSize: 10, fill: '#94a3b8' }} />
                  <YAxis dataKey="tag" type="category" tick={{ fontSize: 10, fill: '#94a3b8' }} width={80} />
                  <Tooltip
                    contentStyle={{ background: '#111827', border: '1px solid #1e293b', borderRadius: 8, color: '#e2e8f0' }}
                  />
                  <Bar dataKey="count" fill="#ef4444" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <p className="text-sm text-aegis-muted text-center py-10">No MITRE techniques detected</p>
            )}
          </div>
        </div>
      )}

      {/* Filter Pills */}
      {data && (
        <div className="flex items-center gap-2">
          <span className="text-xs text-aegis-muted font-medium mr-1">Show:</span>
          {(['all', 'clean', 'suspicious', 'malicious'] as const).map((level) => (
            <button
              key={level}
              onClick={() => setFilterLevel(level)}
              className={`px-3 py-1.5 rounded-full text-xs font-medium transition-all ${
                filterLevel === level
                  ? level === 'all'
                    ? 'bg-aegis-accent text-white'
                    : `text-white`
                  : 'bg-aegis-bg text-aegis-muted hover:text-white border border-aegis-border'
              }`}
              style={
                filterLevel === level && level !== 'all'
                  ? { backgroundColor: THREAT_COLORS[level], color: '#fff' }
                  : {}
              }
            >
              {level.charAt(0).toUpperCase() + level.slice(1)}
              {level !== 'all' && ` (${summary[level]})`}
            </button>
          ))}
          <div className="flex-1" />
          <span className="text-xs text-aegis-muted">
            {data.query_time_ms.toFixed(1)}ms • Showing {filteredEvents.length} of {summary.total}
          </span>
        </div>
      )}

      {/* Log Table */}
      {loading ? (
        <div className="flex justify-center py-16">
          <div className="text-center">
            <div className="w-10 h-10 border-3 border-aegis-accent border-t-transparent rounded-full animate-spin mx-auto mb-3" />
            <p className="text-sm text-aegis-muted">Analyzing log events...</p>
          </div>
        </div>
      ) : filteredEvents.length === 0 ? (
        <div className="bg-aegis-panel border border-aegis-border rounded-xl p-14 text-center">
          <svg className="w-12 h-12 text-aegis-muted mx-auto mb-3" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
              d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
          </svg>
          <p className="text-aegis-muted">No events to display. Upload a log file and run analysis.</p>
        </div>
      ) : (
        <div className="bg-aegis-panel border border-aegis-border rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-aegis-bg/50 text-aegis-muted text-xs uppercase tracking-wider">
                  <th className="px-3 py-3 text-left w-8">⚡</th>
                  <th className="px-3 py-3 text-left">Threat</th>
                  <th className="px-3 py-3 text-left">Score</th>
                  <th className="px-3 py-3 text-left">Time</th>
                  <th className="px-3 py-3 text-left">Severity</th>
                  <th className="px-3 py-3 text-left">Class</th>
                  <th className="px-3 py-3 text-left">User</th>
                  <th className="px-3 py-3 text-left">Source IP</th>
                  <th className="px-3 py-3 text-left">Indicators</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-aegis-border">
                {filteredEvents.map((event) => {
                  const threatColor = THREAT_COLORS[event.threat_level as keyof typeof THREAT_COLORS] || '#6b7280';
                  const isExpanded = expandedRow === event.event_id;

                  return (
                    <React.Fragment key={event.event_id}>
                      <tr
                        className="cursor-pointer transition-colors hover:bg-white/[0.03]"
                        style={{ borderLeft: `3px solid ${threatColor}` }}
                        onClick={() => setExpandedRow(isExpanded ? null : event.event_id)}
                      >
                        <td className="px-3 py-3">
                          <div
                            className="w-2.5 h-2.5 rounded-full"
                            style={{ backgroundColor: threatColor }}
                            title={event.threat_level}
                          />
                        </td>
                        <td className="px-3 py-3">
                          <ThreatBadge level={event.threat_level || 'clean'} />
                        </td>
                        <td className="px-3 py-3">
                          <ThreatScoreBar score={event.threat_score || 0} />
                        </td>
                        <td className="px-3 py-3 font-mono text-xs text-aegis-muted whitespace-nowrap">
                          {formatTime(event.event_time)}
                        </td>
                        <td className="px-3 py-3">
                          <SeverityBadge severity={SEVERITY_LABELS[event.severity] || 'info'} />
                        </td>
                        <td className="px-3 py-3">
                          <span className="px-2 py-0.5 bg-aegis-accent/10 text-aegis-accent rounded text-xs">
                            {event.event_class}
                          </span>
                        </td>
                        <td className="px-3 py-3 text-xs">{event.user_name || '—'}</td>
                        <td className="px-3 py-3 font-mono text-xs">{event.src_ip || '—'}</td>
                        <td className="px-3 py-3 text-xs max-w-[300px]">
                          <div className="flex flex-wrap gap-1">
                            {(event.threat_indicators || []).slice(0, 2).map((ind, i) => (
                              <span
                                key={i}
                                className="px-1.5 py-0.5 rounded text-[10px] font-medium truncate max-w-[140px]"
                                style={{
                                  backgroundColor: `${threatColor}15`,
                                  color: threatColor,
                                  border: `1px solid ${threatColor}30`,
                                }}
                                title={typeof ind === 'string' ? ind : String(ind)}
                              >
                                {typeof ind === 'string' ? ind : String(ind)}
                              </span>
                            ))}
                            {(event.threat_indicators || []).length > 2 && (
                              <span className="text-[10px] text-aegis-muted">
                                +{(event.threat_indicators || []).length - 2}
                              </span>
                            )}
                          </div>
                        </td>
                      </tr>

                      {/* Expanded Detail Row */}
                      {isExpanded && (
                        <tr key={`${event.event_id}-detail`}>
                          <td colSpan={9} className="bg-aegis-bg/60 p-0">
                            <div className="p-5 space-y-4">
                              {/* Threat Analysis Section */}
                              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                <div className="bg-aegis-panel rounded-lg p-4 border border-aegis-border">
                                  <p className="text-xs text-aegis-muted uppercase font-semibold mb-2">
                                    Threat Assessment
                                  </p>
                                  <div className="flex items-center gap-3">
                                    <ThreatBadge level={event.threat_level || 'clean'} large />
                                    <div>
                                      <p className="text-2xl font-bold font-mono" style={{ color: threatColor }}>
                                        {event.threat_score}/100
                                      </p>
                                      <p className="text-xs text-aegis-muted">Risk Score</p>
                                    </div>
                                  </div>
                                </div>

                                <div className="bg-aegis-panel rounded-lg p-4 border border-aegis-border">
                                  <p className="text-xs text-aegis-muted uppercase font-semibold mb-2">
                                    Threat Indicators
                                  </p>
                                  <div className="space-y-1.5">
                                    {(event.threat_indicators || []).map((ind, i) => (
                                      <div key={i} className="flex items-start gap-2">
                                        <span
                                          className="mt-1 w-1.5 h-1.5 rounded-full shrink-0"
                                          style={{ backgroundColor: threatColor }}
                                        />
                                        <span className="text-xs text-gray-300">
                                          {typeof ind === 'string' ? ind : String(ind)}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                </div>

                                <div className="bg-aegis-panel rounded-lg p-4 border border-aegis-border">
                                  <p className="text-xs text-aegis-muted uppercase font-semibold mb-2">
                                    MITRE ATT&CK
                                  </p>
                                  {(event.mitre_tags || []).length > 0 ? (
                                    <div className="flex flex-wrap gap-1.5">
                                      {(event.mitre_tags || []).map((tag, i) => (
                                        <span
                                          key={i}
                                          className="px-2 py-1 bg-red-500/10 text-red-400 border border-red-500/20 rounded text-[10px] font-mono"
                                        >
                                          {typeof tag === 'string' ? tag : String(tag)}
                                        </span>
                                      ))}
                                    </div>
                                  ) : (
                                    <p className="text-xs text-aegis-muted">No MITRE techniques mapped</p>
                                  )}
                                </div>
                              </div>

                              {/* Event Details Grid */}
                              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                                {[
                                  ['Event ID', event.event_id],
                                  ['Event Time', formatTime(event.event_time)],
                                  ['Event Class', event.event_class],
                                  ['Source Type', event.source_type],
                                  ['User', event.user_name],
                                  ['Source IP', event.src_ip],
                                  ['Dest IP', event.dst_ip],
                                  ['Process', event.process_name],
                                  ['Auth Result', event.auth_result],
                                  ['File Path', event.file_path],
                                  ['Hostname', event.src_hostname],
                                  ['Severity', SEVERITY_LABELS[event.severity]?.toUpperCase()],
                                ].map(([label, value]) =>
                                  value ? (
                                    <div key={String(label)} className="bg-aegis-bg rounded-lg p-2.5">
                                      <p className="text-[10px] text-aegis-muted uppercase">{label}</p>
                                      <p className="text-xs font-mono text-gray-200 mt-0.5 break-all">
                                        {String(value)}
                                      </p>
                                    </div>
                                  ) : null
                                )}
                              </div>

                              {/* Command Line */}
                              {event.process_cmd && (
                                <div className="bg-aegis-bg rounded-lg p-3">
                                  <p className="text-[10px] text-aegis-muted uppercase mb-1">Command Line</p>
                                  <pre className="text-xs font-mono text-amber-300/90 whitespace-pre-wrap break-all">
                                    {event.process_cmd}
                                  </pre>
                                </div>
                              )}

                              {/* Raw Log */}
                              {event.raw_log && (
                                <div className="bg-aegis-bg rounded-lg p-3">
                                  <p className="text-[10px] text-aegis-muted uppercase mb-1">Raw Log</p>
                                  <pre className="text-xs font-mono text-aegis-muted whitespace-pre-wrap break-all max-h-40 overflow-y-auto">
                                    {event.raw_log}
                                  </pre>
                                </div>
                              )}
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Pagination */}
      {data && data.total_count > pageSize && (
        <div className="flex items-center justify-between">
          <p className="text-sm text-aegis-muted">
            Page {page + 1} of {Math.ceil(data.total_count / pageSize)} •{' '}
            {data.total_count.toLocaleString()} total events
          </p>
          <div className="flex gap-2">
            <button
              disabled={page === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="px-4 py-2 bg-aegis-bg text-sm rounded-lg hover:bg-aegis-accent/20 disabled:opacity-30 transition-colors"
            >
              ← Previous
            </button>
            <button
              disabled={(page + 1) * pageSize >= data.total_count}
              onClick={() => setPage((p) => p + 1)}
              className="px-4 py-2 bg-aegis-bg text-sm rounded-lg hover:bg-aegis-accent/20 disabled:opacity-30 transition-colors"
            >
              Next →
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

// ─── Helper Components ──────────────────────────────────────────

function ThreatBadge({ level, large = false }: { level: string; large?: boolean }) {
  const color = THREAT_COLORS[level as keyof typeof THREAT_COLORS] || '#6b7280';
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full font-semibold uppercase ${
        large ? 'px-3 py-1.5 text-xs' : 'px-2 py-0.5 text-[10px]'
      }`}
      style={{
        backgroundColor: `${color}15`,
        color,
        border: `1px solid ${color}40`,
      }}
    >
      {level === 'malicious' && '🔴'}
      {level === 'suspicious' && '🟡'}
      {level === 'clean' && '🟢'}
      {level}
    </span>
  );
}

function ThreatScoreBar({ score }: { score: number }) {
  let color = '#10b981';
  if (score >= 50) color = '#ef4444';
  else if (score >= 20) color = '#f59e0b';

  return (
    <div className="flex items-center gap-2 min-w-[80px]">
      <div className="flex-1 h-1.5 bg-aegis-bg rounded-full overflow-hidden">
        <div
          className="h-full rounded-full transition-all"
          style={{ width: `${Math.max(score, 2)}%`, backgroundColor: color }}
        />
      </div>
      <span className="text-[10px] font-mono w-6 text-right" style={{ color }}>
        {score}
      </span>
    </div>
  );
}

function SummaryCard({
  label, value, color, bgColor, borderColor, icon, onClick, active,
}: {
  label: string;
  value: number;
  color: string;
  bgColor: string;
  borderColor: string;
  icon: React.ReactNode;
  onClick?: () => void;
  active?: boolean;
}) {
  return (
    <div
      onClick={onClick}
      className={`${bgColor} border ${borderColor} rounded-xl p-5 flex items-center gap-4 shadow-sm 
                  transition-all ${onClick ? 'cursor-pointer hover:scale-[1.02]' : ''} 
                  ${active ? 'ring-2 ring-white/20' : ''}`}
    >
      <div className="p-3 bg-aegis-bg/50 rounded-lg">
        {icon}
      </div>
      <div>
        <p className="text-xs font-semibold text-aegis-muted uppercase tracking-wider mb-1">{label}</p>
        <p className={`text-2xl font-bold font-mono ${color}`}>{value.toLocaleString()}</p>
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
