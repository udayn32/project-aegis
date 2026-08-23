'use client';

import { useEffect, useState } from 'react';
import {
  Database, Gauge, HardDrive, RefreshCw, Upload, Zap,
  CheckCircle, FileText, Clock,
} from 'lucide-react';
import FileUploader from '@/components/FileUploader';
import {
  getIngestionHistory,
  getIngestionSummary,
  type IngestionRecord,
  type IngestionSummary,
} from '@/lib/api';

export default function IngestPage() {
  const [history, setHistory] = useState<IngestionRecord[]>([]);
  const [summary, setSummary] = useState<IngestionSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [historyData, summaryData] = await Promise.all([
        getIngestionHistory(),
        getIngestionSummary(),
      ]);
      setHistory(historyData.ingestions);
      setSummary(summaryData);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load ingestion data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadData(); }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <h2 className="text-2xl font-bold tracking-tight">Ingest Log Files</h2>
            <span className="px-2 py-0.5 bg-emerald-500/10 text-emerald-400 text-[10px] font-bold rounded-full border border-emerald-500/20 uppercase tracking-wider">
              <span className="inline-flex items-center gap-1">
                <Upload className="w-3 h-3" />
                Ready
              </span>
            </span>
          </div>
          <p className="text-sm text-aegis-muted">
            Upload log files for parsing, OCSF normalization, and Merkle tree integrity sealing
          </p>
        </div>
        <button
          onClick={loadData}
          disabled={loading}
          className="px-4 py-2 border border-aegis-border rounded-lg text-sm text-aegis-muted hover:text-white hover:border-aegis-accent/60 transition-all flex items-center gap-2 disabled:opacity-50"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Summary Stats */}
      {summary && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-gradient-to-br from-blue-500/10 to-transparent border border-aegis-border rounded-xl p-5 shadow-card">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2 text-aegis-muted">
                <Database className="w-4 h-4 text-blue-400" />
                <span className="text-[10px] font-bold uppercase tracking-wider">Ingestions</span>
              </div>
              <span className="text-[10px] px-2 py-0.5 bg-blue-500/10 text-blue-400 rounded-full font-mono">
                {summary.total_ingestions} files
              </span>
            </div>
            <p className="text-3xl font-bold font-mono text-white tracking-tight">
              {summary.total_events.toLocaleString()}
            </p>
            <p className="text-xs text-aegis-muted mt-1">total events stored</p>
          </div>

          <div className="bg-gradient-to-br from-emerald-500/10 to-transparent border border-aegis-border rounded-xl p-5 shadow-card">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2 text-aegis-muted">
                <Gauge className="w-4 h-4 text-emerald-400" />
                <span className="text-[10px] font-bold uppercase tracking-wider">Throughput</span>
              </div>
              <span className={`text-[10px] px-2 py-0.5 rounded-full font-mono ${
                summary.latest_status === 'completed'
                  ? 'bg-emerald-500/10 text-emerald-400'
                  : 'bg-aegis-bg text-aegis-muted'
              }`}>
                {summary.latest_status || 'n/a'}
              </span>
            </div>
            <p className="text-3xl font-bold font-mono text-emerald-400 tracking-tight">
              {summary.avg_eps.toLocaleString()}
            </p>
            <p className="text-xs text-aegis-muted mt-1">events per second (avg)</p>
          </div>

          <div className="bg-gradient-to-br from-purple-500/10 to-transparent border border-aegis-border rounded-xl p-5 shadow-card">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2 text-aegis-muted">
                <HardDrive className="w-4 h-4 text-purple-400" />
                <span className="text-[10px] font-bold uppercase tracking-wider">Data Volume</span>
              </div>
            </div>
            <p className="text-3xl font-bold font-mono text-purple-400 tracking-tight">
              {(summary.total_bytes / (1024 * 1024)).toFixed(2)}
              <span className="text-sm ml-1">MB</span>
            </p>
            <p className="text-xs text-aegis-muted mt-1 truncate" title={summary.latest_file_name || ''}>
              Latest: {summary.latest_file_name || 'n/a'}
            </p>
          </div>
        </div>
      )}

      {/* File Uploader */}
      <FileUploader onUploadComplete={() => loadData()} />

      {/* Ingestion History */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5 shadow-card">
        <div className="flex items-center gap-2 mb-4">
          <FileText className="w-4 h-4 text-aegis-accent" />
          <h3 className="text-xs font-bold text-aegis-muted uppercase tracking-wider">
            Ingestion History
          </h3>
          <span className="text-[10px] text-aegis-muted font-mono ml-auto">
            {history.length} records
          </span>
        </div>

        {error && (
          <div className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-400">
            {error}
          </div>
        )}

        {history.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-[10px] text-aegis-muted uppercase tracking-wider border-b border-aegis-border">
                  <th className="text-left py-3 px-3">File</th>
                  <th className="text-right py-3 px-3">Events</th>
                  <th className="text-right py-3 px-3">Duration</th>
                  <th className="text-right py-3 px-3">Throughput</th>
                  <th className="text-right py-3 px-3">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-aegis-border/50">
                {history.map((h, i) => (
                  <tr
                    key={`${h.file_name}-${i}`}
                    className="hover:bg-aegis-bg/40 transition-colors"
                  >
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-2">
                        <CheckCircle className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        <span className="font-mono text-white text-xs truncate max-w-[200px]">
                          {h.file_name}
                        </span>
                      </div>
                    </td>
                    <td className="py-3 px-3 text-right">
                      <span className="font-mono text-white">{h.event_count.toLocaleString()}</span>
                    </td>
                    <td className="py-3 px-3 text-right font-mono text-aegis-muted">{h.duration_sec}s</td>
                    <td className="py-3 px-3 text-right">
                      <span className="inline-flex items-center gap-1 text-[10px] font-mono text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded-md">
                        <Zap className="w-3 h-3" />
                        {h.events_per_sec.toLocaleString()} eps
                      </span>
                    </td>
                    <td className="py-3 px-3 text-right text-[10px] text-aegis-muted">
                      <div className="flex items-center gap-1 justify-end">
                        <Clock className="w-3 h-3" />
                        {new Date(h.start_time).toLocaleString()}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="text-center py-10">
            <Upload className="w-10 h-10 text-aegis-muted/30 mx-auto mb-3" />
            <p className="text-sm text-aegis-muted">
              {loading ? 'Loading ingestion history...' : 'No files ingested yet — upload one above'}
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
