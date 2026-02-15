'use client';

import { useCallback, useState } from 'react';
import { uploadLogFile } from '@/lib/api';

interface Props {
  onUploadComplete?: (result: unknown) => void;
}

export default function FileUploader({ onUploadComplete }: Props) {
  const [uploading, setUploading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [result, setResult] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [format, setFormat] = useState('auto');

  const handleUpload = useCallback(async (file: File) => {
    setUploading(true);
    setError(null);
    setResult(null);

    try {
      const res = await uploadLogFile(file, format);
      setResult(res);
      onUploadComplete?.(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Upload failed');
    } finally {
      setUploading(false);
    }
  }, [format, onUploadComplete]);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    const file = e.dataTransfer.files[0];
    if (file) handleUpload(file);
  }, [handleUpload]);

  return (
    <div className="space-y-4">
      {/* Format Selector */}
      <div className="flex items-center gap-3">
        <label className="text-xs text-aegis-muted uppercase">Log Format:</label>
        <select
          value={format}
          onChange={(e) => setFormat(e.target.value)}
          className="bg-aegis-bg border border-aegis-border rounded-lg px-3 py-1.5 text-sm text-white"
        >
          <option value="auto">Auto-Detect</option>
          <option value="evtx">Windows EVTX</option>
          <option value="syslog">Syslog</option>
          <option value="json">JSON / JSONL</option>
        </select>
      </div>

      {/* Drop Zone */}
      <div
        onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
        onDragLeave={() => setDragOver(false)}
        onDrop={handleDrop}
        className={`border-2 border-dashed rounded-xl p-12 text-center transition-all ${
          dragOver
            ? 'border-aegis-accent bg-aegis-accent/10'
            : 'border-aegis-border hover:border-aegis-accent/50'
        }`}
      >
        {uploading ? (
          <div className="space-y-3">
            <div className="w-10 h-10 border-3 border-aegis-accent border-t-transparent rounded-full animate-spin mx-auto" />
            <p className="text-aegis-muted">Parsing & normalizing events...</p>
          </div>
        ) : (
          <>
            <span className="text-5xl block mb-4">📁</span>
            <p className="text-lg font-medium mb-2">Drop log files here</p>
            <p className="text-sm text-aegis-muted mb-4">
              Supports .evtx, .log, .syslog, .json, .jsonl
            </p>
            <label className="inline-block px-5 py-2.5 bg-aegis-accent hover:bg-aegis-accent/80 text-white rounded-lg cursor-pointer transition-colors text-sm font-medium">
              Browse Files
              <input
                type="file"
                className="hidden"
                accept=".evtx,.log,.syslog,.json,.jsonl,.txt"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) handleUpload(file);
                }}
              />
            </label>
          </>
        )}
      </div>

      {/* Result */}
      {result && (
        <div className="bg-aegis-success/10 border border-aegis-success/30 rounded-xl p-5">
          <h4 className="text-aegis-success font-semibold mb-3">✓ Ingestion Complete</h4>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div>
              <p className="text-xs text-aegis-muted">Events</p>
              <p className="text-lg font-bold font-mono">{(result.event_count as number)?.toLocaleString()}</p>
            </div>
            <div>
              <p className="text-xs text-aegis-muted">Duration</p>
              <p className="text-lg font-bold font-mono">{result.duration_sec as number}s</p>
            </div>
            <div>
              <p className="text-xs text-aegis-muted">Events/sec</p>
              <p className="text-lg font-bold font-mono">{(result.events_per_sec as number)?.toLocaleString()}</p>
            </div>
            <div>
              <p className="text-xs text-aegis-muted">Merkle Root</p>
              <p className="text-xs font-mono text-aegis-muted truncate">{result.merkle_root as string}</p>
            </div>
          </div>
        </div>
      )}

      {/* Error */}
      {error && (
        <div className="bg-aegis-danger/10 border border-aegis-danger/30 rounded-xl p-4">
          <p className="text-aegis-danger text-sm">✕ {error}</p>
        </div>
      )}
    </div>
  );
}
