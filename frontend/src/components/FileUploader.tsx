'use client';

import { useCallback, useState } from 'react';
import { AlertCircle, CheckCircle2, FileArchive, UploadCloud, File, Zap } from 'lucide-react';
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
        <div className="flex items-center gap-2">
          <File className="w-4 h-4 text-aegis-muted" />
          <label className="text-[10px] text-aegis-muted uppercase font-bold tracking-wider">
            Log Format:
          </label>
        </div>
        <div className="flex gap-1">
          {[
            { value: 'auto', label: 'Auto-Detect' },
            { value: 'evtx', label: 'EVTX' },
            { value: 'syslog', label: 'Syslog' },
            { value: 'json', label: 'JSON' },
          ].map((opt) => (
            <button
              key={opt.value}
              onClick={() => setFormat(opt.value)}
              className={`px-3 py-1.5 text-xs rounded-lg border transition-all ${
                format === opt.value
                  ? 'bg-aegis-accent/15 text-aegis-accent border-aegis-accent/30 font-medium'
                  : 'bg-aegis-bg text-aegis-muted border-aegis-border hover:border-aegis-accent/20 hover:text-white'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {/* Drop Zone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={handleDrop}
        className={`relative border-2 border-dashed rounded-xl p-10 text-center transition-all ${
          dragOver
            ? 'border-aegis-accent bg-aegis-accent/5 shadow-glow'
            : 'border-aegis-border hover:border-aegis-accent/40 hover:bg-aegis-accent/[0.02]'
        }`}
      >
        {uploading ? (
          <div className="space-y-4">
            <div className="relative w-12 h-12 mx-auto">
              <div className="w-12 h-12 border-2 border-aegis-accent border-t-transparent rounded-full animate-spin" />
              <UploadCloud className="w-5 h-5 text-aegis-accent absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2" />
            </div>
            <div>
              <p className="text-sm font-medium text-white">Processing log file...</p>
              <p className="text-xs text-aegis-muted mt-1">
                Parsing, normalizing to OCSF, and building Merkle tree
              </p>
            </div>
          </div>
        ) : (
          <>
            <div className="w-16 h-16 rounded-2xl bg-gradient-to-br from-aegis-accent/10 to-aegis-accent/5 border border-aegis-accent/20 flex items-center justify-center mx-auto mb-4">
              <UploadCloud className="w-8 h-8 text-aegis-accent" />
            </div>
            <p className="text-base font-semibold text-white mb-1">Drop log files here</p>
            <p className="text-sm text-aegis-muted mb-1">
              Supports <code className="text-xs bg-aegis-bg px-1.5 py-0.5 rounded font-mono">.evtx</code>{' '}
              <code className="text-xs bg-aegis-bg px-1.5 py-0.5 rounded font-mono">.log</code>{' '}
              <code className="text-xs bg-aegis-bg px-1.5 py-0.5 rounded font-mono">.json</code>{' '}
              <code className="text-xs bg-aegis-bg px-1.5 py-0.5 rounded font-mono">.syslog</code>{' '}
              <code className="text-xs bg-aegis-bg px-1.5 py-0.5 rounded font-mono">.txt</code>
            </p>
            <p className="text-[10px] text-aegis-muted/60 mb-5">
              Files are parsed locally, normalized to OCSF, and sealed for integrity review
            </p>
            <label className="inline-flex items-center gap-2 px-5 py-2.5 bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white rounded-lg cursor-pointer transition-all text-sm font-semibold shadow-lg shadow-blue-500/20">
              <UploadCloud className="w-4 h-4" />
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

      {/* Success Result */}
      {result && (
        <div className="border border-emerald-500/30 rounded-xl overflow-hidden slide-up">
          <div className="h-1 bg-gradient-to-r from-emerald-500 to-teal-500" />
          <div className="bg-gradient-to-br from-emerald-500/10 to-transparent p-5">
            <div className="flex items-center gap-2 mb-4 text-emerald-400">
              <CheckCircle2 className="w-5 h-5" />
              <h4 className="font-bold text-sm">Ingestion Complete</h4>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <StatBlock
                label="Events Parsed"
                value={(result.event_count as number)?.toLocaleString()}
                icon={<Zap className="w-3.5 h-3.5 text-emerald-400" />}
              />
              <StatBlock
                label="Duration"
                value={`${result.duration_sec as number}s`}
                icon={<Zap className="w-3.5 h-3.5 text-blue-400" />}
              />
              <StatBlock
                label="Throughput"
                value={`${(result.events_per_sec as number)?.toLocaleString()} eps`}
                icon={<Zap className="w-3.5 h-3.5 text-amber-400" />}
              />
              <div className="bg-aegis-bg/60 rounded-lg p-3">
                <div className="flex items-center gap-1.5 mb-1">
                  <FileArchive className="w-3 h-3 text-aegis-muted" />
                  <p className="text-[10px] text-aegis-muted uppercase font-semibold">Merkle Root</p>
                </div>
                <p className="text-[10px] font-mono text-aegis-accent break-all leading-relaxed">
                  {result.merkle_root as string}
                </p>
              </div>
            </div>
          </div>
        </div>
      )}

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-xl p-4">
          <div className="flex items-start gap-2 text-red-400 text-sm">
            <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
            <p>{error}</p>
          </div>
        </div>
      )}
    </div>
  );
}

function StatBlock({
  label, value, icon,
}: {
  label: string;
  value: string;
  icon: React.ReactNode;
}) {
  return (
    <div className="bg-aegis-bg/60 rounded-lg p-3">
      <div className="flex items-center gap-1.5 mb-1">
        {icon}
        <p className="text-[10px] text-aegis-muted uppercase font-semibold">{label}</p>
      </div>
      <p className="text-lg font-bold font-mono text-white">{value}</p>
    </div>
  );
}
