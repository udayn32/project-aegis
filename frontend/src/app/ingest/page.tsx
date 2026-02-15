'use client';

import { useEffect, useState } from 'react';
import FileUploader from '@/components/FileUploader';
import { getIngestionHistory, type IngestionRecord } from '@/lib/api';

export default function IngestPage() {
  const [history, setHistory] = useState<IngestionRecord[]>([]);

  const loadHistory = () => {
    getIngestionHistory()
      .then((data) => setHistory(data.ingestions))
      .catch(() => {});
  };

  useEffect(() => { loadHistory(); }, []);

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold">Ingest Log Files</h2>
        <p className="text-sm text-aegis-muted">
          Upload log files for parsing, OCSF normalization, and Merkle tree integrity sealing.
        </p>
      </div>

      <FileUploader onUploadComplete={() => loadHistory()} />

      {/* Ingestion History */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-5">
        <h3 className="text-sm font-semibold text-aegis-muted mb-4">INGESTION HISTORY</h3>
        {history.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-xs text-aegis-muted uppercase">
                  <th className="text-left py-2">File</th>
                  <th className="text-right py-2">Events</th>
                  <th className="text-right py-2">Duration</th>
                  <th className="text-right py-2">EPS</th>
                  <th className="text-right py-2">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-aegis-border">
                {history.map((h, i) => (
                  <tr key={i} className="text-aegis-muted">
                    <td className="py-2 font-mono text-white">{h.file_name}</td>
                    <td className="py-2 text-right font-mono">{h.event_count.toLocaleString()}</td>
                    <td className="py-2 text-right font-mono">{h.duration_sec}s</td>
                    <td className="py-2 text-right font-mono">{h.events_per_sec.toLocaleString()}</td>
                    <td className="py-2 text-right text-xs">
                      {new Date(h.start_time).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-sm text-aegis-muted text-center py-6">No files ingested yet</p>
        )}
      </div>
    </div>
  );
}
