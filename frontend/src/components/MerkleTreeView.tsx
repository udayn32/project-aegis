'use client';

import type { MerkleInfo, ChainOfCustody } from '@/lib/api';

interface Props {
  merkle: MerkleInfo | null;
  custody: ChainOfCustody | null;
}

export default function MerkleTreeView({ merkle, custody }: Props) {
  return (
    <div className="space-y-6">
      {/* Merkle Tree Summary */}
      {merkle && (
        <div className="bg-aegis-panel border border-aegis-border rounded-xl p-6">
          <h3 className="text-sm font-semibold text-aegis-muted uppercase mb-4">
            Merkle Tree - Data Integrity
          </h3>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
            <InfoBlock label="Total Leaves" value={merkle.total_leaves.toLocaleString()} />
            <InfoBlock label="Tree Depth" value={String(merkle.tree_depth)} />
            <InfoBlock label="Hash Algorithm" value={merkle.hash_algorithm.toUpperCase()} />
            <InfoBlock
              label="Status"
              value={merkle.root_hash ? 'VERIFIED' : 'NO DATA'}
              color={merkle.root_hash ? 'text-aegis-success' : 'text-aegis-muted'}
            />
          </div>

          {merkle.root_hash && (
            <div className="bg-aegis-bg rounded-lg p-4">
              <p className="text-xs text-aegis-muted uppercase mb-2">Root Hash (Record this value)</p>
              <p className="font-mono text-sm text-aegis-accent break-all select-all">
                {merkle.root_hash}
              </p>
              <p className="text-xs text-aegis-muted mt-2">
                Any modification to any log entry will change this hash.
                Record it in your physical logbook for tamper-evidence.
              </p>
            </div>
          )}
        </div>
      )}

      {/* Chain of Custody */}
      {custody && (
        <div className="bg-aegis-panel border border-aegis-border rounded-xl p-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-aegis-muted uppercase">
              Chain of Custody
            </h3>
            <div className={`flex items-center gap-2 px-3 py-1 rounded-full text-xs font-medium ${
              custody.verification.chain_valid
                ? 'bg-aegis-success/10 text-aegis-success border border-aegis-success/30'
                : 'bg-aegis-danger/10 text-aegis-danger border border-aegis-danger/30'
            }`}>
              {custody.verification.chain_valid ? '✓ CHAIN VALID' : '✕ CHAIN BROKEN'}
            </div>
          </div>

          <div className="mb-4 text-xs text-aegis-muted">
            Session: <span className="font-mono">{custody.session_id}</span>
          </div>

          {/* Timeline */}
          <div className="space-y-0">
            {custody.timeline.map((action, i) => (
              <div key={action.entry_id} className="flex gap-4">
                {/* Timeline line */}
                <div className="flex flex-col items-center">
                  <div className="w-3 h-3 bg-aegis-accent rounded-full border-2 border-aegis-panel" />
                  {i < custody.timeline.length - 1 && (
                    <div className="w-0.5 flex-1 bg-aegis-border" />
                  )}
                </div>

                {/* Content */}
                <div className="pb-6 flex-1">
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-xs font-medium text-white">
                      {formatActionType(action.action_type)}
                    </span>
                    <span className="text-xs text-aegis-muted">
                      {new Date(action.timestamp).toLocaleString()}
                    </span>
                  </div>
                  <p className="text-xs text-aegis-muted">{action.description}</p>
                </div>
              </div>
            ))}
          </div>

          {custody.timeline.length === 0 && (
            <p className="text-sm text-aegis-muted text-center py-6">
              No custody actions recorded yet. Upload logs to begin.
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function InfoBlock({ label, value, color = 'text-white' }: { label: string; value: string; color?: string }) {
  return (
    <div className="bg-aegis-bg rounded-lg p-3">
      <p className="text-xs text-aegis-muted uppercase">{label}</p>
      <p className={`text-lg font-bold font-mono ${color}`}>{value}</p>
    </div>
  );
}

function formatActionType(type: string): string {
  return type
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}
