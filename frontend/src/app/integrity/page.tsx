'use client';

import { useEffect, useState } from 'react';
import {
  getMerkleTree, getChainOfCustody, verifyIntegrity,
  type MerkleInfo, type ChainOfCustody,
} from '@/lib/api';
import MerkleTreeView from '@/components/MerkleTreeView';

export default function IntegrityPage() {
  const [merkle, setMerkle] = useState<MerkleInfo | null>(null);
  const [custody, setCustody] = useState<ChainOfCustody | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{
    chain_valid: boolean;
    total_actions: number;
    session_id: string;
    merkle_root?: string;
  } | null>(null);

  useEffect(() => {
    Promise.all([getMerkleTree(), getChainOfCustody()])
      .then(([m, c]) => {
        setMerkle(m);
        setCustody(c);
      })
      .catch(() => {});
  }, []);

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const result = await verifyIntegrity();
      setVerifyResult(result as { chain_valid: boolean; total_actions: number; session_id: string; merkle_root?: string });
    } catch {
      /* error */
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold">Forensic Integrity</h2>
          <p className="text-sm text-aegis-muted">
            Merkle tree verification & chain of custody audit trail
          </p>
        </div>
        <button
          onClick={handleVerify}
          disabled={verifying}
          className="px-5 py-2.5 bg-aegis-success hover:bg-aegis-success/80 text-white rounded-lg text-sm font-medium transition-colors disabled:opacity-50"
        >
          {verifying ? 'Verifying...' : '🔐 Verify Integrity'}
        </button>
      </div>

      {/* Verification Result */}
      {verifyResult && (
        <div className={`border rounded-xl p-5 ${
          verifyResult.chain_valid
            ? 'bg-aegis-success/10 border-aegis-success/30'
            : 'bg-aegis-danger/10 border-aegis-danger/30'
        }`}>
          <div className="flex items-center gap-3 mb-2">
            <span className="text-2xl">{verifyResult.chain_valid ? '✅' : '❌'}</span>
            <h4 className="text-lg font-semibold">
              {verifyResult.chain_valid
                ? 'Integrity Verified — Chain is Valid'
                : 'Integrity Compromised — Tampering Detected'}
            </h4>
          </div>
          <p className="text-sm text-aegis-muted">
            {verifyResult.total_actions} actions in chain •
            Session {verifyResult.session_id}
          </p>
          {verifyResult.merkle_root && (
            <p className="text-xs font-mono text-aegis-muted mt-2">
              Merkle Root: {verifyResult.merkle_root}
            </p>
          )}
        </div>
      )}

      <MerkleTreeView merkle={merkle} custody={custody} />
    </div>
  );
}
