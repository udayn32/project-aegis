'use client';

import { useEffect, useState } from 'react';
import {
  ShieldCheck, ShieldX, Lock, GitMerge, Activity, Fingerprint,
} from 'lucide-react';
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
      setVerifyResult(result as {
        chain_valid: boolean;
        total_actions: number;
        session_id: string;
        merkle_root?: string;
      });
    } catch {
      /* error */
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <h2 className="text-2xl font-bold tracking-tight">Forensic Integrity</h2>
            <span className="px-2 py-0.5 bg-emerald-500/10 text-emerald-400 text-[10px] font-bold rounded-full border border-emerald-500/20 uppercase tracking-wider">
              <span className="inline-flex items-center gap-1">
                <Fingerprint className="w-3 h-3" />
                Tamper-Proof
              </span>
            </span>
          </div>
          <p className="text-sm text-aegis-muted">
            Merkle tree verification & chain of custody audit trail for forensic evidence integrity
          </p>
        </div>
        <button
          onClick={handleVerify}
          disabled={verifying}
          className="px-5 py-2.5 bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white rounded-lg text-sm font-semibold transition-all disabled:opacity-50 flex items-center gap-2 shadow-lg shadow-emerald-500/20"
        >
          {verifying ? (
            <>
              <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
              Verifying...
            </>
          ) : (
            <>
              <Lock className="w-4 h-4" />
              Verify Integrity
            </>
          )}
        </button>
      </div>

      {/* Verification Result */}
      {verifyResult && (
        <div
          className={`border rounded-xl overflow-hidden slide-up ${
            verifyResult.chain_valid
              ? 'border-emerald-500/30'
              : 'border-red-500/30'
          }`}
        >
          <div
            className={`h-1 ${verifyResult.chain_valid
                ? 'bg-gradient-to-r from-emerald-500 to-teal-500'
                : 'bg-gradient-to-r from-red-500 to-orange-500'
            }`}
          />
          <div className={`p-6 ${
            verifyResult.chain_valid
              ? 'bg-gradient-to-br from-emerald-500/10 to-transparent'
              : 'bg-gradient-to-br from-red-500/10 to-transparent'
          }`}>
            <div className="flex items-center gap-4 mb-3">
              {verifyResult.chain_valid ? (
                <div className="p-3 bg-emerald-500/20 rounded-xl">
                  <ShieldCheck className="w-6 h-6 text-emerald-400" />
                </div>
              ) : (
                <div className="p-3 bg-red-500/20 rounded-xl">
                  <ShieldX className="w-6 h-6 text-red-400" />
                </div>
              )}
              <div>
                <h4 className="text-lg font-bold text-white">
                  {verifyResult.chain_valid
                    ? 'Integrity Verified — Chain is Valid'
                    : 'Integrity Compromised — Tampering Detected'}
                </h4>
                <p className="text-xs text-aegis-muted mt-0.5">
                  {verifyResult.total_actions} actions in chain •
                  Session {verifyResult.session_id}
                </p>
              </div>
            </div>
            {verifyResult.merkle_root && (
              <div className="mt-3 p-3 bg-aegis-bg/50 rounded-lg">
                <p className="text-[10px] text-aegis-muted uppercase font-semibold mb-1">
                  Merkle Root Hash
                </p>
                <p className="text-xs font-mono text-aegis-accent break-all">
                  {verifyResult.merkle_root}
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Merkle Info Stats */}
      {merkle && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-gradient-to-br from-blue-500/10 to-transparent border border-aegis-border rounded-xl p-5 shadow-card">
            <div className="flex items-center gap-2 text-aegis-muted mb-3">
              <GitMerge className="w-4 h-4 text-blue-400" />
              <span className="text-[10px] font-bold uppercase tracking-wider">Tree Leaves</span>
            </div>
            <p className="text-3xl font-bold font-mono text-blue-400">
              {merkle.total_leaves.toLocaleString()}
            </p>
            <p className="text-xs text-aegis-muted mt-1">event hashes sealed</p>
          </div>
          <div className="bg-gradient-to-br from-purple-500/10 to-transparent border border-aegis-border rounded-xl p-5 shadow-card">
            <div className="flex items-center gap-2 text-aegis-muted mb-3">
              <Activity className="w-4 h-4 text-purple-400" />
              <span className="text-[10px] font-bold uppercase tracking-wider">Tree Depth</span>
            </div>
            <p className="text-3xl font-bold font-mono text-purple-400">{merkle.tree_depth}</p>
            <p className="text-xs text-aegis-muted mt-1">levels in hash tree</p>
          </div>
          <div className="bg-gradient-to-br from-emerald-500/10 to-transparent border border-aegis-border rounded-xl p-5 shadow-card">
            <div className="flex items-center gap-2 text-aegis-muted mb-3">
              <Lock className="w-4 h-4 text-emerald-400" />
              <span className="text-[10px] font-bold uppercase tracking-wider">Algorithm</span>
            </div>
            <p className="text-xl font-bold font-mono text-emerald-400 uppercase">
              {merkle.hash_algorithm}
            </p>
            <p className="text-xs text-aegis-muted mt-1">cryptographic hash function</p>
          </div>
        </div>
      )}

      <MerkleTreeView merkle={merkle} custody={custody} />
    </div>
  );
}
