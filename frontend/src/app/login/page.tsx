'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { QRCodeSVG } from 'qrcode.react';
import { ShieldAlert, ArrowRight, Lock, User, RefreshCw, KeyRound } from 'lucide-react';
import { login, verifyMfa, getMfaSetup } from '@/lib/auth';

export default function LoginPage() {
  const router = useRouter();
  
  // State
  const [step, setStep] = useState<1 | 2>(1);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  
  const [qrUri, setQrUri] = useState<string | null>(null);

  // Step 1: Handle Initial Login
  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const res = await login(username, password);
      if (res.requires_mfa) {
        // If it's the admin, fetch the QR code just in case it's first login.
        // In a real app, you'd track `has_setup_mfa` on the DB.
        if (username === 'admin') {
          try {
            const setup = await getMfaSetup(username);
            setQrUri(setup.provisioning_uri);
          } catch {
            // Probably not first time
          }
        }
        setStep(2);
      }
    } catch (err: any) {
      setError(err.message || 'Login failed');
    } finally {
      setLoading(false);
    }
  };

  // Step 2: Handle MFA Verification
  const handleMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      await verifyMfa(username, totpCode);
      // Auth success! Redirect.
      router.push('/dashboard');
      router.refresh();
    } catch (err: any) {
      setError(err.message || 'Invalid MFA code');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4 bg-aegis-bg relative overflow-hidden">
      {/* Background aesthetics */}
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[800px] h-[800px] bg-blue-500/5 rounded-full blur-3xl pointer-events-none" />
      
      <div className="w-full max-w-md relative z-10">
        <div className="mb-8 text-center">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-gradient-to-br from-blue-500/20 to-cyan-500/5 border border-blue-500/20 mb-4 shadow-glow">
            <ShieldAlert className="w-8 h-8 text-blue-400" />
          </div>
          <h1 className="text-3xl font-extrabold text-transparent bg-clip-text bg-gradient-to-r from-white to-blue-200">
            Project Aegis
          </h1>
          <p className="text-aegis-muted mt-2">Secure Analytical Environment</p>
        </div>

        <div className="bg-aegis-panel/80 backdrop-blur-xl border border-aegis-border rounded-3xl p-8 shadow-2xl">
          {error && (
            <div className="bg-red-500/10 border border-red-500/20 rounded-xl p-4 mb-6 flex items-start gap-3">
              <ShieldAlert className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
              <p className="text-sm text-red-200 font-medium">{error}</p>
            </div>
          )}

          {step === 1 ? (
            <form onSubmit={handleLogin} className="space-y-5">
              <div className="space-y-2">
                <label className="text-sm font-semibold text-aegis-muted ml-1">Investigator ID</label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none">
                    <User className="h-5 w-5 text-aegis-muted" />
                  </div>
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full bg-aegis-bg border border-aegis-border rounded-xl py-3 pl-11 pr-4 text-white placeholder-gray-500 focus:outline-none focus:border-blue-500/50 focus:ring-1 focus:ring-blue-500/50 transition-all font-mono"
                    placeholder="Enter your internal ID"
                  />
                </div>
              </div>

              <div className="space-y-2">
                <label className="text-sm font-semibold text-aegis-muted ml-1">Access Passphrase</label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none">
                    <Lock className="h-5 w-5 text-aegis-muted" />
                  </div>
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full bg-aegis-bg border border-aegis-border rounded-xl py-3 pl-11 pr-4 text-white placeholder-gray-500 focus:outline-none focus:border-blue-500/50 focus:ring-1 focus:ring-blue-500/50 transition-all font-mono"
                    placeholder="••••••••••••"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white rounded-xl py-3.5 px-4 font-bold shadow-glow flex items-center justify-center gap-2 transition-all disabled:opacity-50 disabled:cursor-not-allowed mt-4"
              >
                {loading ? <RefreshCw className="w-5 h-5 animate-spin" /> : 'Authenticate'}
                {!loading && <ArrowRight className="w-5 h-5" />}
              </button>
            </form>
          ) : (
            <form onSubmit={handleMfa} className="space-y-6">
              <div className="text-center space-y-2 mb-6">
                <h2 className="text-xl font-bold">2-Step Verification</h2>
                <p className="text-sm text-aegis-muted">Enter the 6-digit TOTP code from your authenticator device.</p>
              </div>

              {qrUri && username === 'admin' && (
                <div className="bg-aegis-bg border border-aegis-border rounded-2xl p-6 text-center space-y-4 mb-6 relative overflow-hidden">
                   <div className="absolute top-0 right-0 py-1 px-3 bg-red-500/20 text-red-400 text-[10px] font-bold uppercase tracking-widest rounded-bl-lg border-b border-l border-red-500/20">First Setup</div>
                  <h3 className="text-sm font-bold text-white">Initial Admin MFA Setup</h3>
                  <div className="bg-white p-3 rounded-xl inline-block mx-auto">
                    <QRCodeSVG value={qrUri} size={150} level="H" includeMargin={false} />
                  </div>
                  <p className="text-xs text-aegis-muted">Scan with Google Authenticator, Authy, or Duo.</p>
                </div>
              )}

              <div className="space-y-2">
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none">
                    <KeyRound className="h-5 w-5 text-aegis-muted" />
                  </div>
                  <input
                    type="text"
                    required
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
                    className="w-full bg-aegis-bg border border-aegis-border rounded-xl py-4 pl-12 pr-4 text-white text-center text-2xl tracking-[0.5em] focus:outline-none focus:border-blue-500/50 focus:ring-1 focus:ring-blue-500/50 transition-all font-mono"
                    placeholder="000000"
                    autoFocus
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || totpCode.length !== 6}
                className="w-full bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 text-white rounded-xl py-3.5 px-4 font-bold shadow-glow flex items-center justify-center gap-2 transition-all disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {loading ? <RefreshCw className="w-5 h-5 animate-spin" /> : 'Verify Token'}
                {!loading && <ShieldAlert className="w-5 h-5" />}
              </button>
            </form>
          )}
        </div>
        
        <div className="mt-8 text-center text-xs text-aegis-muted">
          <p>Restricted Access Framework • Project Aegis</p>
          <p className="mt-1 opacity-50">Unauthorized access is prohibited and monitored.</p>
        </div>
      </div>
    </div>
  );
}
