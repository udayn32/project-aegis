'use client';

import Link from 'next/link';
import { ArrowRight, ShieldCheck, Zap, Database, Lock, Fingerprint, Activity } from 'lucide-react';

export default function HomePage() {
  return (
    <div className="space-y-12 pb-12">
      {/* Hero Section */}
      <section className="relative overflow-hidden rounded-3xl bg-gradient-to-br from-aegis-bg via-aegis-panel to-blue-900/20 border border-aegis-border p-8 md:p-12 lg:p-16 text-center">
        <div className="absolute top-0 left-1/2 -translate-x-1/2 w-full h-full max-w-4xl opacity-30 pointer-events-none">
          <div className="absolute inset-0 bg-[radial-gradient(circle_at_center,rgba(59,130,246,0.15),transparent_50%)]" />
        </div>
        
        <div className="relative z-10 max-w-3xl mx-auto space-y-6">
          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-blue-500/10 border border-blue-500/20 text-blue-400 text-xs font-bold uppercase tracking-widest mb-4">
            <ShieldCheck className="w-4 h-4" />
            NTRO SIH-25235
          </div>
          
          <h1 className="text-4xl md:text-5xl lg:text-6xl font-extrabold text-transparent bg-clip-text bg-gradient-to-r from-white via-blue-100 to-blue-400 tracking-tight leading-tight">
            Portable Log Analysis for Air-Gapped Networks
          </h1>
          
          <p className="text-lg md:text-xl text-aegis-muted leading-relaxed max-w-2xl mx-auto">
            Project Aegis brings advanced threat detection, behavior analysis, and forensic integrity to isolated environments without internet dependency.
          </p>
          
          <div className="flex flex-wrap justify-center gap-4 pt-4">
            <Link 
              href="/dashboard" 
              className="inline-flex items-center gap-2 px-6 py-3 bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white rounded-xl font-semibold shadow-glow-lg transition-all hover:scale-105"
            >
              <Activity className="w-5 h-5" />
              Open Dashboard
            </Link>
            <Link 
              href="/ingest" 
              className="inline-flex items-center gap-2 px-6 py-3 bg-aegis-panel hover:bg-aegis-elevated text-white border border-aegis-border hover:border-aegis-accent/50 rounded-xl font-semibold transition-all"
            >
              <Database className="w-5 h-5" />
              Ingest Logs
            </Link>
          </div>
        </div>
      </section>

      {/* Architecture & Workflow */}
      <section className="space-y-8">
        <div className="text-center max-w-2xl mx-auto mb-8">
          <h2 className="text-2xl font-bold mb-3">System Architecture</h2>
          <p className="text-aegis-muted">A robust, offline-first stack powered by DuckDB, FastAPI, and Next.js, ensuring maximum performance and security.</p>
        </div>
        
        <div className="grid grid-cols-1 md:grid-cols-3 gap-8 items-start max-w-6xl mx-auto px-4">
          <FeatureItem 
            icon={<Database className="text-blue-400" />}
            title="Embedded OLAP Engine"
            desc="Powered by DuckDB for lightning-fast columnar queries on millions of log events directly on the investigator's machine."
          />
          <FeatureItem 
            icon={<Zap className="text-amber-400" />}
            title="Multi-Engine Detection"
            desc="Combines Sigma rules, statistical anomaly detection, and N-Gram sequence analysis for comprehensive threat hunting."
          />
          <FeatureItem 
            icon={<Fingerprint className="text-emerald-400" />}
            title="Forensic Integrity"
            desc="Uses Merkle trees and cryptographic hashing to ensure chain of custody and tamper-evident log processing."
          />
        </div>
      </section>

      {/* Regulatory Compliance */}
      <section className="space-y-6">
        <div className="text-center max-w-2xl mx-auto">
          <h2 className="text-2xl font-bold mb-3">Regulatory Compliance</h2>
          <p className="text-aegis-muted">Built-in detection and safeguards for major compliance frameworks</p>
        </div>

        {/* HIPAA */}
        <div className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-purple-900/20 via-aegis-panel to-aegis-bg border border-purple-500/20 p-6">
          <div className="absolute top-0 right-0 w-48 h-48 bg-purple-500/5 rounded-full blur-3xl pointer-events-none" />
          <div className="relative z-10">
            <div className="flex items-center gap-3 mb-4">
              <span className="text-2xl">🏥</span>
              <div>
                <h3 className="text-lg font-bold text-purple-300">HIPAA Compliance</h3>
                <p className="text-xs text-aegis-muted">Health Insurance Portability and Accountability Act</p>
              </div>
            </div>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <ComplianceCard title="PHI Detection" desc="EHR, HL7, FHIR, and DICOM access patterns" color="purple" />
              <ComplianceCard title="Auto-Redaction" desc="SSN, MRN, DOB, ICD-10 codes masked" color="purple" />
              <ComplianceCard title="§164.312 Audit" desc="Immutable chain-of-custody logging" color="purple" />
              <ComplianceCard title="Access Monitoring" desc="Off-hours PHI access and bulk exports" color="purple" />
            </div>
          </div>
        </div>

        {/* ISO 27001 */}
        <div className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-blue-900/20 via-aegis-panel to-aegis-bg border border-blue-500/20 p-6">
          <div className="absolute top-0 right-0 w-48 h-48 bg-blue-500/5 rounded-full blur-3xl pointer-events-none" />
          <div className="relative z-10">
            <div className="flex items-center gap-3 mb-4">
              <span className="text-2xl">🔐</span>
              <div>
                <h3 className="text-lg font-bold text-blue-300">ISO 27001 Compliance</h3>
                <p className="text-xs text-aegis-muted">Information Security Management System (ISMS)</p>
              </div>
            </div>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <ComplianceCard title="A.9 Access Control" desc="Permission denied and unauthorized access" color="blue" />
              <ComplianceCard title="A.12.4 Monitoring" desc="Failed authentication tracking" color="blue" />
              <ComplianceCard title="A.12.2 Malware" desc="Trojan, ransomware, rootkit detection" color="blue" />
              <ComplianceCard title="A.8 Asset Mgmt" desc="USB and removable media monitoring" color="blue" />
            </div>
          </div>
        </div>

        {/* GDPR */}
        <div className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-emerald-900/20 via-aegis-panel to-aegis-bg border border-emerald-500/20 p-6">
          <div className="absolute top-0 right-0 w-48 h-48 bg-emerald-500/5 rounded-full blur-3xl pointer-events-none" />
          <div className="relative z-10">
            <div className="flex items-center gap-3 mb-4">
              <span className="text-2xl">🇪🇺</span>
              <div>
                <h3 className="text-lg font-bold text-emerald-300">GDPR Compliance</h3>
                <p className="text-xs text-aegis-muted">General Data Protection Regulation (EU)</p>
              </div>
            </div>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <ComplianceCard title="Art.32 Security" desc="Personal data access monitoring" color="emerald" />
              <ComplianceCard title="Art.17 Erasure" desc="Right-to-be-forgotten operations" color="emerald" />
              <ComplianceCard title="Art.33 Breach" desc="Bulk PII transfer detection" color="emerald" />
              <ComplianceCard title="Art.44 Transfer" desc="Cross-border data flow monitoring" color="emerald" />
            </div>
          </div>
        </div>
      </section>

      {/* Quick Links */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-6">
        <FeatureCard 
          href="/logs"
          title="Log Analyzer"
          desc="Explore individual log events with automated threat scoring and MITRE ATT&CK mapping."
          icon="🔍"
          color="from-blue-500/20 to-cyan-500/5"
          hoverColor="hover:border-blue-500/50"
        />
        <FeatureCard 
          href="/alerts"
          title="Threat Alerts"
          desc="Review correlated security incidents generated by the parallel detection engines."
          icon="🚨"
          color="from-red-500/20 to-orange-500/5"
          hoverColor="hover:border-red-500/50"
        />
        <FeatureCard 
          href="/integrity"
          title="Chain of Custody"
          desc="Verify the cryptographic integrity of ingested logs and review the audit trail."
          icon="🔐"
          color="from-emerald-500/20 to-teal-500/5"
          hoverColor="hover:border-emerald-500/50"
        />
      </section>
    </div>
  );
}

function FeatureItem({ icon, title, desc }: { icon: React.ReactNode, title: string, desc: string }) {
  return (
    <div className="flex gap-4">
      <div className="shrink-0 p-3 bg-aegis-bg rounded-xl border border-aegis-border h-fit">
        {icon}
      </div>
      <div>
        <h3 className="text-lg font-bold text-white mb-1.5">{title}</h3>
        <p className="text-sm text-aegis-muted leading-relaxed">{desc}</p>
      </div>
    </div>
  );
}

function FeatureCard({ href, title, desc, icon, color, hoverColor }: { href: string, title: string, desc: string, icon: string, color: string, hoverColor: string }) {
  return (
    <Link 
      href={href}
      className={`group flex flex-col p-6 bg-gradient-to-br ${color} border border-aegis-border rounded-2xl transition-all duration-300 ${hoverColor} hover:shadow-lg`}
    >
      <div className="text-3xl mb-4 group-hover:scale-110 transition-transform origin-left">{icon}</div>
      <h3 className="text-lg font-bold text-white mb-2 flex items-center justify-between">
        {title}
        <ArrowRight className="w-4 h-4 text-aegis-muted group-hover:text-white transition-colors group-hover:translate-x-1" />
      </h3>
      <p className="text-sm text-aegis-muted leading-relaxed">{desc}</p>
    </Link>
  );
}
function ComplianceCard({ title, desc, color }: { title: string, desc: string, color: string }) {
  return (
    <div className={`bg-aegis-bg/60 border border-${color}-500/10 rounded-xl p-3.5 hover:border-${color}-500/30 transition-colors`}>
      <h4 className="text-xs font-bold text-white mb-1">{title}</h4>
      <p className="text-[10px] text-aegis-muted leading-relaxed">{desc}</p>
    </div>
  );
}
