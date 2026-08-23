/**
 * Project Aegis - API Client
 * Handles communication with the Python FastAPI backend.
 */

import Cookies from 'js-cookie';

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000';

async function apiFetch<T>(endpoint: string, options?: RequestInit): Promise<T> {
  try {
    const token = Cookies.get('aegis_token');
    const headers: Record<string, string> = { 
      'Content-Type': 'application/json', 
      ...(options?.headers as Record<string, string>) 
    };

    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    const res = await fetch(`${API_BASE}${endpoint}`, {
      headers,
      cache: 'no-store',
      ...options,
    });

    if (!res.ok) {
      let detail = res.statusText;
      try {
        const payload = await res.json();
        detail = payload.detail || payload.error || detail;
      } catch {
        // keep default status text
      }
      throw new Error(`API Error ${res.status}: ${detail}`);
    }

    return res.json();
  } catch (error) {
    if (error instanceof Error) {
      throw new Error(`Backend unavailable in offline mode or local server not running: ${error.message}`);
    }
    throw error;
  }
}

// Dashboard
export async function getDashboardStats(fileName?: string) {
  const query = new URLSearchParams();
  if (fileName) query.set('file_name', fileName);
  const suffix = query.toString() ? `?${query.toString()}` : '';
  return apiFetch<DashboardStats>(`/api/dashboard/stats${suffix}`);
}

export async function getHealthCheck() {
  return apiFetch<{ status: string; total_events: number; database_size?: string }>('/api/dashboard/health');
}

// Ingestion
export async function uploadLogFile(file: File, format: string = 'auto') {
  try {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('log_format', format);

    const token = Cookies.get('aegis_token');
    const headers: Record<string, string> = {};
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    const res = await fetch(`${API_BASE}/api/ingest/upload`, {
      method: 'POST',
      body: formData,
      headers,
      cache: 'no-store',
    });

    if (!res.ok) {
      let detail = res.statusText;
      try {
        const payload = await res.json();
        detail = payload.detail || payload.error || detail;
      } catch {
        // keep default status text
      }
      throw new Error(`Upload failed: ${detail}`);
    }

    return res.json();
  } catch (error) {
    if (error instanceof Error) {
      throw new Error(`Upload failed in offline mode or local backend not reachable: ${error.message}`);
    }
    throw new Error('Upload failed in offline mode or local backend not reachable.');
  }
}

export async function getIngestionHistory(limit: number = 25) {
  return apiFetch<{ ingestions: IngestionRecord[] }>(`/api/ingest/history?limit=${limit}`);
}

export async function getIngestionSummary() {
  return apiFetch<IngestionSummary>('/api/ingest/summary');
}

// Search
export async function searchEvents(params: SearchParams) {
  return apiFetch<SearchResponse>('/api/search/', {
    method: 'POST',
    body: JSON.stringify(params),
  });
}

export async function quickSearch(query: string, limit: number = 50) {
  return apiFetch<{ results: LogEvent[]; count: number; query_time_ms: number }>(
    `/api/search/quick?q=${encodeURIComponent(query)}&limit=${limit}`
  );
}

export async function getEventClasses() {
  return apiFetch<{ classes: { event_class: string; count: number }[] }>(
    '/api/search/event-classes'
  );
}

export async function getEventTimeline(interval: string = 'hour') {
  return apiFetch<{ timeline: TimelineEntry[] }>(
    `/api/search/timeline?interval=${interval}`
  );
}

// Threat Analysis
export async function analyzeEvents(params?: {
  limit?: number;
  offset?: number;
  log_source_file?: string;
}) {
  const query = new URLSearchParams();
  if (params?.limit) query.set('limit', String(params.limit));
  if (params?.offset) query.set('offset', String(params.offset));
  if (params?.log_source_file) query.set('log_source_file', params.log_source_file);
  return apiFetch<AnalyzeResponse>(`/api/search/analyze?${query.toString()}`);
}

export async function getSourceFiles() {
  return apiFetch<{ files: { log_source_file: string; event_count: number }[] }>(
    '/api/search/source-files'
  );
}

// Alerts
export async function runDetection() {
  return apiFetch<DetectionResult>('/api/alerts/run-detection', { method: 'POST' });
}

export async function getAlerts(params?: AlertParams) {
  const query = new URLSearchParams();
  if (params?.severity) query.set('severity', params.severity);
  if (params?.status) query.set('status', params.status);
  if (params?.source) query.set('source', params.source);
  if (params?.limit) query.set('limit', String(params.limit));
  return apiFetch<{ total: number; alerts: Alert[] }>(`/api/alerts/?${query.toString()}`);
}

export async function getAlertSummary() {
  return apiFetch<AlertSummary>('/api/alerts/summary');
}

export async function updateAlertStatus(alertId: string, status: string, notes: string = '') {
  return apiFetch<{ alert_id: string; status: string }>(
    `/api/alerts/${alertId}/status?status=${status}&notes=${encodeURIComponent(notes)}`,
    { method: 'PUT' }
  );
}

// Integrity
export async function getMerkleTree() {
  return apiFetch<MerkleInfo>('/api/integrity/merkle');
}

export async function getChainOfCustody() {
  return apiFetch<ChainOfCustody>('/api/integrity/chain-of-custody');
}

export async function verifyIntegrity() {
  return apiFetch<IntegrityVerification>('/api/integrity/verify', { method: 'POST' });
}

// Types
export interface DashboardStats {
  total_events: number;
  total_alerts: number;
  critical_alerts: number;
  high_alerts: number;
  medium_alerts: number;
  low_alerts: number;
  top_event_classes: { event_class: string; count: number }[];
  top_source_ips: { src_ip: string; count: number }[];
  top_users: { user_name: string; count: number }[];
  events_timeline: { hour: string; count: number }[];
  alerts_by_mitre: { mitre_tactic: string; count: number }[];
  risk_score_distribution: { risk_bucket: string; count: number }[];
  ingestion_history: IngestionRecord[];
  selected_log_file?: string | null;
  available_log_files: string[];
}

export interface IngestionRecord {
  file_name: string;
  event_count: number;
  events_per_sec: number;
  duration_sec: number;
  start_time: string;
}

export interface IngestionSummary {
  total_ingestions: number;
  total_events: number;
  total_bytes: number;
  avg_eps: number;
  latest_file_name?: string | null;
  latest_start_time?: string | null;
  latest_end_time?: string | null;
  latest_status?: string | null;
  latest_merkle_root?: string | null;
}

export interface LogEvent {
  event_id: string;
  event_time: string;
  event_class: string;
  severity: number;
  source_type?: string;
  user_name?: string;
  src_ip?: string;
  dst_ip?: string;
  src_hostname?: string;
  process_name?: string;
  process_cmd?: string;
  raw_log?: string;
  file_name?: string;
  file_path?: string;
  auth_result?: string;
  bytes_out?: number;
  threat_score?: number;
  threat_level?: string;
  threat_indicators?: string[];
  mitre_tags?: string[];
  [key: string]: unknown;
}

export interface SearchParams {
  query?: string;
  event_class?: string;
  severity_min?: number;
  time_start?: string;
  time_end?: string;
  user_name?: string;
  src_ip?: string;
  limit?: number;
  offset?: number;
}

export interface SearchResponse {
  total_count: number;
  events: LogEvent[];
  query_time_ms: number;
}

export interface AnalyzeResponse {
  total_count: number;
  events: LogEvent[];
  summary: {
    clean: number;
    suspicious: number;
    malicious: number;
    total: number;
  };
  query_time_ms: number;
}

export interface Alert {
  alert_id: string;
  alert_time: string;
  rule_name: string;
  rule_source: string;
  severity: string;
  description: string;
  mitre_tactic?: string;
  mitre_technique?: string;
  risk_score: number;
  status: string;
  analyst_notes?: string;
}

export interface AlertParams {
  severity?: string;
  status?: string;
  source?: string;
  limit?: number;
}

export interface AlertSummary {
  by_severity: { severity: string; count: number }[];
  by_source: { rule_source: string; count: number }[];
  by_mitre: { mitre_tactic: string; mitre_technique: string; count: number }[];
}

export interface DetectionResult {
  total_alerts: number;
  results: {
    sigma: { alerts: Alert[]; stats: Record<string, unknown> };
    anomaly: { alerts: Alert[]; stats: Record<string, unknown> };
    sequence: { alerts: Alert[]; stats: Record<string, unknown> };
  };
}

export interface TimelineEntry {
  time_bucket: string;
  event_class: string;
  count: number;
}

export interface MerkleInfo {
  total_leaves: number;
  tree_depth: number;
  root_hash: string | null;
  hash_algorithm: string;
}

export interface ChainOfCustody {
  session_id: string;
  timeline: CustodyAction[];
  verification: IntegrityVerification;
}

export interface CustodyAction {
  entry_id: string;
  timestamp: string;
  action_type: string;
  description: string;
}

export interface IntegrityVerification {
  session_id: string;
  session_start: string;
  total_actions: number;
  chain_valid: boolean;
  errors: string[];
  merkle_root: string | null;
}
