/**
 * Project Aegis - API Client
 * Handles communication with the Python FastAPI backend.
 */

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000';

async function apiFetch<T>(endpoint: string, options?: RequestInit): Promise<T> {
  const url = `${API_BASE}${endpoint}`;
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    ...options,
  });
  if (!res.ok) {
    throw new Error(`API Error ${res.status}: ${res.statusText}`);
  }
  return res.json();
}

// ─── Dashboard ──────────────────────────────────────────────────
export async function getDashboardStats() {
  return apiFetch<DashboardStats>('/api/dashboard/stats');
}

export async function getHealthCheck() {
  return apiFetch<{ status: string; total_events: number }>('/api/dashboard/health');
}

// ─── Ingestion ──────────────────────────────────────────────────
export async function uploadLogFile(file: File, format: string = 'auto') {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('log_format', format);

  const res = await fetch(`${API_BASE}/api/ingest/upload`, {
    method: 'POST',
    body: formData,
  });
  if (!res.ok) throw new Error(`Upload failed: ${res.statusText}`);
  return res.json();
}

export async function getIngestionHistory() {
  return apiFetch<{ ingestions: IngestionRecord[] }>('/api/ingest/history');
}

// ─── Search ─────────────────────────────────────────────────────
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

// ─── Alerts ─────────────────────────────────────────────────────
export async function runDetection() {
  return apiFetch<DetectionResult>('/api/alerts/run-detection', { method: 'POST' });
}

export async function getAlerts(params?: AlertParams) {
  const query = new URLSearchParams();
  if (params?.severity) query.set('severity', params.severity);
  if (params?.status) query.set('status', params.status);
  if (params?.source) query.set('source', params.source);
  if (params?.limit) query.set('limit', String(params.limit));
  return apiFetch<{ total: number; alerts: Alert[] }>(`/api/alerts/?${query}`);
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

// ─── Integrity ──────────────────────────────────────────────────
export async function getMerkleTree() {
  return apiFetch<MerkleInfo>('/api/integrity/merkle');
}

export async function getChainOfCustody() {
  return apiFetch<ChainOfCustody>('/api/integrity/chain-of-custody');
}

export async function verifyIntegrity() {
  return apiFetch<IntegrityVerification>('/api/integrity/verify', { method: 'POST' });
}

// ─── Types ──────────────────────────────────────────────────────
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
}

export interface IngestionRecord {
  file_name: string;
  event_count: number;
  events_per_sec: number;
  duration_sec: number;
  start_time: string;
}

export interface LogEvent {
  event_id: string;
  event_time: string;
  event_class: string;
  severity: number;
  user_name?: string;
  src_ip?: string;
  process_name?: string;
  process_cmd?: string;
  raw_log?: string;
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
