export interface DashboardStats {
  total_requests: number;
  current_rps?: number;
  attacks_detected: number;
  safe_requests: number;
  safe_request_rate: number;
  avg_threat_score: number;
  avg_risk_score?: number;
  blocked_count?: number;
  rate_limited_count?: number;
  monitored_count?: number;
  family_counts: Record<string, number>;
  target_status: "ok" | "degraded" | "unreachable" | "disabled" | "unknown";
  target_latency_ms: number;
  target_url: string;
  target_slug?: string;
  waf_mode: string;
  target_waf_mode_override?: string | null;
  active_phase: string;
}

export interface SecurityEventItem {
  event_id: string;
  request_id: string;
  timestamp: string;
  client_ip: string;
  attack_type: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | string;
  action: string;
  risk_score?: number;
  rule_score: number;
  ml_score?: number | null;
  anomaly_score?: number | null;
  behavior_score?: number | null;
  rule_id: string;
  rule_name: string;
  location: string;
  evidence: string;
  request_method?: string | null;
  request_url?: string | null;
  target_slug?: string;
  session_id?: string | null;
  kill_chain_stage?: string | null;
  details?: Record<string, any>;
}

export interface EventsResponse {
  items: SecurityEventItem[];
  total: number;
  page: number;
  limit: number;
}

export interface TimelinePoint {
  time: string;
  bucket?: string;
  total_traffic: number;
  benign_traffic: number;
  attacks: number;
}

export interface AttackDistributionItem {
  name: string;
  key: string;
  count: number;
  percentage: number;
  color: string;
}

export interface SessionEventItem {
  event_id: string;
  request_id: string;
  timestamp: string;
  attack_type: string;
  severity: string;
  action: string;
  risk_score: number;
  kill_chain_stage: string;
}

export interface AttackSessionItem {
  session_id: string;
  client_ip: string;
  start_time: string | null;
  end_time: string | null;
  duration_seconds: number;
  total_events: number;
  max_risk_score: number;
  kill_chain_stages: string[];
  attack_types: string[];
  has_blocked: boolean;
  events: SessionEventItem[];
}

export interface AttackSessionsResponse {
  total: number;
  page: number;
  limit: number;
  items: AttackSessionItem[];
}

export interface UpstreamTargetItem {
  slug: string;
  name: string;
  base_url: string;
  match_host: string | null;
  enabled: boolean;
  is_default: boolean;
  waf_mode_override: string | null;
  schema_validation_enabled: boolean;
  source: "env" | "db";
  proxy_path: string;
  total_requests: number;
  attacks_detected: number;
  status: "ok" | "degraded" | "unreachable" | "disabled";
  latency_ms: number;
}

export interface TargetsListResponse {
  items: UpstreamTargetItem[];
  total: number;
}

export interface ManageTargetPayload {
  action: "create" | "update" | "delete" | "set_default" | "clear_default" | "toggle_enabled";
  slug: string;
  name?: string;
  base_url?: string;
  match_host?: string | null;
  enabled?: boolean;
  is_default?: boolean;
  waf_mode_override?: string | null;
  schema_validation_enabled?: boolean | null;
}
