import {
  AttackDistributionItem,
  AttackSessionsResponse,
  DashboardStats,
  EventsResponse,
  ManageTargetPayload,
  TargetsListResponse,
  TimelinePoint,
} from "@/types/dashboard";

const BFF_BASE = "/api/gateway";

export async function fetchDashboardStats(
  signal?: AbortSignal,
  target?: string
): Promise<DashboardStats> {
  const query = new URLSearchParams();
  if (target && target !== "ALL") query.set("target", target);
  const qs = query.toString();
  const res = await fetch(`${BFF_BASE}/api/dashboard/stats${qs ? `?${qs}` : ""}`, {
    cache: "no-store",
    signal,
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch stats: HTTP ${res.status}`);
  }
  return res.json();
}

export async function fetchDashboardEvents(
  params: {
    page?: number;
    limit?: number;
    severity?: string;
    attack_type?: string;
    q?: string;
    target?: string;
  } = {},
  signal?: AbortSignal
): Promise<EventsResponse> {
  const query = new URLSearchParams();
  if (params.page) query.set("page", params.page.toString());
  if (params.limit) query.set("limit", params.limit.toString());
  if (params.severity && params.severity !== "ALL") query.set("severity", params.severity);
  if (params.attack_type && params.attack_type !== "ALL") query.set("attack_type", params.attack_type);
  if (params.q && params.q.trim()) query.set("q", params.q.trim());
  if (params.target && params.target !== "ALL") query.set("target", params.target);

  const res = await fetch(`${BFF_BASE}/api/dashboard/events?${query.toString()}`, {
    cache: "no-store",
    signal,
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch events: HTTP ${res.status}`);
  }
  return res.json();
}

export async function fetchDashboardTimeline(
  minutes: number = 60,
  signal?: AbortSignal,
  target?: string
): Promise<TimelinePoint[]> {
  const query = new URLSearchParams({ minutes: minutes.toString() });
  if (target && target !== "ALL") query.set("target", target);
  const res = await fetch(`${BFF_BASE}/api/dashboard/timeline?${query.toString()}`, {
    cache: "no-store",
    signal,
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch timeline: HTTP ${res.status}`);
  }
  return res.json();
}

export async function fetchDashboardDistribution(
  signal?: AbortSignal,
  target?: string
): Promise<AttackDistributionItem[]> {
  const query = new URLSearchParams();
  if (target && target !== "ALL") query.set("target", target);
  const qs = query.toString();
  const res = await fetch(`${BFF_BASE}/api/dashboard/distribution${qs ? `?${qs}` : ""}`, {
    cache: "no-store",
    signal,
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch distribution: HTTP ${res.status}`);
  }
  return res.json();
}

export async function resetLogsData(): Promise<{ status: string; message: string }> {
  const res = await fetch(`${BFF_BASE}/api/dashboard/reset-demo`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
  });
  if (!res.ok) {
    throw new Error(`Failed to clear logs: HTTP ${res.status}`);
  }
  return res.json();
}

export async function toggleWafMode(): Promise<{ status: string; waf_mode: string; message: string }> {
  const res = await fetch(`${BFF_BASE}/api/dashboard/toggle-waf-mode`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
  });
  if (!res.ok) {
    throw new Error(`Failed to toggle WAF mode: HTTP ${res.status}`);
  }
  return res.json();
}

export async function fetchAttackSessions(
  params: {
    page?: number;
    limit?: number;
    client_ip?: string;
    stage?: string;
    target?: string;
  } = {},
  signal?: AbortSignal
): Promise<AttackSessionsResponse> {
  const query = new URLSearchParams();
  if (params.page) query.set("page", params.page.toString());
  if (params.limit) query.set("limit", params.limit.toString());
  if (params.client_ip && params.client_ip.trim()) query.set("client_ip", params.client_ip.trim());
  if (params.stage && params.stage !== "ALL") query.set("stage", params.stage);
  if (params.target && params.target !== "ALL") query.set("target", params.target);

  const res = await fetch(`${BFF_BASE}/api/dashboard/sessions?${query.toString()}`, {
    cache: "no-store",
    signal,
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch attack sessions: HTTP ${res.status}`);
  }
  return res.json();
}

export async function fetchDashboardTargets(signal?: AbortSignal): Promise<TargetsListResponse> {
  const res = await fetch(`${BFF_BASE}/api/dashboard/targets`, {
    cache: "no-store",
    signal,
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch targets: HTTP ${res.status}`);
  }
  return res.json();
}

export async function manageDashboardTarget(
  payload: ManageTargetPayload
): Promise<{ status: string; slug: string; proxy_path?: string; message: string }> {
  const res = await fetch(`${BFF_BASE}/api/dashboard/targets`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const detail = data?.detail || data?.error || `HTTP ${res.status}`;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return data;
}
