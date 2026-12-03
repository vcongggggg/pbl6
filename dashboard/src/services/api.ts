import {
  AttackDistributionItem,
  AttackSessionsResponse,
  DashboardStats,
  EventsResponse,
  TimelinePoint,
} from "@/types/dashboard";

const BFF_BASE = "/api/gateway";

export async function fetchDashboardStats(signal?: AbortSignal): Promise<DashboardStats> {
  const res = await fetch(`${BFF_BASE}/api/dashboard/stats`, {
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
  } = {},
  signal?: AbortSignal
): Promise<EventsResponse> {
  const query = new URLSearchParams();
  if (params.page) query.set("page", params.page.toString());
  if (params.limit) query.set("limit", params.limit.toString());
  if (params.severity && params.severity !== "ALL") query.set("severity", params.severity);
  if (params.attack_type && params.attack_type !== "ALL") query.set("attack_type", params.attack_type);
  if (params.q && params.q.trim()) query.set("q", params.q.trim());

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
  signal?: AbortSignal
): Promise<TimelinePoint[]> {
  const res = await fetch(`${BFF_BASE}/api/dashboard/timeline?minutes=${minutes}`, {
    cache: "no-store",
    signal,
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch timeline: HTTP ${res.status}`);
  }
  return res.json();
}

export async function fetchDashboardDistribution(
  signal?: AbortSignal
): Promise<AttackDistributionItem[]> {
  const res = await fetch(`${BFF_BASE}/api/dashboard/distribution`, {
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
  } = {},
  signal?: AbortSignal
): Promise<AttackSessionsResponse> {
  const query = new URLSearchParams();
  if (params.page) query.set("page", params.page.toString());
  if (params.limit) query.set("limit", params.limit.toString());
  if (params.client_ip && params.client_ip.trim()) query.set("client_ip", params.client_ip.trim());
  if (params.stage && params.stage !== "ALL") query.set("stage", params.stage);

  const res = await fetch(`${BFF_BASE}/api/dashboard/sessions?${query.toString()}`, {
    cache: "no-store",
    signal,
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch attack sessions: HTTP ${res.status}`);
  }
  return res.json();
}
