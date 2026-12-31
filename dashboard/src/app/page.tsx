"use client";

import React, { useState, useEffect, useCallback, useRef } from "react";
import { Header } from "@/components/Header";
import { TargetsModal } from "@/components/TargetsModal";
import { ThreatTimelineChart } from "@/components/ThreatTimelineChart";
import { AttackDistributionChart } from "@/components/AttackDistributionChart";
import { LiveEventsTable, PayloadEvidenceDrawer } from "@/components/events";
import {
  fetchDashboardStats,
  fetchDashboardEvents,
  fetchDashboardTimeline,
  fetchDashboardDistribution,
  fetchDashboardTargets,
  manageDashboardTarget,
  resetLogsData,
  toggleWafMode,
  fetchAttackSessions,
} from "@/services/api";
import {
  AttackDistributionItem,
  DashboardStats,
  ManageTargetPayload,
  SecurityEventItem,
  TimelinePoint,
  AttackSessionItem,
  UpstreamTargetItem,
} from "@/types/dashboard";
import {
  CheckCircle2,
  AlertCircle,
  Info,
  X,
  Shield,
  Layers,
  ArrowUpDown,
  AlertTriangle,
  ShieldCheck,
  ShieldAlert,
  ChevronDown,
  ChevronUp,
  Search,
} from "lucide-react";

const KILL_CHAIN_STAGES = [
  "ALL",
  "RECONNAISSANCE",
  "EXPLOITATION",
  "EVASION",
  "PRIVILEGE_ABUSE",
  "EXFILTRATION",
];

export default function SOCDashboard() {
  const [activeView, setActiveView] = useState<"live" | "sessions">("live");

  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [targets, setTargets] = useState<UpstreamTargetItem[]>([]);
  const [selectedTarget, setSelectedTarget] = useState<string>("ALL");
  const [isTargetsModalOpen, setIsTargetsModalOpen] = useState<boolean>(false);
  const [isManagingTarget, setIsManagingTarget] = useState<boolean>(false);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [totalEvents, setTotalEvents] = useState<number>(0);
  const [timeline, setTimeline] = useState<TimelinePoint[]>([]);
  const [distribution, setDistribution] = useState<AttackDistributionItem[]>([]);
  const [sessions, setSessions] = useState<AttackSessionItem[]>([]);
  const [sessionsTotal, setSessionsTotal] = useState<number>(0);
  const [sessionsPage, setSessionsPage] = useState<number>(1);
  const sessionsLimit = 20;
  const [sessionsStage, setSessionsStage] = useState<string>("ALL");
  const [sessionsIp, setSessionsIp] = useState<string>("");
  const [expandedSessionId, setExpandedSessionId] = useState<string | null>(null);

  const [page, setPage] = useState<number>(1);
  const limit = 12;
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [attackTypeFilter, setAttackTypeFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedEvent, setSelectedEvent] = useState<SecurityEventItem | null>(null);

  const [pollingInterval, setPollingInterval] = useState<number>(3);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [isResetting, setIsResetting] = useState<boolean>(false);
  const [isTogglingWaf, setIsTogglingWaf] = useState<boolean>(false);
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const fetchAbortRef = useRef<AbortController | null>(null);

  const [debouncedQuery, setDebouncedQuery] = useState<string>("");
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedQuery(searchQuery), 300);
    return () => clearTimeout(timer);
  }, [searchQuery]);

  const [debouncedSessionsIp, setDebouncedSessionsIp] = useState<string>("");
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSessionsIp(sessionsIp), 300);
    return () => clearTimeout(timer);
  }, [sessionsIp]);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
      if (fetchAbortRef.current) fetchAbortRef.current.abort();
    };
  }, []);

  const showToast = (message: string, type: "success" | "error" | "info" = "info") => {
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    setToast({ message, type });
    toastTimerRef.current = setTimeout(() => setToast(null), 4000);
  };

  const refreshTargets = useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await fetchDashboardTargets(signal);
      if (!signal?.aborted && Array.isArray(res.items)) {
        setTargets(res.items);
      }
    } catch {
      // Keep last known target list on transient refresh failure
    }
  }, []);

  const loadData = useCallback(
    async (showSpinner: boolean = false) => {
      if (fetchAbortRef.current) {
        fetchAbortRef.current.abort();
      }
      const controller = new AbortController();
      fetchAbortRef.current = controller;
      const { signal } = controller;

      if (showSpinner) setIsRefreshing(true);
      try {
        if (activeView === "sessions") {
          const [statsRes, sessionsRes] = await Promise.allSettled([
            fetchDashboardStats(signal, selectedTarget),
            fetchAttackSessions(
              {
                page: sessionsPage,
                limit: sessionsLimit,
                stage: sessionsStage !== "ALL" ? sessionsStage : undefined,
                client_ip: debouncedSessionsIp.trim() || undefined,
                target: selectedTarget,
              },
              signal
            ),
          ]);
          if (signal.aborted) return;

          const failures: string[] = [];
          if (statsRes.status === "fulfilled") {
            setStats(statsRes.value);
          } else {
            failures.push(statsRes.reason?.message || "stats error");
          }
          if (sessionsRes.status === "fulfilled") {
            if (Array.isArray(sessionsRes.value.items)) setSessions(sessionsRes.value.items);
            setSessionsTotal(Number(sessionsRes.value.total ?? sessionsRes.value.items?.length ?? 0));
          } else {
            failures.push(sessionsRes.reason?.message || "sessions error");
          }
          setFetchError(failures.length > 0 ? failures[0] : null);
        } else {
          const [statsRes, eventsRes, timelineRes, distRes] = await Promise.allSettled([
            fetchDashboardStats(signal, selectedTarget),
            fetchDashboardEvents(
              {
                page,
                limit,
                severity: severityFilter,
                attack_type: attackTypeFilter,
                q: debouncedQuery,
                target: selectedTarget,
              },
              signal
            ),
            fetchDashboardTimeline(60, signal, selectedTarget),
            fetchDashboardDistribution(signal, selectedTarget),
          ]);
          if (signal.aborted) return;

          const failures: string[] = [];
          if (statsRes.status === "fulfilled") {
            setStats(statsRes.value);
          } else {
            failures.push(statsRes.reason?.message || "stats error");
          }
          if (eventsRes.status === "fulfilled") {
            setEvents(eventsRes.value.items);
            setTotalEvents(eventsRes.value.total);
          } else {
            failures.push(eventsRes.reason?.message || "events error");
          }
          if (timelineRes.status === "fulfilled") {
            setTimeline(timelineRes.value);
          } else {
            failures.push(timelineRes.reason?.message || "timeline error");
          }
          if (distRes.status === "fulfilled") {
            setDistribution(distRes.value);
          } else {
            failures.push(distRes.reason?.message || "distribution error");
          }
          setFetchError(failures.length > 0 ? failures[0] : null);
        }
      } catch (err: any) {
        if (!signal.aborted && err?.name !== "AbortError") {
          setFetchError(err?.message || "Unable to reach Gateway backend");
          console.error("Dashboard load error:", err);
        }
      } finally {
        // Wave 7 #12: chỉ controller hiện tại mới được tắt spinner — nếu
        // không, một fetch cũ (đã bị abort/superseded) tắt spinner của
        // fetch mới, nút Refresh kẹt disabled (deadlock).
        if (fetchAbortRef.current === controller) {
          fetchAbortRef.current = null;
          setIsRefreshing(false);
        }
      }
    },
    [activeView, page, limit, severityFilter, attackTypeFilter, debouncedQuery, sessionsPage, sessionsLimit, sessionsStage, debouncedSessionsIp, selectedTarget]
  );

  useEffect(() => {
    loadData(false);
  }, [loadData]);

  useEffect(() => {
    const controller = new AbortController();
    void refreshTargets(controller.signal);
    return () => controller.abort();
  }, [refreshTargets, isTargetsModalOpen]);

  // S-04: clamp page theo tổng số trang hiện tại (sau Clear Logs total có
  // thể tụt khiến page đang đứng vượt quá số trang còn lại).
  const totalPages = Math.max(1, Math.ceil(totalEvents / limit));
  useEffect(() => {
    if (page > totalPages) {
      setPage(totalPages);
    }
  }, [page, totalPages]);

  const sessionsTotalPages = Math.max(1, Math.ceil(sessionsTotal / sessionsLimit));
  useEffect(() => {
    if (sessionsPage > sessionsTotalPages) {
      setSessionsPage(sessionsTotalPages);
    }
  }, [sessionsPage, sessionsTotalPages]);

  const isDrawerOpenRef = useRef(false);
  isDrawerOpenRef.current = selectedEvent !== null || isTargetsModalOpen;

  useEffect(() => {
    if (pollingInterval <= 0) return;
    const interval = setInterval(() => {
      // S-04: bỏ qua tick polling khi đang có fetch chạy (tránh chồng
      // request 3s/lần lên fetch chưa xong).
      if (!document.hidden && !isDrawerOpenRef.current && fetchAbortRef.current === null) {
        loadData(false);
      }
    }, pollingInterval * 1000);
    return () => clearInterval(interval);
  }, [pollingInterval, loadData]);

  const handleResetLogs = async () => {
    if (!window.confirm("Bạn có chắc chắn muốn xóa toàn bộ log sự kiện WAF trong cơ sở dữ liệu?")) {
      return;
    }
    setIsResetting(true);
    try {
      await resetLogsData();
      showToast("Đã xóa toàn bộ log sự kiện trong cơ sở dữ liệu.", "info");
      setSelectedEvent(null);
      setSessions([]);
      void refreshTargets();
      // S-04: sau khi xóa hết log, về trang 1 (chỉ loadData ngay nếu đang ở trang 1; nếu page > 1, setPage(1) sẽ tự kích useEffect).
      if (page === 1) {
        await loadData(true);
      } else {
        setPage(1);
      }
    } catch (err: any) {
      showToast(`Clear logs failed: ${err.message}`, "error");
    } finally {
      setIsResetting(false);
    }
  };

  const handleManageTarget = async (payload: ManageTargetPayload): Promise<boolean> => {
    setIsManagingTarget(true);
    try {
      const res = await manageDashboardTarget(payload);
      showToast(res.message, "success");
      const deletedSelected = payload.action === "delete" && selectedTarget === payload.slug;
      if (deletedSelected) {
        setSelectedTarget("ALL");
        setPage(1);
        await refreshTargets();
      } else {
        await Promise.all([loadData(false), refreshTargets()]);
      }
      return true;
    } catch (err: any) {
      showToast(`Target update failed: ${err.message}`, "error");
      return false;
    } finally {
      setIsManagingTarget(false);
    }
  };

  const handleToggleWafMode = async () => {
    setIsTogglingWaf(true);
    try {
      const res = await toggleWafMode();
      showToast(res.message, "success");
      await loadData(false);
    } catch (err: any) {
      showToast(`Không thể chuyển chế độ WAF: ${err.message}`, "error");
    } finally {
      setIsTogglingWaf(false);
    }
  };

  const totalRequests = stats?.total_requests ?? 0;
  const attacksDetected = stats?.attacks_detected ?? 0;
  const riskScore = stats?.avg_risk_score ?? stats?.avg_threat_score ?? 0;
  const blockedCount = stats?.blocked_count ?? 0;
  const rateLimitedCount = stats?.rate_limited_count ?? 0;
  const safeRate = stats?.safe_request_rate ?? 100;
  const rps = stats?.current_rps ?? 0;
  const gatewayOnline = stats !== null && fetchError === null;

  return (
    <div className="h-screen w-screen flex flex-col overflow-hidden bg-[#07090e] text-slate-100 font-sans selection:bg-purple-500 selection:text-white">
      {toast && (
        <div className="fixed bottom-6 right-6 z-50 flex items-center gap-2.5 px-4 py-3 rounded-xl border shadow-2xl backdrop-blur-xl bg-slate-900/95 border-slate-700 text-xs font-mono">
          {toast.type === "success" && <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />}
          {toast.type === "error" && <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />}
          {toast.type === "info" && <Info className="w-4 h-4 text-cyan-400 shrink-0" />}
          <span className="text-slate-200">{toast.message}</span>
          <button onClick={() => setToast(null)} className="ml-2 text-slate-500 hover:text-white transition">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      <Header
        stats={stats}
        targets={targets}
        selectedTarget={selectedTarget}
        onSelectTarget={(slug) => {
          setSelectedTarget(slug);
          setPage(1);
        }}
        onOpenTargetsModal={() => setIsTargetsModalOpen(true)}
        pollingInterval={pollingInterval}
        setPollingInterval={setPollingInterval}
        onRefresh={() => {
          void loadData(true);
          void refreshTargets();
        }}
        onResetLogs={handleResetLogs}
        onToggleWafMode={handleToggleWafMode}
        isRefreshing={isRefreshing}
        isResetting={isResetting}
        isTogglingWaf={isTogglingWaf}
      />

      <TargetsModal
        isOpen={isTargetsModalOpen}
        onClose={() => setIsTargetsModalOpen(false)}
        targets={targets}
        onManageTarget={handleManageTarget}
        isSubmitting={isManagingTarget}
      />

      {/* Slim KPI Strip & 2-View Switcher */}
      {fetchError && (
        <div
          role="alert"
          className="px-4 py-1.5 bg-amber-950/90 border-b border-amber-700/70 text-amber-200 text-xs font-mono flex items-center justify-between gap-2 shrink-0"
        >
          <span className="truncate">
            Mất kết nối telemetry tạm thời ({fetchError}) — đang giữ nguyên dữ liệu gần nhất.
          </span>
          <button
            type="button"
            onClick={() => loadData(true)}
            className="px-2 py-0.5 rounded bg-amber-800/70 hover:bg-amber-700 text-white text-[11px] shrink-0 cursor-pointer"
          >
            Thử lại
          </button>
        </div>
      )}
      <div className="h-12 shrink-0 bg-slate-900/70 border-b border-slate-800/80 px-4 flex items-center justify-between gap-3 text-xs font-mono whitespace-nowrap overflow-x-auto">
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-950/70 border border-slate-800">
            <ArrowUpDown className="w-3.5 h-3.5 text-cyan-400" />
            <span className="text-slate-400">Traffic:</span>
            <span className="text-white font-bold">{totalRequests.toLocaleString()}</span>
            <span className="text-[10px] text-cyan-400">({rps.toFixed(1)} rps)</span>
          </div>

          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-950/70 border border-rose-900/40">
            <AlertTriangle className="w-3.5 h-3.5 text-rose-400" />
            <span className="text-slate-400">Attacks:</span>
            <span className="text-rose-300 font-bold">{attacksDetected.toLocaleString()}</span>
            <span className="text-[10px] text-rose-400 font-semibold">(403: {blockedCount})</span>
          </div>

          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-950/70 border border-amber-900/40">
            <span className="w-2 h-2 rounded-full bg-amber-400" />
            <span className="text-slate-400">429 Limited:</span>
            <span className="text-amber-300 font-bold">{rateLimitedCount}</span>
          </div>

          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-950/70 border border-emerald-900/40">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            <span className="text-slate-400">Safe:</span>
            <span className="text-emerald-400 font-bold">{safeRate.toFixed(1)}%</span>
          </div>

          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-950/70 border border-purple-900/40">
            <ShieldAlert className="w-3.5 h-3.5 text-purple-400" />
            <span className="text-slate-400">Risk:</span>
            <span className={`font-bold ${riskScore > 50 ? "text-amber-400" : "text-emerald-400"}`}>
              {riskScore.toFixed(1)}/100
            </span>
          </div>
        </div>

        <div className="flex items-center bg-slate-950/90 p-0.5 rounded-lg border border-slate-800">
          <button
            onClick={() => setActiveView("live")}
            className={`flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-semibold transition cursor-pointer ${
              activeView === "live"
                ? "bg-purple-950/90 text-purple-200 border border-purple-500/50 shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <Shield className="w-3.5 h-3.5 text-purple-400" />
            <span>Live SOC</span>
          </button>

          <button
            onClick={() => setActiveView("sessions")}
            className={`flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-semibold transition cursor-pointer ${
              activeView === "sessions"
                ? "bg-purple-950/90 text-purple-200 border border-purple-500/50 shadow-sm"
                : "text-slate-400 hover:text-white"
            }`}
          >
            <Layers className="w-3.5 h-3.5 text-rose-400" />
            <span>Kill Chain Sessions</span>
          </button>
        </div>
      </div>

      {/* Main Content */}
      <main className="flex-1 min-h-0 p-3 overflow-y-auto lg:overflow-hidden">
        {activeView === "live" && (
          <div className="h-full grid grid-cols-12 gap-3 min-h-0">
            <div className="col-span-12 lg:col-span-8 lg:h-full min-h-0 flex flex-col">
              <LiveEventsTable
                events={events}
                totalEvents={totalEvents}
                page={page}
                limit={limit}
                setPage={setPage}
                severityFilter={severityFilter}
                setSeverityFilter={setSeverityFilter}
                attackTypeFilter={attackTypeFilter}
                setAttackTypeFilter={setAttackTypeFilter}
                searchQuery={searchQuery}
                setSearchQuery={setSearchQuery}
                onSelectEvent={(ev) => setSelectedEvent(ev)}
                selectedEventId={selectedEvent?.event_id ?? null}
                className="h-full min-h-0"
              />
            </div>

            <div className="col-span-12 lg:col-span-4 lg:h-full min-h-0 flex flex-col gap-3 overflow-hidden">
              <div className="flex-1 min-h-0 bg-slate-900/70 border border-slate-800/80 rounded-xl p-3 shadow flex flex-col overflow-hidden">
                <ThreatTimelineChart data={timeline} />
              </div>

              <div className="flex-1 min-h-0 bg-slate-900/70 border border-slate-800/80 rounded-xl p-3 shadow flex flex-col overflow-hidden">
                <AttackDistributionChart data={distribution} />
              </div>
            </div>
          </div>
        )}

        {activeView === "sessions" && (
          <div className="h-full bg-slate-900/70 border border-slate-800/80 rounded-xl p-4 shadow flex flex-col min-h-0">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800 text-xs font-mono shrink-0">
              <div className="flex items-center gap-1.5 flex-wrap">
                {KILL_CHAIN_STAGES.map((st) => (
                  <button
                    key={st}
                    onClick={() => {
                      setSessionsStage(st);
                      setSessionsPage(1);
                    }}
                    className={`px-2.5 py-1 rounded text-[11px] cursor-pointer transition ${
                      sessionsStage === st
                        ? "bg-rose-600 text-white font-semibold"
                        : "bg-slate-950/70 text-slate-400 border border-slate-800 hover:text-white"
                    }`}
                  >
                    {st === "ALL" ? "Tất cả" : st.replace("_", " ")}
                  </button>
                ))}
              </div>

              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
                <input
                  type="text"
                  placeholder="Lọc IP nguồn..."
                  value={sessionsIp}
                  onChange={(e) => {
                    setSessionsIp(e.target.value);
                    setSessionsPage(1);
                  }}
                  className="bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1 text-slate-200 placeholder-slate-500 text-xs w-44 focus:outline-none focus:border-purple-500"
                />
              </div>
            </div>

            <div className="flex-1 overflow-y-auto mt-3 space-y-2">
              {sessions.length > 0 ? (
                sessions.map((s) => {
                  const isOpen = expandedSessionId === s.session_id;
                  return (
                    <div
                      key={s.session_id}
                      className="rounded-lg bg-slate-950/70 border border-slate-800/80 hover:border-slate-700 transition text-xs font-mono overflow-hidden"
                    >
                      <button
                        onClick={() => setExpandedSessionId(isOpen ? null : s.session_id)}
                        className="w-full p-3 flex items-center justify-between gap-4 text-left cursor-pointer"
                      >
                        <div className="space-y-1">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="font-bold text-cyan-400">{s.client_ip}</span>
                            <span className="text-slate-500">•</span>
                            <span className="text-slate-400">
                              {s.start_time ? new Date(s.start_time).toLocaleTimeString() : "--:--"}
                            </span>
                            <span className="text-slate-500">•</span>
                            <span className="text-slate-400">{s.total_events} events ({s.duration_seconds}s)</span>
                          </div>
                          <div className="flex items-center gap-1.5 flex-wrap">
                            {s.kill_chain_stages.map((stage, idx) => (
                              <span
                                key={idx}
                                className="px-2 py-0.5 rounded text-[10px] bg-rose-950/60 text-rose-300 border border-rose-800/50"
                              >
                                {stage}
                              </span>
                            ))}
                          </div>
                        </div>

                        <div className="flex items-center gap-3 shrink-0">
                          <span className="text-xs font-bold text-amber-400">
                            Max Risk: {(s.max_risk_score ?? 0).toFixed(1)}
                          </span>
                          {isOpen ? (
                            <ChevronUp className="w-4 h-4 text-slate-400" />
                          ) : (
                            <ChevronDown className="w-4 h-4 text-slate-400" />
                          )}
                        </div>
                      </button>

                      {isOpen && s.events && s.events.length > 0 && (
                        <div className="px-3 pb-3 pt-2 border-t border-slate-800/70 bg-slate-900/50 space-y-1.5">
                          {s.events.map((ev) => (
                            <div
                              key={ev.event_id}
                              className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800/70 text-[11px]"
                            >
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className="text-slate-500">
                                  {ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : "--:--"}
                                </span>
                                <span className="px-1.5 py-0.5 rounded bg-purple-950/60 text-purple-300 border border-purple-800/50 text-[10px]">
                                  {ev.kill_chain_stage}
                                </span>
                                <span className="text-slate-200 font-semibold">{ev.attack_type}</span>
                                <span className="text-slate-500">#{ev.request_id?.slice(0, 8)}</span>
                              </div>
                              <div className="flex items-center gap-2">
                                <span className="text-slate-400">Risk: {(ev.risk_score ?? 0).toFixed(1)}</span>
                                <span
                                  className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                    ev.action === "BLOCKED" || ev.action === "BLOCK"
                                      ? "bg-rose-950 text-rose-300 border border-rose-800"
                                      : "bg-amber-950 text-amber-300 border border-amber-800"
                                  }`}
                                >
                                  {ev.action}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })
              ) : (
                <div className="py-16 text-center text-slate-500 text-xs font-mono">
                  Chưa có phiên tấn công nào phù hợp được ghi nhận qua WAF Gateway (:8000).
                </div>
              )}
            </div>

            {sessionsTotal > 0 && (
              <div className="pt-3 mt-2 border-t border-slate-800 flex items-center justify-between text-xs font-mono text-slate-400 shrink-0">
                <span>
                  Showing {(sessionsPage - 1) * sessionsLimit + 1}–{Math.min(sessionsPage * sessionsLimit, sessionsTotal)} / {sessionsTotal} sessions
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={sessionsPage <= 1}
                    onClick={() => setSessionsPage((p) => Math.max(1, p - 1))}
                    className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 disabled:opacity-40 hover:text-white cursor-pointer"
                  >
                    Prev
                  </button>
                  <span>
                    Page {sessionsPage} / {sessionsTotalPages}
                  </span>
                  <button
                    type="button"
                    disabled={sessionsPage >= sessionsTotalPages}
                    onClick={() => setSessionsPage((p) => Math.min(sessionsTotalPages, p + 1))}
                    className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 disabled:opacity-40 hover:text-white cursor-pointer"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </main>

      <PayloadEvidenceDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)} />

      <footer className="w-full h-7 shrink-0 border-t border-slate-900 bg-slate-950/90 px-4 text-[11px] font-mono text-slate-500 flex items-center justify-between whitespace-nowrap">
        <span>PBL6 — Blue Team Web API Security SOC (Rule Engine + XGBoost 27-D + Isolation Forest + OWASP API Guards)</span>
        <span>
          WAF Gateway:{" "}
          <span className={`font-bold ${gatewayOnline ? "text-emerald-400" : "text-rose-400"}`}>
            {gatewayOnline ? "ONLINE (:8000)" : "OFFLINE (:8000)"}
          </span>
        </span>
      </footer>
    </div>
  );
}
