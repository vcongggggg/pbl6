"use client";

import React from "react";
import { Shield, RefreshCw, Trash2, Globe } from "lucide-react";
import { DashboardStats, UpstreamTargetItem } from "@/types/dashboard";

interface HeaderProps {
  stats?: DashboardStats | null;
  targets?: UpstreamTargetItem[];
  selectedTarget?: string;
  onSelectTarget?: (slug: string) => void;
  onOpenTargetsModal?: () => void;
  pollingInterval: number;
  setPollingInterval: (val: number) => void;
  onRefresh: () => void;
  onResetLogs: () => void;
  onToggleWafMode: () => void;
  isRefreshing?: boolean;
  isResetting?: boolean;
  isTogglingWaf?: boolean;
}

export const Header: React.FC<HeaderProps> = ({
  stats,
  targets = [],
  selectedTarget = "ALL",
  onSelectTarget,
  onOpenTargetsModal,
  pollingInterval,
  setPollingInterval,
  onRefresh,
  onResetLogs,
  onToggleWafMode,
  isRefreshing = false,
  isResetting = false,
  isTogglingWaf = false,
}) => {
  const targetReachable = stats?.target_status === "ok";
  const targetDegraded = stats?.target_status === "degraded";
  const targetDisabled = stats?.target_status === "disabled" || stats?.target_status === "unknown";
  const isTargetFiltered = selectedTarget !== "ALL";
  const activeOverride =
    isTargetFiltered && stats?.waf_mode !== "OFF"
      ? (stats?.target_waf_mode_override ?? null)
      : null;
  const effectiveWafMode = activeOverride || stats?.waf_mode || "ACTIVE_BLOCKING";

  return (
    <header className="w-full h-14 bg-slate-900/90 backdrop-blur-md border-b border-slate-800/80 px-4 sticky top-0 z-30 flex items-center justify-between gap-3 shrink-0 whitespace-nowrap">
      {/* 1. Brand Logo & Blue Team SOC Title */}
      <div className="flex items-center gap-2.5 shrink-0">
        <div className="flex items-center justify-center w-8 h-8 rounded-lg bg-purple-950/70 border border-purple-600/60 shadow-[0_0_12px_rgba(168,85,247,0.3)] shrink-0">
          <Shield className="w-4 h-4 text-purple-400" />
        </div>
        <span className="text-sm font-bold tracking-tight text-white font-sans">
          Blue Team WAF SOC
        </span>
      </div>

      {/* 2. Target Upstream Status, Multi-Target Selector, WAF Mode Toggle, Polling, Refresh, Clear Logs */}
      <div className="flex items-center gap-2 shrink-0 text-xs font-mono">
        <div className="hidden md:flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-950/70 border border-slate-800/80 text-[11px]">
          <span className="text-slate-400">Upstream:</span>
          {onSelectTarget && targets.length > 0 ? (
            <select
              aria-label="Filter telemetry by protected target"
              value={selectedTarget}
              onChange={(e) => onSelectTarget(e.target.value)}
              className="bg-transparent text-slate-200 max-w-[190px] truncate focus:outline-none cursor-pointer"
            >
              <option value="ALL" className="bg-slate-900 text-slate-100">
                All Targets ({targets.length})
              </option>
              {targets.map((t) => (
                <option key={t.slug} value={t.slug} className="bg-slate-900 text-slate-100">
                  {t.slug} ({t.base_url.replace(/^https?:\/\//, "")})
                </option>
              ))}
            </select>
          ) : (
            <span className="text-slate-200 truncate max-w-[180px]">
              {stats?.target_url?.replace(/^https?:\/\//, "") || "vulnerable-api:5000"}
            </span>
          )}
          <span
            className={`inline-flex items-center gap-1 px-1.5 py-0.2 rounded text-[10px] font-semibold ${
              targetDisabled
                ? "text-slate-400 bg-slate-800 border border-slate-700"
                : targetReachable
                ? "text-emerald-400 bg-emerald-950/50 border border-emerald-800/40"
                : targetDegraded
                ? "text-amber-300 bg-amber-950/50 border border-amber-700/50"
                : "text-rose-400 bg-rose-950/50 border border-rose-800/40"
            }`}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                targetDisabled
                  ? "bg-slate-500"
                  : targetReachable
                  ? "bg-emerald-400 animate-pulse"
                  : targetDegraded
                  ? "bg-amber-400"
                  : "bg-rose-500"
              }`}
            />
            {stats?.target_status === "unknown"
              ? "Unknown"
              : targetDisabled
              ? "Disabled"
              : targetReachable
              ? `${stats?.target_latency_ms ?? 0}ms`
              : targetDegraded
              ? `Degraded (${stats?.target_latency_ms ?? 0}ms)`
              : "Down"}
          </span>
          {activeOverride && (
            <span
              className="px-1.5 py-0.5 rounded bg-purple-950/80 text-purple-300 border border-purple-700/60 text-[10px] font-semibold"
              title="Per-target WAF override is active for the filtered target"
            >
              Override: {activeOverride}
            </span>
          )}
          {onOpenTargetsModal && (
            <button
              type="button"
              onClick={onOpenTargetsModal}
              className="ml-1 inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-cyan-950/80 hover:bg-cyan-900 text-cyan-300 border border-cyan-700/60 text-[10px] font-semibold transition cursor-pointer"
              title="Add or manage protected upstream URLs"
            >
              <Globe className="w-3 h-3" />
              <span>Targets</span>
            </button>
          )}
        </div>

        <button
          id="btn-toggle-waf-mode"
          onClick={onToggleWafMode}
          disabled={isTogglingWaf || Boolean(activeOverride)}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-semibold border transition cursor-pointer active:scale-95 disabled:opacity-50 ${
            effectiveWafMode === "ACTIVE_BLOCKING"
              ? "text-rose-300 bg-rose-950/70 border-rose-600/80 shadow-[0_0_10px_rgba(244,63,94,0.25)]"
              : "text-amber-300 bg-amber-950/60 border-amber-600/70 hover:bg-amber-900/60"
          }`}
          title={
            activeOverride
              ? `Đang hiển thị Override (${activeOverride}) của target '${selectedTarget}'. Chọn All Targets để bật/tắt WAF mode toàn cục.`
              : "Chuyển đổi giữa MONITOR_ONLY (Chỉ ghi log) và ACTIVE_BLOCKING (Chặn 403)"
          }
        >
          <span
            className={`w-2 h-2 rounded-full ${
              effectiveWafMode === "ACTIVE_BLOCKING" ? "bg-rose-400 animate-pulse" : "bg-amber-400"
            }`}
          />
          <span>{effectiveWafMode}</span>
        </button>

        {/* Polling interval */}
        <div className="hidden sm:flex items-center gap-1 bg-slate-950/80 border border-slate-800 rounded-lg p-0.5">
          {[3, 5, 0].map((sec) => (
            <button
              key={sec}
              onClick={() => setPollingInterval(sec)}
              className={`px-2 py-0.5 rounded text-[11px] transition cursor-pointer ${
                pollingInterval === sec
                  ? "bg-cyan-500 text-slate-950 font-bold"
                  : "text-slate-400 hover:text-white"
              }`}
              title="Tần suất làm mới log"
            >
              {sec === 0 ? "Off" : `${sec}s`}
            </button>
          ))}
        </div>

        <button
          onClick={onRefresh}
          disabled={isRefreshing}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-800/90 hover:bg-slate-700 text-slate-200 border border-slate-700 transition active:scale-95 disabled:opacity-50 cursor-pointer"
          title="Làm mới telemetry"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isRefreshing ? "animate-spin" : ""}`} />
          <span className="hidden sm:inline">Refresh</span>
        </button>

        <button
          onClick={onResetLogs}
          disabled={isResetting}
          className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-rose-950/50 hover:bg-rose-900/60 text-rose-300 border border-rose-800/50 transition active:scale-95 disabled:opacity-50 cursor-pointer"
          title="Xóa toàn bộ log WAF trong cơ sở dữ liệu"
        >
          <Trash2 className="w-3.5 h-3.5 text-rose-400" />
          <span className="hidden sm:inline">Clear Logs</span>
        </button>
      </div>
    </header>
  );
};
