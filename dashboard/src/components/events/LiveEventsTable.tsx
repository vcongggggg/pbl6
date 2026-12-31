"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  Search,
  Filter,
  Download,
  Eye,
  ShieldAlert,
  ChevronLeft,
  ChevronRight,
  Copy,
  Check,
  RotateCcw,
  Network,
  Laptop,
} from "lucide-react";
import { copyTextSafely } from "@/lib/clipboard";
import { SecurityEventItem } from "@/types/dashboard";

export function isLanIp(ip: string): boolean {
  if (!ip) return false;
  if (ip.startsWith("10.") || ip.startsWith("192.168.")) return true;
  if (ip.startsWith("172.")) {
    const second = parseInt(ip.split(".")[1] || "", 10);
    return !Number.isNaN(second) && second >= 16 && second <= 31;
  }
  return false;
}

interface LiveEventsTableProps {
  events: SecurityEventItem[];
  totalEvents: number;
  page: number;
  limit: number;
  setPage: (p: number) => void;
  severityFilter: string;
  setSeverityFilter: (s: string) => void;
  attackTypeFilter: string;
  setAttackTypeFilter: (t: string) => void;
  searchQuery: string;
  setSearchQuery: (q: string) => void;
  onSelectEvent: (event: SecurityEventItem) => void;
  selectedEventId: string | null;
  className?: string;
}

export const LiveEventsTable: React.FC<LiveEventsTableProps> = ({
  events,
  totalEvents,
  page,
  limit,
  setPage,
  severityFilter,
  setSeverityFilter,
  attackTypeFilter,
  setAttackTypeFilter,
  searchQuery,
  setSearchQuery,
  onSelectEvent,
  selectedEventId,
  className = "",
}) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const totalPages = Math.max(1, Math.ceil(totalEvents / limit));
  const hasActiveFilters =
    severityFilter !== "ALL" || attackTypeFilter !== "ALL" || searchQuery.trim().length > 0;

  const copyToClipboard = async (text: string, key: string, e: React.MouseEvent) => {
    e.stopPropagation();
    // S-04: chỉ bật icon <Check> khi copy thật sự thành công.
    const ok = await copyTextSafely(text);
    if (!ok) return;
    setCopiedKey(key);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedKey(null), 1800);
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev.toUpperCase()) {
      case "CRITICAL":
        return "bg-rose-950/80 text-rose-300 border-rose-800/90 shadow-[0_0_10px_rgba(244,63,94,0.35)]";
      case "HIGH":
        return "bg-amber-950/80 text-amber-300 border-amber-800/90";
      case "MEDIUM":
        return "bg-yellow-950/80 text-yellow-300 border-yellow-800/90";
      default:
        return "bg-slate-800 text-slate-300 border-slate-700";
    }
  };

  const getAttackTypeBadge = (type: string) => {
    switch (type.toUpperCase()) {
      case "SQL_INJECTION":
      case "SQLI":
        return "text-blue-400 bg-blue-950/60 border-blue-800/60";
      case "XSS":
        return "text-rose-400 bg-rose-950/60 border-rose-800/60";
      case "PATH_TRAVERSAL":
      case "PATH":
        return "text-emerald-400 bg-emerald-950/60 border-emerald-800/60";
      case "COMMAND_INJECTION":
      case "CMD":
        return "text-amber-400 bg-amber-950/60 border-amber-800/60";
      case "BOLA_IDOR":
        return "text-fuchsia-400 bg-fuchsia-950/60 border-fuchsia-800/60";
      case "NOSQL_INJECTION":
        return "text-sky-400 bg-sky-950/60 border-sky-800/60";
      case "EXCESSIVE_DATA_EXPOSURE":
        return "text-orange-400 bg-orange-950/60 border-orange-800/60";
      case "ANOMALY_ZERO_DAY":
        return "text-red-400 bg-red-950/60 border-red-800/60";
      case "SCHEMA_VIOLATION":
        return "text-teal-400 bg-teal-950/60 border-teal-800/60";
      default:
        return "text-purple-400 bg-purple-950/60 border-purple-800/60";
    }
  };

  const exportToJson = () => {
    const dataStr =
      "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(events, null, 2));
    const downloadAnchor = document.createElement("a");
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `security_events_${new Date().toISOString()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const resetAllFilters = () => {
    setSeverityFilter("ALL");
    setAttackTypeFilter("ALL");
    setSearchQuery("");
    setPage(1);
  };

  return (
    <div className={`bg-slate-900/70 backdrop-blur-md border border-slate-800/80 rounded-xl p-4 shadow-lg flex flex-col ${className}`}>
      {/* Toolbar: Search, Filters & Export */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-800/80">
        <div className="flex items-center gap-2">
          <ShieldAlert className="w-5 h-5 text-rose-400" />
          <h2 className="text-base font-bold text-white tracking-tight flex items-center gap-2">
            Live Security Events Table
            <span className="text-xs px-2 py-0.5 rounded-full bg-slate-800 text-slate-300 font-mono">
              {totalEvents} incidents
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-xs font-mono">
          {/* Search Box */}
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              placeholder="Search by IP / Request ID..."
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setPage(1);
              }}
              className="bg-slate-950/90 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition w-56 text-xs"
            />
          </div>

          {/* Severity Filter */}
          <div className="flex items-center gap-1 bg-slate-950/90 border border-slate-800 rounded-lg px-2 py-1">
            <Filter className="w-3 h-3 text-slate-500" />
            <span className="text-slate-400 text-[11px]">Severity:</span>
            <select
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setPage(1);
              }}
              className="bg-transparent text-slate-200 focus:outline-none text-xs cursor-pointer"
            >
              <option value="ALL" className="bg-slate-900">ALL</option>
              <option value="CRITICAL" className="bg-slate-900">CRITICAL</option>
              <option value="HIGH" className="bg-slate-900">HIGH</option>
              <option value="MEDIUM" className="bg-slate-900">MEDIUM</option>
              <option value="LOW" className="bg-slate-900">LOW</option>
            </select>
          </div>

          {/* Attack Type Filter */}
          <div className="flex items-center gap-1 bg-slate-950/90 border border-slate-800 rounded-lg px-2 py-1">
            <span className="text-slate-400 text-[11px]">Type:</span>
            <select
              value={attackTypeFilter}
              onChange={(e) => {
                setAttackTypeFilter(e.target.value);
                setPage(1);
              }}
              className="bg-transparent text-slate-200 focus:outline-none text-xs cursor-pointer"
            >
              <option value="ALL" className="bg-slate-900">ALL</option>
              <option value="SQL_INJECTION" className="bg-slate-900">SQLi</option>
              <option value="XSS" className="bg-slate-900">XSS</option>
              <option value="PATH_TRAVERSAL" className="bg-slate-900">Path Traversal</option>
              <option value="COMMAND_INJECTION" className="bg-slate-900">Cmd Injection</option>
              <option value="SSRF" className="bg-slate-900">SSRF</option>
              <option value="BOLA_IDOR" className="bg-slate-900">BOLA / IDOR</option>
              <option value="MASS_ASSIGNMENT" className="bg-slate-900">Mass Assignment</option>
              <option value="EXCESSIVE_DATA_EXPOSURE" className="bg-slate-900">Data Exposure</option>
              <option value="NOSQL_INJECTION" className="bg-slate-900">NoSQL Injection</option>
              <option value="ANOMALY_ZERO_DAY" className="bg-slate-900">Anomaly / Zero-Day</option>
              <option value="SCHEMA_VIOLATION" className="bg-slate-900">Schema Violation</option>
              <option value="RATE_LIMIT_EXCEEDED" className="bg-slate-900">Rate Limit (429)</option>
              <option value="ML_PREDICTED_ATTACK" className="bg-slate-900">ML Predicted</option>
              <option value="SUSPICIOUS_ANOMALY" className="bg-slate-900">Anomaly</option>
            </select>
          </div>

          {/* Clear Filter button if active */}
          {hasActiveFilters && (
            <button
              onClick={resetAllFilters}
              className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-rose-950/50 hover:bg-rose-900/60 text-rose-300 border border-rose-800/60 transition text-xs cursor-pointer"
              title="Reset all filters"
            >
              <RotateCcw className="w-3 h-3 text-rose-400" />
              <span>Reset</span>
            </button>
          )}

          {/* Export JSON Button */}
          <button
            onClick={exportToJson}
            disabled={events.length === 0}
            className="flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition disabled:opacity-40 cursor-pointer text-xs"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Table Container */}
      <div className="overflow-x-auto overflow-y-auto no-scrollbar flex-1 min-h-0 mt-2">
        <table className="w-full text-left text-xs font-mono">
          <thead className="sticky top-0 bg-slate-900/95 backdrop-blur z-10">
            <tr className="border-b border-slate-800 text-slate-400 font-semibold uppercase text-[11px]">
              <th className="py-2 px-2">Time</th>
              <th className="py-2 px-2">Client IP (Origin)</th>
              <th className="py-2 px-2">Request ID</th>
              <th className="py-2 px-2">Attack Type</th>
              <th className="py-2 px-2">Severity</th>
              <th className="py-2 px-2">Location</th>
              <th className="py-2 px-2">Rule ID</th>
              <th className="py-2 px-2">Score</th>
              <th className="py-2 px-2 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/60">
            {events.length > 0 ? (
              events.map((ev) => {
                const isSelected = selectedEventId === ev.event_id;
                const timeStr = ev.timestamp
                  ? new Date(ev.timestamp).toLocaleTimeString("en-GB", { hour12: false })
                  : "--:--:--";
                const isLan = isLanIp(ev.client_ip);

                return (
                  <tr
                    key={ev.event_id}
                    className={`hover:bg-slate-800/50 transition cursor-pointer ${
                      isSelected
                        ? "bg-purple-950/50 border-l-4 border-purple-500 shadow-[inset_0_0_15px_rgba(168,85,247,0.2)]"
                        : ""
                    }`}
                    onClick={() => onSelectEvent(ev)}
                  >
                    {/* Timestamp */}
                    <td
                      className="py-2.5 px-2 text-slate-300 whitespace-nowrap"
                      title={ev.timestamp || undefined}
                    >
                      {timeStr}
                    </td>

                    {/* Client IP (Distinctive LAN vs Local) */}
                    <td className="py-2.5 px-2 whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold border ${
                            isLan
                              ? "bg-rose-950/50 text-rose-300 border-rose-800/60 shadow-[0_0_8px_rgba(244,63,94,0.2)]"
                              : "bg-slate-800 text-slate-300 border-slate-700"
                          }`}
                          title={isLan ? `Attacker from LAN Network: ${ev.client_ip}` : ev.client_ip}
                        >
                          {isLan ? (
                            <Network className="w-3 h-3 text-rose-400 shrink-0" />
                          ) : (
                            <Laptop className="w-3 h-3 text-slate-400 shrink-0" />
                          )}
                          <span className="max-w-[155px] truncate">{ev.client_ip}</span>
                        </span>

                        <button
                          onClick={(e) => copyToClipboard(ev.client_ip, `ip-${ev.event_id}`, e)}
                          className="text-slate-500 hover:text-slate-300 transition"
                          title="Copy IP to clipboard"
                        >
                          {copiedKey === `ip-${ev.event_id}` ? (
                            <Check className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </div>
                    </td>

                    {/* Request ID */}
                    <td className="py-2.5 px-2 text-cyan-400 font-bold whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <span title={ev.request_id}>#{ev.request_id.slice(0, 6)}</span>
                        <button
                          onClick={(e) => copyToClipboard(ev.request_id, `req-${ev.event_id}`, e)}
                          className="text-slate-500 hover:text-slate-300 transition"
                          title="Copy full Request ID"
                        >
                          {copiedKey === `req-${ev.event_id}` ? (
                            <Check className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      </div>
                    </td>

                    {/* Attack Type */}
                    <td className="py-2.5 px-2">
                      <span
                        title={ev.attack_type}
                        className={`px-2 py-0.5 rounded border text-[11px] font-semibold whitespace-nowrap ${getAttackTypeBadge(
                          ev.attack_type
                        )}`}
                      >
                        {ev.attack_type}
                      </span>
                    </td>

                    {/* Severity */}
                    <td className="py-2.5 px-2">
                      <span
                        className={`px-2 py-0.5 rounded border text-[10px] font-bold tracking-wide uppercase whitespace-nowrap ${getSeverityBadge(
                          ev.severity
                        )}`}
                      >
                        {ev.severity}
                      </span>
                    </td>

                    {/* Detection Location */}
                    <td className="py-2.5 px-2 text-slate-300 whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        {ev.target_slug && ev.target_slug !== "default" && (
                          <span className="px-1.5 py-0.5 rounded bg-cyan-950/70 text-cyan-300 border border-cyan-800/60 text-[10px]">
                            @{ev.target_slug}
                          </span>
                        )}
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 text-[10px]">
                          {ev.location}
                        </span>
                      </div>
                    </td>

                    {/* Rule ID */}
                    <td className="py-2.5 px-2 text-slate-300 font-bold whitespace-nowrap">
                      {ev.rule_id}
                    </td>

                    {/* Threat Score (Dual Hybrid Risk & Rule) */}
                    <td className="py-2.5 px-2 whitespace-nowrap">
                      <div className="font-bold text-amber-400 font-mono">
                        {(ev.risk_score ?? ev.rule_score).toFixed(1)}
                      </div>
                      {ev.risk_score !== undefined && (
                        <div className="text-[9px] text-slate-500 font-mono">
                          Rule: {ev.rule_score.toFixed(0)}
                        </div>
                      )}
                    </td>

                    {/* View Action Button & Decision Badge */}
                    <td className="py-2.5 px-2 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5 justify-end">
                        {(ev.action === "BLOCKED" || ev.action === "BLOCK") && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-rose-950/80 text-rose-300 border border-rose-800 shadow-[0_0_8px_rgba(244,63,94,0.35)] animate-pulse">
                            BLOCKED 403
                          </span>
                        )}
                        {(ev.action === "RATE_LIMIT" || ev.action === "RATE_LIMITED") && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-amber-950/80 text-amber-300 border border-amber-800 shadow-[0_0_8px_rgba(245,158,11,0.35)]">
                            THROTTLED 429
                          </span>
                        )}
                        {ev.action !== "BLOCKED" &&
                          ev.action !== "BLOCK" &&
                          ev.action !== "RATE_LIMIT" &&
                          ev.action !== "RATE_LIMITED" && (
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-yellow-950/70 text-yellow-300 border border-yellow-800/70">
                              {ev.action === "DETECTED" ? "DETECTED" : "MONITOR"}
                            </span>
                          )}
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectEvent(ev);
                          }}
                          aria-label={`Inspect event details for ${ev.event_id}`}
                          className={`inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] border transition cursor-pointer ${
                            isSelected
                              ? "bg-purple-600 text-white border-purple-500 shadow-md shadow-purple-900/50"
                              : "bg-slate-800 hover:bg-slate-700 text-slate-200 border-slate-700"
                          }`}
                        >
                          <Eye className="w-3 h-3" />
                          <span>Inspect</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            ) : (
              <tr>
                <td colSpan={9} className="text-center py-10 text-slate-500 font-mono">
                  <div className="flex flex-col items-center justify-center">
                    <ShieldAlert className="w-8 h-8 text-slate-700 mb-2" />
                    <p className="text-xs">No security events match the current filter.</p>
                    <p className="text-[11px] text-slate-600 mt-1">
                      Lưu lượng tấn công đi qua WAF Gateway (:8000) sẽ tự động hiển thị tại đây.
                    </p>
                  </div>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Controls */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between pt-3 mt-2 border-t border-slate-800/80 text-xs font-mono text-slate-400">
          <span>
            Page {page} of {totalPages}
          </span>
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => setPage(Math.max(1, page - 1))}
              disabled={page === 1}
              className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-40 cursor-pointer"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              onClick={() => setPage(Math.min(totalPages, page + 1))}
              disabled={page === totalPages}
              className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-40 cursor-pointer"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
