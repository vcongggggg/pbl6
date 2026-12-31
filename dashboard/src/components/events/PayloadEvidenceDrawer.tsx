"use client";

import React, { useEffect, useRef, useState } from "react";
import { X, ShieldAlert, Binary, Copy, Check, Network, Laptop, Layers } from "lucide-react";
import { copyTextSafely } from "@/lib/clipboard";
import { SecurityEventItem } from "@/types/dashboard";
import { isLanIp } from "./LiveEventsTable";

interface PayloadEvidenceDrawerProps {
  event: SecurityEventItem | null;
  onClose: () => void;
}

function formatReasonVi(
  rawReason: string,
  attackType?: string,
  dlpRedacted?: boolean,
  action?: string
): string {
  const text = (rawReason || "").trim();
  if (!text) {
    if ((attackType || "").toUpperCase() === "RATE_LIMIT_EXCEEDED") {
      return "Vượt quá giới hạn tốc độ cho phép — tạm thời hãm tốc (HTTP 429).";
    }
    return "Được đánh giá bởi hệ thống chấm điểm rủi ro lai 3 tầng của WAF Gateway.";
  }

  let m = text.match(/^Outbound Response DLP intercepted (\d+) leaked credential\/secret field\(s\):\s*(.+)$/i);
  if (m) {
    const didRedact =
      dlpRedacted !== undefined ? dlpRedacted : action === "BLOCK" || action === "BLOCKED";
    return didRedact
      ? `Lớp chống rò rỉ đầu ra (Response DLP) đã chặn & che ${m[1]} trường bí mật bị backend trả lộ: ${m[2]}`
      : `Lớp chống rò rỉ đầu ra (Response DLP) phát hiện ${m[1]} trường bí mật bị backend trả lộ (chế độ MONITOR_ONLY — chỉ ghi log, KHÔNG che dữ liệu): ${m[2]}`;
  }

  m = text.match(/^High-confidence attack signature confirmed \(Rule:\s*([\d.]+)\s*>=\s*([\d.]+)\)/i);
  if (m) {
    return `Xác nhận dấu hiệu tấn công độ tin cậy cao (Tầng Luật: ${m[1]} >= ${m[2]}) — chặn ngay lập tức.`;
  }

  m = text.match(/^High-confidence supervised ML classification confirmed \(Score:\s*([\d.]+)\s*>=\s*([\d.]+)\)/i);
  if (m) {
    return `AI XGBoost xác nhận tấn công độ tin cậy cao (Điểm ML: ${m[1]} >= ${m[2]}) — chặn ngay lập tức.`;
  }

  m = text.match(/^Dual-AI Consensus confirmed \(ML:\s*([\d.]+)\s*>=\s*[\d.]+,\s*Anomaly:\s*([\d.]+)\s*>=\s*[\d.]+,\s*Rule:\s*([\d.]+)\)/i);
  if (m) {
    return `Đồng thuận 2 tầng AI (XGBoost: ${m[1]}, Isolation Forest: ${m[2]}, Luật: ${m[3]}) — kích hoạt ép chặn ngay.`;
  }

  m = text.match(/^Critical threat severity exceeded \(Score\s*([\d.]+)\s*>=\s*([\d.]+)\)/i);
  if (m) {
    return `Điểm rủi ro vượt ngưỡng nguy hiểm (${m[1]} >= ${m[2]}) — chặn request ngay lập tức.`;
  }

  m = text.match(/^Elevated risk score \(([\d.]+)\) in rate limiting zone \[(\d+)-(\d+)\)/i);
  if (m) {
    return `Điểm rủi ro cao (${m[1]}) nằm trong vùng giới hạn tốc độ [${m[2]}–${m[3]}) — áp dụng hãm tốc (HTTP 429).`;
  }

  m = text.match(/^Low\/Medium threat signature recorded \(Score\s*([\d.]+)\)\s*\[(\d+)-(\d+)\)/i);
  if (m) {
    return `Ghi nhận dấu hiệu nghi ngờ mức thấp/trung bình (Điểm ${m[1]} trong vùng [${m[2]}–${m[3]})) — cho qua & giám sát.`;
  }

  m = text.match(/^Safe request verified \(Score\s*([\d.]+)\s*<\s*([\d.]+)\)/i);
  if (m) {
    return `Request hợp lệ, an toàn (Điểm ${m[1]} < ${m[2]}) — cho phép đi qua.`;
  }

  m = text.match(/^WAF in MONITOR_ONLY mode - threat detected \(Score\s*([\d.]+)\)/i);
  if (m) {
    return `WAF đang ở chế độ Giám sát (MONITOR_ONLY) — phát hiện mối đe dọa (Điểm ${m[1]}) nhưng chỉ ghi log, không chặn.`;
  }

  m = text.match(/^Traffic within safe parameters \(Score\s*([\d.]+)\s*<\s*([\d.]+)\)/i);
  if (m) {
    return `Lưu lượng nằm trong ngưỡng an toàn (Điểm ${m[1]} < ${m[2]}).`;
  }

  if (/^WAF is disabled \(OFF mode\)/i.test(text)) {
    return "WAF đang tắt (chế độ OFF) — cho phép toàn bộ lưu lượng đi qua.";
  }

  if (/^Request payload violated OpenAPI schema contract/i.test(text)) {
    return "Payload vi phạm hợp đồng OpenAPI 3.0 (đang bật schema_strict_mode) — chặn ngay.";
  }

  if (/^Rule match detected on static asset request\.?$/i.test(text)) {
    return "Phát hiện dấu hiệu tấn công khớp luật trên đường dẫn tài nguyên tĩnh.";
  }

  if (/^Rule engine inspection raised an exception/i.test(text)) {
    return "Bộ luật gặp lỗi khi kiểm tra — kích hoạt chặn an toàn (fail-closed).";
  }

  if (/rate limit/i.test(text) || (attackType || "").toUpperCase() === "RATE_LIMIT_EXCEEDED") {
    return "Vượt quá giới hạn tốc độ cho phép — tạm thời hãm tốc (HTTP 429).";
  }

  if (/^Evaluated by Gateway Hybrid Risk/i.test(text)) {
    return "Được đánh giá bởi hệ thống chấm điểm rủi ro lai 3 tầng của WAF Gateway.";
  }

  return text;
}

export const PayloadEvidenceDrawer: React.FC<PayloadEvidenceDrawerProps> = ({ event, onClose }) => {
  const [activeTab, setActiveTab] = useState<"decision" | "vector">("decision");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    setActiveTab("decision");
    setCopiedKey(null);
  }, [event?.event_id]);

  const isOpen = event !== null;
  useEffect(() => {
    if (!isOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCloseRef.current();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [isOpen]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  if (!event) return null;

  const copy = async (text: string, key: string) => {
    // S-04: chỉ bật icon <Check> khi copy thật sự thành công.
    const ok = await copyTextSafely(text);
    if (!ok) return;
    setCopiedKey(key);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedKey(null), 1600);
  };

  const details = event.details || {};
  const matches = Array.isArray(details.matches)
    ? details.matches
    : Array.isArray(details.rule_matches)
    ? details.rule_matches
    : [];
  const primaryMatch = matches[0] || null;
  const breakdown = details.breakdown || null;
  const mlInf = details.ml_inference || null;
  const anomInf = details.anomaly_inference || null;

  const ruleRaw = Number(breakdown?.rule_score ?? event.rule_score ?? 0);
  const mlRaw = breakdown?.ml_score ?? event.ml_score ?? null;
  const anomRaw = breakdown?.anomaly_score ?? event.anomaly_score ?? null;

  const normW = breakdown?.normalized_weights || {};
  const hasNormW = Object.keys(normW).length > 0;
  const wRule = typeof normW.rule === "number" ? normW.rule : hasNormW ? 0 : 0.4;
  const wMl = typeof normW.ml === "number" ? normW.ml : hasNormW ? 0 : 0.35;
  const wAnom = typeof normW.anomaly === "number" ? normW.anomaly : hasNormW ? 0 : 0.25;

  const ruleContrib = Number(breakdown?.rule_contribution ?? ruleRaw * wRule);
  const mlContrib = mlRaw != null ? Number(breakdown?.ml_contribution ?? Number(mlRaw) * wMl) : 0;
  const anomContrib = anomRaw != null ? Number(breakdown?.anomaly_contribution ?? Number(anomRaw) * wAnom) : 0;
  const contribSum = ruleContrib + mlContrib + anomContrib;
  const finalScore = Number(event.risk_score ?? breakdown?.weighted_score ?? contribSum);
  const hasScoreOverride = Math.abs(finalScore - contribSum) >= 0.5;
  const overrideNote =
    ruleRaw >= 85
      ? `Áp dụng ép chặn: Luật >= 85 (tổng trọng số ${contribSum.toFixed(1)} -> điểm cuối ${finalScore.toFixed(1)})`
      : mlRaw != null && Number(mlRaw) >= 93
      ? `Áp dụng ép chặn: ML >= 93 (tổng trọng số ${contribSum.toFixed(1)} -> điểm cuối ${finalScore.toFixed(1)})`
      : `Áp dụng phạt / ghi đè điểm (tổng trọng số ${contribSum.toFixed(1)} -> điểm cuối ${finalScore.toFixed(1)})`;

  const evidence = event.evidence || primaryMatch?.evidence || primaryMatch?.raw_input || "N/A";
  const reason = details.reason || "Evaluated by Gateway Hybrid Risk & Decision Engine.";
  const reasonVi = formatReasonVi(
    reason,
    event.attack_type,
    typeof details.dlp_redacted === "boolean" ? details.dlp_redacted : undefined,
    event.action
  );
  const sanitizedBody =
    typeof details.sanitized_body === "string" && details.sanitized_body.trim()
      ? details.sanitized_body
      : null;
  const bodyTruncated = Boolean(details.body_truncated);
  const redactedFields: string[] = Array.isArray(details.redacted_fields)
    ? details.redacted_fields.map(String)
    : [];

  const featureVector: number[] | null = Array.isArray(mlInf?.feature_vector) ? mlInf.feature_vector : null;
  const featureNames: string[] | null = Array.isArray(mlInf?.feature_names) ? mlInf.feature_names : null;
  const vectorDim = featureVector?.length || 27;

  const isBlocked = event.action === "BLOCK" || event.action === "BLOCKED";
  const isRateLimited = event.action === "RATE_LIMIT" || event.action === "RATE_LIMITED";
  const actionStyle = isBlocked
    ? "text-rose-300 bg-rose-950/70 border-rose-700/70"
    : isRateLimited
    ? "text-amber-300 bg-amber-950/70 border-amber-700/70"
    : "text-yellow-300 bg-yellow-950/60 border-yellow-700/60";

  const exportJson = JSON.stringify(
    {
      event_id: event.event_id,
      request_id: event.request_id,
      timestamp: event.timestamp,
      client_ip: event.client_ip,
      attack_type: event.attack_type,
      severity: event.severity,
      action: event.action,
      request_method: event.request_method ?? null,
      request_url: event.request_url ?? null,
      reason,
      risk_score: finalScore,
      breakdown: breakdown || {
        rule_score: ruleRaw,
        ml_score: mlRaw,
        anomaly_score: anomRaw,
        rule_contribution: ruleContrib,
        ml_contribution: mlContrib,
        anomaly_contribution: anomContrib,
      },
      ml_inference: mlInf ? { ...mlInf, feature_vector: undefined } : null,
      anomaly_inference: anomInf,
      evidence,
      sanitized_body: sanitizedBody,
      body_truncated: bodyTruncated,
      redacted_fields: redactedFields,
    },
    null,
    2
  );

  return (
    <>
      <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-40" onClick={onClose} aria-hidden="true" />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label="Security Event Inspector"
        className="fixed inset-y-0 right-0 w-full sm:w-[500px] bg-slate-950/95 backdrop-blur-2xl border-l border-slate-800 shadow-2xl z-50 flex flex-col"
      >
        <div className="p-4 border-b border-slate-800 flex items-center justify-between bg-slate-900/70">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-rose-400" />
            <div>
              <h3 className="text-sm font-bold text-white font-mono">WAF Event Inspector</h3>
              <p className="text-[11px] text-slate-400 font-mono">
                {event.timestamp ? new Date(event.timestamp).toLocaleString("en-GB", { hour12: false }) : ""} •{" "}
                <span className="text-cyan-400">#{event.request_id.slice(0, 10)}</span>
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close inspector"
            className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex border-b border-slate-800 bg-slate-900/50 p-1.5 gap-1.5 text-xs font-mono">
          <button
            onClick={() => setActiveTab("decision")}
            className={`flex-1 flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg cursor-pointer ${
              activeTab === "decision"
                ? "bg-slate-800 text-white font-bold border border-slate-700"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            <span>Quyết định &amp; Bằng chứng</span>
          </button>
          <button
            onClick={() => setActiveTab("vector")}
            className={`flex-1 flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg cursor-pointer ${
              activeTab === "vector"
                ? "bg-slate-800 text-white font-bold border border-slate-700"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Binary className="w-3.5 h-3.5 text-purple-400" />
            <span>Vector {vectorDim} đặc trưng</span>
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3.5 text-xs font-mono">
          {activeTab === "decision" ? (
            <>
              <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">Quyết định / Điểm rủi ro:</span>
                  <div className="flex items-center gap-2">
                    <span className="text-white font-bold">{finalScore.toFixed(1)}/100</span>
                    <span className={`px-2 py-0.5 rounded border text-[11px] font-bold ${actionStyle}`}>
                      {event.action}
                    </span>
                  </div>
                </div>
                {hasScoreOverride && (
                  <p className="text-[11px] text-amber-300/90 break-words">{overrideNote}</p>
                )}
                <p className="text-[11px] text-slate-300 font-sans leading-relaxed bg-slate-950/70 p-2 rounded border border-slate-800/80 break-words [overflow-wrap:anywhere]">
                  {reasonVi}
                </p>
                <div className="flex justify-between items-center pt-1">
                  <span className="text-slate-400">IP nguồn:</span>
                  <span className="inline-flex items-center gap-1.5 text-slate-200">
                    {isLanIp(event.client_ip) ? (
                      <Network className="w-3 h-3 text-rose-400" />
                    ) : (
                      <Laptop className="w-3 h-3 text-slate-400" />
                    )}
                    {event.client_ip}
                  </span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="text-slate-400">Vị trí / Luật:</span>
                  <span className="text-cyan-400">
                    {event.location} • {event.rule_id}
                  </span>
                </div>
                {event.request_url && (
                  <div className="pt-1.5 space-y-1 border-t border-slate-800/70">
                    <div className="flex items-center justify-between text-slate-400">
                      <span>Request URL:</span>
                      <button
                        type="button"
                        onClick={() =>
                          copy(
                            `${event.request_method ? `${event.request_method} ` : ""}${event.request_url}`,
                            "request_url"
                          )
                        }
                        className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-white cursor-pointer"
                      >
                        {copiedKey === "request_url" ? (
                          <Check className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        Copy
                      </button>
                    </div>
                    <div className="bg-slate-950/70 border border-slate-800/80 rounded p-2 text-[11px] text-emerald-300 break-all">
                      {event.request_method && (
                        <span className="text-slate-400 mr-1.5">{event.request_method}</span>
                      )}
                      {event.request_url}
                    </div>
                  </div>
                )}
                {sanitizedBody && (
                  <div className="pt-1.5 space-y-1.5 border-t border-slate-800/70">
                    <div className="flex items-center justify-between text-slate-400">
                      <span className="inline-flex items-center gap-1.5">
                        <span>Nội dung Request (đã che bí mật):</span>
                        {bodyTruncated && (
                          <span className="px-1.5 py-0.5 rounded bg-amber-950/70 text-amber-300 border border-amber-800/60 text-[10px]">
                            truncated
                          </span>
                        )}
                      </span>
                      <button
                        type="button"
                        onClick={() => copy(sanitizedBody, "sanitized_body")}
                        className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-white cursor-pointer"
                      >
                        {copiedKey === "sanitized_body" ? (
                          <Check className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        Copy
                      </button>
                    </div>
                    {redactedFields.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {redactedFields.map((field) => (
                          <span
                            key={field}
                            className="px-1.5 py-0.5 rounded bg-amber-950/60 text-amber-300 border border-amber-800/50 text-[10px]"
                          >
                            {field} ▸ REDACTED
                          </span>
                        ))}
                      </div>
                    )}
                    <pre className="bg-slate-950/70 border border-slate-800/80 rounded p-2 text-[11px] text-slate-200 max-h-36 overflow-y-auto break-all whitespace-pre-wrap">
                      {sanitizedBody}
                    </pre>
                  </div>
                )}
              </div>

              <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 text-[11px] text-slate-400">
                  <span className="font-bold text-slate-200 uppercase">Phân tích điểm 3 tầng phòng thủ</span>
                  <span>Ép chặn: Luật ≥ 85 | ML ≥ 93 | Tổng ≥ 80</span>
                </div>

                {[
                  {
                    label: "Tầng 1: Bộ luật (Rule Engine)",
                    weight: `${(wRule * 100).toFixed(0)}%`,
                    raw: ruleRaw,
                    contrib: ruleContrib,
                    bar: "bg-blue-500",
                    sub: primaryMatch?.rule_id ? String(primaryMatch.rule_id) : "Không khớp mẫu luật",
                  },
                  {
                    label: "Tầng 2: AI XGBoost ML",
                    weight: `${(wMl * 100).toFixed(0)}%`,
                    raw: mlRaw != null ? Number(mlRaw) : null,
                    contrib: mlContrib,
                    bar: "bg-purple-500",
                    sub: mlInf?.attack_type
                      ? `${mlInf.attack_type} (${((Number(mlInf.confidence || 0) <= 1 ? Number(mlInf.confidence || 0) * 100 : Number(mlInf.confidence || 0))).toFixed(1)}%)`
                      : mlRaw != null
                      ? "Chỉ chấm chiều vào"
                      : "Không áp dụng",
                  },
                  {
                    label: "Tầng 3: AI Isolation Forest",
                    weight: `${(wAnom * 100).toFixed(0)}%`,
                    raw: anomRaw != null ? Number(anomRaw) : null,
                    contrib: anomContrib,
                    bar: "bg-emerald-500",
                    sub: anomInf
                      ? anomInf.is_anomaly
                        ? "BẤT THƯỜNG (Zero-Day)"
                        : "BÌNH THƯỜNG"
                      : anomRaw != null
                      ? "Chỉ chấm chiều vào"
                      : "Không áp dụng",
                  },
                ].map((layer) => (
                  <div key={layer.label} className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-2.5 space-y-1">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-slate-200 font-semibold">{layer.label}</span>
                      <span className="text-slate-400">
                        w={layer.weight} • raw={layer.raw != null ? layer.raw.toFixed(1) : "N/A"} →{" "}
                        <b className="text-white">+{layer.contrib.toFixed(1)}</b>
                      </span>
                    </div>
                    <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full ${layer.bar}`}
                        style={{ width: `${Math.min(100, layer.raw ?? 0)}%` }}
                      />
                    </div>
                    <div className="text-[10px] text-slate-500">{layer.sub}</div>
                  </div>
                ))}
              </div>

              <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400 font-semibold text-[11px]">Bằng chứng payload bắt được</span>
                  <button
                    onClick={() => copy(evidence, "ev")}
                    className="text-slate-400 hover:text-white flex items-center gap-1 text-[10px] cursor-pointer"
                  >
                    {copiedKey === "ev" ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>Copy</span>
                  </button>
                </div>
                <pre className="p-2.5 bg-slate-950 rounded-lg text-rose-300 text-[11px] break-all whitespace-pre-wrap border border-slate-800 max-h-48 overflow-y-auto">
                  {evidence}
                </pre>
              </div>
            </>
          ) : (
            <div className="space-y-3">
              <p className="text-[11px] text-slate-400 font-sans">
                Vector {vectorDim} đặc trưng trích xuất thực tế từ HTTP request trên WAF Gateway.
              </p>
              {featureVector && featureVector.length > 0 ? (
                <div className="grid grid-cols-2 gap-2 text-[11px]">
                  {featureVector.map((val, idx) => {
                    const name = featureNames?.[idx] || `f${String(idx + 1).padStart(2, "0")}`;
                    const formatted = Number.isInteger(val) ? String(val) : Number(val).toFixed(4);
                    return (
                      <div
                        key={idx}
                        className="bg-slate-900/80 border border-slate-800 rounded-lg p-2 flex justify-between items-center gap-1.5"
                      >
                        <span className="text-slate-400 text-[10px] truncate">{name}</span>
                        <span className="text-cyan-400 font-bold shrink-0">{formatted}</span>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="bg-slate-900/70 border border-dashed border-slate-700 rounded-xl p-6 text-center space-y-1.5">
                  <Binary className="w-6 h-6 text-slate-500 mx-auto" />
                  <p className="text-xs text-slate-300">Không có vector đặc trưng cho sự kiện này</p>
                  <p className="text-[11px] text-slate-500 font-sans">
                    Sự kiện do Rule ngắn mạch hoặc Rate Limiter ghi nhận trước tầng ML.
                  </p>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="p-3.5 border-t border-slate-800 bg-slate-900/70 flex items-center justify-between">
          <button
            onClick={() => copy(exportJson, "json")}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-950/80 hover:bg-purple-900 text-purple-200 border border-purple-800/80 text-xs font-mono cursor-pointer"
          >
            {copiedKey === "json" ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>Export JSON</span>
          </button>
          <button
            onClick={onClose}
            className="px-3.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-mono cursor-pointer"
          >
            Close
          </button>
        </div>
      </aside>
    </>
  );
};
