"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  Globe,
  Plus,
  X,
  Star,
  Power,
  Trash2,
  Copy,
  Check,
  Shield,
} from "lucide-react";
import { copyTextSafely } from "@/lib/clipboard";
import { ManageTargetPayload, UpstreamTargetItem } from "@/types/dashboard";

interface TargetsModalProps {
  isOpen: boolean;
  onClose: () => void;
  targets: UpstreamTargetItem[];
  onManageTarget: (payload: ManageTargetPayload) => Promise<boolean>;
  isSubmitting?: boolean;
}

export function deriveSlugFromUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl.trim());
    const rawHost = parsed.port ? `${parsed.hostname}-${parsed.port}` : parsed.hostname;
    const normalize = (value: string) =>
      value
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, 63);
    const fullSlug = normalize(rawHost);
    if (fullSlug) return fullSlug;
    const fallbackSlug = normalize(parsed.hostname.split(".")[0] || parsed.hostname);
    return fallbackSlug || "site";
  } catch {
    return "";
  }
}

export function buildTargetWafUrl(
  item: Pick<UpstreamTargetItem, "match_host" | "proxy_path">,
  loc?: { protocol: string; hostname: string } | null
): string {
  const rawMatchHost = item.match_host?.trim();
  if (rawMatchHost) {
    const host = rawMatchHost.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
    if (host) {
      const isLocalOrPort =
        /:(?!443$)\d+$/.test(host) ||
        /^(localhost|127(?:\.\d+){3}|\[?::1\]?|(?:\d{1,3}\.){3}\d{1,3})$/i.test(host) ||
        /\.(local|lan|internal|localhost)$/i.test(host);
      return `${isLocalOrPort ? "http:" : "https:"}//${host}/`;
    }
  }
  return loc ? `${loc.protocol}//${loc.hostname}:8000${item.proxy_path}` : item.proxy_path;
}

export function handleTargetsModalKeyDown(
  e: { key: string; shiftKey?: boolean; preventDefault: () => void },
  container: { querySelectorAll: (selector: string) => Iterable<HTMLElement> } | null,
  activeElement: unknown,
  onClose: () => void
): void {
  if (e.key === "Escape") {
    e.preventDefault();
    onClose();
    return;
  }
  if (e.key === "Tab" && container) {
    const focusable = Array.from(
      container.querySelectorAll(
        'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
      )
    );
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey && activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
}

export function confirmDeleteTarget(
  slug: string,
  baseUrl: string,
  confirmFn: ((message: string) => boolean) | undefined =
    typeof window !== "undefined" ? window.confirm.bind(window) : undefined
): boolean {
  if (!confirmFn) return true;
  return confirmFn(
    `Bạn có chắc chắn muốn xóa target "${slug}" (${baseUrl})? Telemetry log hiện có sẽ vẫn được giữ lại.`
  );
}

export const TargetsModal: React.FC<TargetsModalProps> = ({
  isOpen,
  onClose,
  targets,
  onManageTarget,
  isSubmitting = false,
}) => {
  const [baseUrl, setBaseUrl] = useState("");
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [matchHost, setMatchHost] = useState("");
  const [wafOverride, setWafOverride] = useState<string>("");
  const [setAsDefault, setSetAsDefault] = useState<boolean>(false);
  const [schemaMode, setSchemaMode] = useState<"" | "true" | "false">("");
  const [slugTouched, setSlugTouched] = useState<boolean>(false);
  const [copiedSlug, setCopiedSlug] = useState<string | null>(null);
  const modalRef = useRef<HTMLDivElement | null>(null);
  const firstInputRef = useRef<HTMLInputElement | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!isOpen) return;
    const prevFocus = document.activeElement as HTMLElement | null;
    firstInputRef.current?.focus();

    const handleKeyDown = (e: KeyboardEvent) =>
      handleTargetsModalKeyDown(e, modalRef.current, document.activeElement, () =>
        onCloseRef.current()
      );

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      prevFocus?.focus?.();
    };
  }, [isOpen]);

  if (!isOpen) return null;

  const handleUrlChange = (val: string) => {
    setBaseUrl(val);
    if (!slugTouched) {
      const autoSlug = deriveSlugFromUrl(val);
      if (autoSlug) setSlug(autoSlug);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const finalUrl = baseUrl.trim();
    const finalSlug = (slug.trim() || deriveSlugFromUrl(finalUrl)).toLowerCase();
    if (!finalUrl || !finalSlug) return;

    const ok = await onManageTarget({
      action: "create",
      slug: finalSlug,
      name: name.trim() || finalSlug,
      base_url: finalUrl,
      match_host: matchHost.trim() || null,
      waf_mode_override: wafOverride || null,
      is_default: setAsDefault,
      schema_validation_enabled: schemaMode === "" ? null : schemaMode === "true",
    });
    if (!ok) return;

    setBaseUrl("");
    setSlug("");
    setName("");
    setMatchHost("");
    setWafOverride("");
    setSetAsDefault(false);
    setSchemaMode("");
    setSlugTouched(false);
  };

  const handleCopyGatewayPath = async (item: UpstreamTargetItem) => {
    const gatewayHint = buildTargetWafUrl(
      item,
      typeof window !== "undefined" ? window.location : null
    );
    const ok = await copyTextSafely(gatewayHint);
    if (ok) {
      setCopiedSlug(item.slug);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => setCopiedSlug(null), 1800);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        ref={modalRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="targets-modal-title"
        className="w-full max-w-3xl rounded-xl bg-slate-900 border border-slate-700/90 shadow-2xl overflow-hidden flex flex-col max-h-[88vh]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-5 py-3.5 bg-slate-950/90 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded-lg bg-cyan-950/80 border border-cyan-600/50 flex items-center justify-center">
              <Globe className="w-4 h-4 text-cyan-400" />
            </div>
            <div>
              <h2 id="targets-modal-title" className="text-sm font-bold text-white">
                Protected Upstream Targets (Multi-Site WAF)
              </h2>
              <p className="text-[11px] text-slate-400 font-mono">
                Add external or internal URLs to protect simultaneously via /t/&lt;slug&gt; or Host header
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Add New Target Form */}
        <form
          onSubmit={handleCreate}
          className="p-4 bg-slate-900/90 border-b border-slate-800 space-y-3 text-xs font-mono"
        >
          <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5">
            <div className="md:col-span-6">
              <label className="block text-[10px] uppercase text-slate-400 mb-1">
                Upstream URL to Protect *
              </label>
              <input
                ref={firstInputRef}
                type="url"
                required
                placeholder="https://lingual-web.onrender.com"
                value={baseUrl}
                onChange={(e) => handleUrlChange(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="md:col-span-3">
              <label className="block text-[10px] uppercase text-slate-400 mb-1">
                Route Slug (/t/slug) *
              </label>
              <input
                type="text"
                required
                placeholder="lingual-web"
                value={slug}
                onChange={(e) => {
                  setSlugTouched(true);
                  setSlug(e.target.value.toLowerCase());
                }}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="md:col-span-3">
              <label className="block text-[10px] uppercase text-slate-400 mb-1">
                Display Name
              </label>
              <input
                type="text"
                placeholder="Lingual Production"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2.5 pt-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <input
                type="text"
                placeholder="Host header (optional, e.g. app.local)"
                value={matchHost}
                onChange={(e) => setMatchHost(e.target.value)}
                className="w-56 px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 text-[11px] focus:outline-none focus:border-cyan-500"
              />
              <select
                value={wafOverride}
                onChange={(e) => setWafOverride(e.target.value)}
                className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 text-[11px] focus:outline-none focus:border-cyan-500"
                title="Per-target WAF policy override"
              >
                <option value="">WAF: Inherit Global</option>
                <option value="ACTIVE_BLOCKING">WAF: ACTIVE_BLOCKING</option>
                <option value="MONITOR_ONLY">WAF: MONITOR_ONLY</option>
              </select>
              <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={setAsDefault}
                  onChange={(e) => setSetAsDefault(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950"
                />
                <span>Set Primary</span>
              </label>
              <select
                aria-label="Per-target OpenAPI Schema policy"
                value={schemaMode}
                onChange={(e) => setSchemaMode(e.target.value as "" | "true" | "false")}
                className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 text-[11px] focus:outline-none focus:border-cyan-500"
                title="OpenAPI Schema Validation policy"
              >
                <option value="">Schema: Inherit Global</option>
                <option value="true">Schema: Enabled</option>
                <option value="false">Schema: Disabled</option>
              </select>
            </div>

            <button
              type="submit"
              disabled={isSubmitting || !baseUrl.trim()}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold transition disabled:opacity-50 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Target</span>
            </button>
          </div>
        </form>

        {/* Registered Targets Table */}
        <div className="flex-1 overflow-y-auto p-4 space-y-2 text-xs font-mono">
          {targets.map((item) => {
            const isOk = item.status === "ok";
            const isDisabled = !item.enabled || item.status === "disabled";
            const isEnvBuiltIn = item.source === "env";
            return (
              <div
                key={item.slug}
                className={`p-3 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 transition ${
                  item.is_default
                    ? "bg-slate-950/95 border-cyan-600/60 shadow-[0_0_12px_rgba(6,182,212,0.12)]"
                    : "bg-slate-950/60 border-slate-800/90"
                }`}
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-bold text-white text-xs">{item.name}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 text-[10px]">
                      {item.proxy_path}
                    </span>
                    {item.is_default && (
                      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-700/60 text-[10px] font-semibold">
                        <Star className="w-2.5 h-2.5 fill-cyan-400 text-cyan-400" />
                        Primary
                      </span>
                    )}
                    {isEnvBuiltIn && (
                      <span className="px-1.5 py-0.5 rounded bg-slate-800/80 text-slate-400 text-[10px]">
                        .env
                      </span>
                    )}
                    {item.waf_mode_override && (
                      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-purple-950/80 text-purple-300 border border-purple-700/50 text-[10px]">
                        <Shield className="w-2.5 h-2.5" />
                        {item.waf_mode_override}
                      </span>
                    )}
                    <span
                      className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                        isDisabled
                          ? "bg-slate-800 text-slate-400"
                          : isOk
                          ? "bg-emerald-950/60 text-emerald-400 border border-emerald-800/50"
                          : "bg-rose-950/60 text-rose-400 border border-rose-800/50"
                      }`}
                    >
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          isDisabled ? "bg-slate-500" : isOk ? "bg-emerald-400" : "bg-rose-500"
                        }`}
                      />
                      {isDisabled ? "Disabled" : isOk ? `${item.latency_ms}ms` : item.status}
                    </span>
                  </div>

                  <div className="text-[11px] text-slate-400 truncate">
                    Upstream: <span className="text-slate-200">{item.base_url}</span>
                    {item.match_host ? (
                      <span className="ml-2 text-amber-300">(Host: {item.match_host})</span>
                    ) : null}
                  </div>

                  <div className="text-[10px] text-slate-500 flex items-center gap-3">
                    <span>
                      Requests: <strong className="text-slate-300">{item.total_requests}</strong>
                    </span>
                    <span>
                      Attacks: <strong className="text-rose-400">{item.attacks_detected}</strong>
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => handleCopyGatewayPath(item)}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-[11px] cursor-pointer"
                    title={
                      item.match_host
                        ? `Copy WAF URL: ${buildTargetWafUrl(item)}`
                        : "Copy WAF-protected Gateway URL for Red Team / clients"
                    }
                  >
                    {copiedSlug === item.slug ? (
                      <Check className="w-3 h-3 text-emerald-400" />
                    ) : (
                      <Copy className="w-3 h-3 text-cyan-400" />
                    )}
                    <span>Copy WAF URL</span>
                  </button>

                  {!item.is_default && (
                    <button
                      type="button"
                      disabled={isSubmitting}
                      onClick={() => onManageTarget({ action: "set_default", slug: item.slug })}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-cyan-950/70 hover:bg-cyan-900/70 text-cyan-300 border border-cyan-800/60 text-[11px] cursor-pointer disabled:opacity-50"
                      title="Make this URL the primary default target for root / and /api/proxy"
                    >
                      <Star className="w-3 h-3" />
                      <span>Set Primary</span>
                    </button>
                  )}

                  {!isEnvBuiltIn && (
                    <>
                      <button
                        type="button"
                        disabled={isSubmitting}
                        onClick={() =>
                          onManageTarget({
                            action: "toggle_enabled",
                            slug: item.slug,
                            enabled: !item.enabled,
                          })
                        }
                        className={`p-1.5 rounded-lg border transition cursor-pointer disabled:opacity-50 ${
                          item.enabled
                            ? "bg-emerald-950/50 border-emerald-800/60 text-emerald-300 hover:bg-emerald-900/60"
                            : "bg-slate-800 border-slate-700 text-slate-400 hover:text-white"
                        }`}
                        title={item.enabled ? "Disable target" : "Enable target"}
                      >
                        <Power className="w-3.5 h-3.5" />
                      </button>

                      <button
                        type="button"
                        disabled={isSubmitting}
                        onClick={() => {
                          if (!confirmDeleteTarget(item.slug, item.base_url)) return;
                          void onManageTarget({ action: "delete", slug: item.slug });
                        }}
                        className="p-1.5 rounded-lg bg-rose-950/50 hover:bg-rose-900/60 text-rose-400 border border-rose-800/60 transition cursor-pointer disabled:opacity-50"
                        title="Remove target"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
