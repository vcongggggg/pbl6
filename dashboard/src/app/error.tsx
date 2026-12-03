"use client";

import React from "react";
import { AlertTriangle, RotateCcw } from "lucide-react";

interface ErrorBoundaryProps {
  error: Error & { digest?: string };
  reset: () => void;
}

export default function DashboardError({ error, reset }: ErrorBoundaryProps) {
  return (
    <div className="min-h-screen w-full bg-[#07090e] text-slate-100 flex items-center justify-center p-6 font-mono">
      <div className="max-w-lg w-full rounded-xl border border-rose-800/70 bg-slate-900/90 p-6 shadow-2xl space-y-4">
        <div className="flex items-center gap-3 text-rose-400">
          <AlertTriangle className="w-6 h-6 shrink-0" />
          <h2 className="text-base font-bold uppercase tracking-wider">
            SOC Dashboard Render Error
          </h2>
        </div>
        <p className="text-xs text-slate-300 leading-relaxed break-words">
          {error?.message || "An unexpected client-side error occurred while rendering telemetry."}
        </p>
        <button
          type="button"
          onClick={reset}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-purple-700 hover:bg-purple-600 text-white text-xs font-semibold transition cursor-pointer"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>Khôi phục giao diện</span>
        </button>
      </div>
    </div>
  );
}
