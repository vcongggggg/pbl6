"use client";

import React from "react";
import { ResponsiveContainer, PieChart, Pie, Cell, Tooltip } from "recharts";
import { AttackDistributionItem } from "@/types/dashboard";
import { PieChart as PieIcon } from "lucide-react";

interface AttackDistributionChartProps {
  data: AttackDistributionItem[];
  compact?: boolean;
}

export const AttackDistributionChart: React.FC<AttackDistributionChartProps> = ({
  data,
  compact = false,
}) => {
  const totalAttacks = data.reduce((acc, curr) => acc + curr.count, 0);

  return (
    <div
      className={
        compact
          ? "w-full h-full flex flex-col min-h-0 overflow-hidden"
          : "bg-slate-900/70 backdrop-blur-md border border-slate-800/80 rounded-xl p-5 shadow-lg flex flex-col h-[340px]"
      }
    >
      <div className={`flex items-center justify-between ${compact ? "mb-1.5" : "mb-2"}`}>
        <div className="flex items-center gap-2 min-w-0">
          <PieIcon className="w-3.5 h-3.5 text-purple-400 shrink-0" />
          <h2
            className={`${
              compact ? "text-xs" : "text-sm"
            } font-bold tracking-wider uppercase text-slate-200 font-mono truncate`}
          >
            Attack Distribution
          </h2>
        </div>
        <span className="text-[11px] text-slate-400 font-mono shrink-0">
          Total: <span className="text-white font-bold">{totalAttacks}</span>
        </span>
      </div>

      <div className={`flex-1 w-full flex items-center justify-center ${compact ? "min-h-[120px]" : "min-h-[190px]"}`}>
        {totalAttacks > 0 ? (
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={data}
                cx="50%"
                cy="50%"
                innerRadius={compact ? 38 : 55}
                outerRadius={compact ? 58 : 80}
                paddingAngle={4}
                dataKey="count"
              >
                {data.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} stroke="#090d16" strokeWidth={2} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  backgroundColor: "#090d16",
                  borderColor: "#334155",
                  borderRadius: "8px",
                  fontSize: "12px",
                  color: "#f8fafc",
                }}
                formatter={(val: any, _name: any, item: any) => [
                  `${val} (${item.payload.percentage}%)`,
                  item.payload.name,
                ]}
              />
            </PieChart>
          </ResponsiveContainer>
        ) : (
          <div className="text-center p-2">
            <div className="w-20 h-20 rounded-full border-4 border-dashed border-slate-800 flex items-center justify-center mx-auto mb-1.5 text-slate-600 font-mono text-[11px]">
              0 Attacks
            </div>
            <p className="text-[11px] text-slate-500 font-mono">No attack incidents detected yet.</p>
          </div>
        )}
      </div>

      {/* Legend Badges */}
      <div className="grid grid-cols-2 gap-x-3 gap-y-1 mt-1.5 pt-2 border-t border-slate-800/60 text-[11px] font-mono shrink-0">
        {data.map((item) => (
          <div key={item.key} className="flex items-center justify-between min-w-0 pr-1">
            <span className="flex items-center gap-1.5 text-slate-300 min-w-0 truncate">
              <span className="w-2 h-2 rounded-sm shrink-0" style={{ backgroundColor: item.color }} />
              <span className="truncate font-medium text-[11px]">{item.name}</span>
            </span>
            <span className="text-slate-400 font-semibold shrink-0 ml-1">
              {item.percentage}%
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};
