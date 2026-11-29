"use client";

import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid,
  Tooltip, ResponsiveContainer, ReferenceLine,
} from "recharts";
import type { RiskTrendPoint } from "@/types";

/** A point may carry an axis `label` and a tooltip `range` (dashboard RiskPanel fillTrendWeeks); otherwise the date. */
type TrendPoint = RiskTrendPoint & { label?: string; range?: string };

function CustomTooltip({ active, payload, label }: {
  active?: boolean;
  payload?: { name: string; value: number; color: string; payload?: TrendPoint }[];
  label?: string;
}) {
  if (!active || !payload?.length) return null;
  const total = payload.reduce((s, p) => s + p.value, 0);
  label = payload[0].payload?.range ?? label;
  return (
    <div
      className="px-4 py-3 text-sm"
      style={{
        background: "rgba(8,13,28,0.94)",
        border: "1px solid rgba(255,255,255,0.14)",
        borderRadius: "16px",
        boxShadow: "0 16px 48px rgba(0,0,0,0.55), 0 0 0 1px rgba(34,211,238,0.08)",
        backdropFilter: "blur(12px)",
      }}
    >
      <p className="font-bold text-slate-100 mb-2.5 text-xs uppercase tracking-wide">{label}</p>
      <div className="space-y-1.5">
        {payload.map(p => (
          <div key={p.name} className="flex items-center gap-2.5">
            <div className="w-0.5 h-4 rounded-full shrink-0" style={{ background: p.color }} />
            <span className="text-xs text-slate-400 w-16">{p.name}</span>
            <span className="font-black text-white tabular-nums ml-auto pl-3">{p.value}</span>
          </div>
        ))}
      </div>
      {total > 0 && (
        <div className="mt-2.5 pt-2.5 border-t border-white/10 flex items-center justify-between">
          <span className="text-xs text-slate-500">Total</span>
          <span className="text-xs font-black text-slate-200 tabular-nums">{total}</span>
        </div>
      )}
    </div>
  );
}

export default function RiskTrendChart({ data }: { data: TrendPoint[] }) {
  const labelled = data.some(d => d.label);
  if (!data.length) {
    return (
      <div className="flex flex-col items-center justify-center h-56 gap-3 text-gray-300">
        <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
          <polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>
        </svg>
        <p className="text-sm font-medium text-gray-400">No trend data yet</p>
      </div>
    );
  }

  const hasMedium = data.some(d => (d.medium_count ?? 0) > 0);
  const maxVal = Math.max(...data.map(d => Math.max(d.critical_count, d.high_count, d.medium_count ?? 0)));

  return (
    <ResponsiveContainer width="100%" height={252}>
      <AreaChart data={data} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
        <defs>
          <linearGradient id="gradMedium" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%"  stopColor="#f59e0b" stopOpacity={0.22} />
            <stop offset="95%" stopColor="#f59e0b" stopOpacity={0.01} />
          </linearGradient>
          <linearGradient id="gradHigh" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%"  stopColor="#f97316" stopOpacity={0.26} />
            <stop offset="95%" stopColor="#f97316" stopOpacity={0.01} />
          </linearGradient>
          <linearGradient id="gradCritical" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%"  stopColor="#7c3aed" stopOpacity={0.26} />
            <stop offset="95%" stopColor="#7c3aed" stopOpacity={0.01} />
          </linearGradient>
        </defs>

        <CartesianGrid strokeDasharray="2 4" stroke="rgba(255,255,255,0.08)" vertical={false} />

        {maxVal > 0 && (
          <ReferenceLine y={maxVal} stroke="rgba(255,255,255,0.16)" strokeDasharray="4 4" />
        )}

        <XAxis
          dataKey={labelled ? "label" : "date"}
          tick={{ fontSize: 11, fill: "#94a3b8", fontWeight: 500 }}
          tickLine={false}
          axisLine={false}
          interval="preserveStartEnd"
          minTickGap={18}
          tickFormatter={(v: string) => labelled ? v : v.slice(5)}
          dy={4}
        />
        <YAxis
          tick={{ fontSize: 10, fill: "#94a3b8", fontWeight: 500 }}
          tickLine={false}
          axisLine={false}
          allowDecimals={false}
          width={34}
        />
        <Tooltip content={<CustomTooltip />} cursor={{ stroke: "rgba(255,255,255,0.22)", strokeWidth: 1.5, strokeDasharray: "3 3" }} />

        {hasMedium && (
          <Area
            type="monotone" dataKey="medium_count" name="MEDIUM"
            stroke="#f59e0b" strokeWidth={1.5}
            fill="url(#gradMedium)"
            dot={false}
            activeDot={{ r: 4, fill: "#f59e0b", stroke: "#060b18", strokeWidth: 2 }}
          />
        )}
        <Area
          type="monotone" dataKey="high_count" name="HIGH"
          stroke="#f97316" strokeWidth={2.5}
          fill="url(#gradHigh)"
          dot={false}
          activeDot={{ r: 5, fill: "#f97316", stroke: "#060b18", strokeWidth: 2 }}
        />
        <Area
          type="monotone" dataKey="critical_count" name="CRITICAL"
          stroke="#7c3aed" strokeWidth={2.5}
          fill="url(#gradCritical)"
          dot={false}
          activeDot={{ r: 5, fill: "#7c3aed", stroke: "#060b18", strokeWidth: 2 }}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}
