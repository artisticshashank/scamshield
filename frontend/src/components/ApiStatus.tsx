"use client";

import { useEffect, useState } from "react";
import { API_BASE_URL } from "@/lib/scamshield";

type ApiHealth = {
  status?: string;
  version?: string;
  components?: Record<string, string>;
  persistence?: "supabase" | "memory";
};

type HealthState =
  | { kind: "checking" }
  | { kind: "offline" }
  | { kind: "online"; health: ApiHealth };

export function ApiStatus({ compact = false }: { compact?: boolean }) {
  const [state, setState] = useState<HealthState>({ kind: "checking" });

  useEffect(() => {
    let active = true;

    const check = async () => {
      const controller = new AbortController();
      const timeout = window.setTimeout(() => controller.abort(), 5000);
      try {
        const response = await fetch(API_BASE_URL + "/health", {
          cache: "no-store",
          signal: controller.signal,
        });
        if (!response.ok) throw new Error("Health endpoint returned HTTP " + response.status);
        const health = await response.json() as ApiHealth;
        if (active) setState({ kind: "online", health });
      } catch {
        if (active) setState({ kind: "offline" });
      } finally {
        window.clearTimeout(timeout);
      }
    };

    void check();
    const interval = window.setInterval(() => void check(), 30_000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  const components = state.kind === "online" ? state.health.components ?? {} : {};
  const coreReady = state.kind === "online" &&
    state.health.status === "ok" &&
    components.normalization === "available" &&
    components.rules === "available";
  const modelReady = components.ml === "available";
  const healthy = coreReady && modelReady;
  const persistence = state.kind === "online" ? state.health.persistence : undefined;
  const storageLabel = persistence === "supabase" ? "cloud history" : "local history";

  const label = state.kind === "checking"
    ? "Checking API"
    : state.kind === "offline"
      ? "API offline"
      : healthy
        ? "Operational · " + storageLabel
        : coreReady
          ? "Rules only · ML unavailable"
          : "API degraded";

  const dotClass = state.kind === "offline"
    ? "bg-rose-500"
    : state.kind === "checking"
      ? "bg-slate-400"
      : healthy
        ? "bg-emerald-500"
        : "bg-amber-500";
  const textClass = state.kind === "offline"
    ? "text-rose-700"
    : healthy
      ? "text-emerald-700"
      : state.kind === "checking"
        ? "text-slate-600"
        : "text-amber-700";

  return (
    <span
      role="status"
      aria-live="polite"
      title={state.kind === "online"
        ? [...Object.entries(components).map(([name, componentStatus]) => name + ": " + componentStatus), "persistence: " + (persistence ?? "unknown")].join(" · ")
        : label}
      className={compact
        ? "flex items-center gap-2 rounded-full border border-gray-200 bg-gray-100/80 px-3 py-2 text-[10px] font-bold uppercase tracking-widest"
        : "inline-flex items-center gap-2 rounded-full border border-gray-200 bg-gray-100/80 px-3 py-1.5 text-[11px] font-bold uppercase tracking-wider"}
    >
      <span className={"h-2 w-2 rounded-full " + dotClass} />
      <span className={textClass}>{compact
        ? state.kind === "checking" ? "Checking" : state.kind === "offline" ? "Offline" : healthy ? persistence === "supabase" ? "Cloud Ready" : "Local Mode" : "Degraded"
        : label}</span>
    </span>
  );
}
