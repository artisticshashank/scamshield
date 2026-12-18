"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { Shield, Target, History, Code, ShieldAlert } from "lucide-react";
import { API_BASE_URL } from "@/lib/scamshield";

export function Sidebar() {
  const pathname = usePathname();
  const [apiState, setApiState] = useState<"checking" | "online" | "offline">("checking");

  useEffect(() => {
    let active = true;
    const check = () => {
      fetch(`${API_BASE_URL}/health`, { cache: "no-store" })
        .then((res) => {
          if (active) setApiState(res.ok ? "online" : "offline");
        })
        .catch(() => {
          if (active) setApiState("offline");
        });
    };
    check();
    const timer = window.setInterval(check, 30_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  const navItems = [
    { name: "Scanner", href: "/scanner", icon: Target },
    { name: "History", href: "/history", icon: History },
    { name: "API Docs", href: "/api-docs", icon: Code },
    { name: "About", href: "/about", icon: ShieldAlert },
  ];

  return (
    <aside className="w-64 h-screen border-r border-slate-200/80 bg-white/95 backdrop-blur flex flex-col justify-between fixed left-0 top-0 z-50">
      <div>
        <Link href="/scanner" className="flex items-center gap-3 p-6 mb-2 group">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-slate-900 to-indigo-700 flex items-center justify-center shadow-sm group-hover:scale-105 transition-transform">
            <Shield className="w-5 h-5 text-white" />
          </div>
          <div>
            <h1 className="font-extrabold text-base tracking-tight text-slate-900 leading-tight">SCAMSHIELD</h1>
            <p className="text-[10px] text-indigo-600 font-mono tracking-widest font-bold uppercase mt-0.5">Threat Inspector</p>
          </div>
        </Link>

        <nav className="px-4 space-y-1">
          {navItems.map((item) => {
            const isActive = pathname === item.href || (item.href !== "/" && pathname.startsWith(item.href));
            const Icon = item.icon;
            return (
              <Link
                key={item.name}
                href={item.href}
                className={`flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-semibold transition-all ${
                  isActive
                    ? "bg-slate-900 text-white shadow-sm"
                    : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                }`}
              >
                <Icon className={`w-4 h-4 ${isActive ? "text-emerald-400" : "text-slate-500"}`} />
                {item.name}
              </Link>
            );
          })}
        </nav>
      </div>

      <div className="p-4 space-y-2 border-t border-slate-100">
        <div className="flex items-center justify-between px-3.5 py-2.5 bg-slate-50 rounded-xl border border-slate-200/80">
          <div className="flex items-center gap-2 text-[10px] font-bold text-slate-700 uppercase tracking-widest">
            <span
              className={`w-2 h-2 rounded-full ${
                apiState === "online"
                  ? "bg-emerald-500 shadow-[0_0_6px_rgba(16,185,129,0.65)] animate-pulse"
                  : apiState === "offline"
                    ? "bg-rose-500"
                    : "bg-slate-400"
              }`}
            />
            {apiState === "online" ? "Engine Live" : apiState === "offline" ? "Engine Offline" : "Connecting"}
          </div>
          <span className="text-[10px] font-mono text-slate-500">v1.0</span>
        </div>
        <p className="px-2 text-[10px] leading-4 text-slate-400 text-center">
          Links are never opened by the UI
        </p>
      </div>
    </aside>
  );
}
