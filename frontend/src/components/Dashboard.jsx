import React, { useEffect, useState, useMemo, useRef } from 'react';
import {
  Shield, Server, BarChart3, Activity, CheckCircle2,
  AlertTriangle, Target, List, Radio,
  AlertOctagon, PieChart, Search, Key, Droplets, Wifi,
  CalendarDays, Network, Terminal, FileText,
  ArrowRight, Globe, Zap, Eye, Cpu, ChevronRight,
  Scan, TrendingUp, TrendingDown, Layers, Cpu as CpuIcon,
  Clock, GitBranch, HardDrive, Users,
} from 'lucide-react';
import { apiUrl } from '../shared.js';

/* ───────────────────────────────────────────────────────────
   Mini sparkline SVG (trend indicator)
   ─────────────────────────────────────────────────────────── */
function MiniSpark({ data, color }) {
  if (!data?.length) return null;
  const max = Math.max(...data, 1);
  const min = Math.min(...data, 0);
  const rng = max - min || 1;
  const w = 48, h = 18, pad = 2;
  const hh = h - pad * 2;
  const xStep = w / (data.length - 1);
  const pts = data
    .map((d, i) => `${(i * xStep).toFixed(1)},${(pad + hh - ((d - min) / rng) * hh).toFixed(1)}`)
    .join(' ');
  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} className="shrink-0 opacity-40">
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

/* ───────────────────────────────────────────────────────────
   KPI Card — SOC-style metric card with icon, value, trend
   ─────────────────────────────────────────────────────────── */
function KpiCard({ label, value, icon: Icon, color, trend, variation, delay = 0 }) {
  const isUp = variation >= 0;
  return (
    <div
      className="soc-card p-4 group animate-slide-up"
      style={{ animationDelay: `${delay}ms`, animationFillMode: 'both' }}
    >
      {/* Top row: icon + label + sparkline */}
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center gap-2.5">
          <div
            className="p-2 rounded-sm border"
            style={{ borderColor: `${color}33`, background: `${color}08` }}
          >
            <Icon className="h-4 w-4" style={{ color }} />
          </div>
          <span className="text-[9px] text-[#5a6a7a] tracking-widest uppercase font-bold">
            {label}
          </span>
        </div>
        <MiniSpark data={trend} color={color} />
      </div>

      {/* Bottom row: value + variation */}
      <div className="flex items-end justify-between">
        <span
          className="soc-kpi"
          style={{ color, textShadow: `0 0 20px ${color}40` }}
        >
          {value}
        </span>
        <div className="flex items-center gap-1.5">
          {variation !== 0 && (
            <span
              className={`text-[10px] font-bold flex items-center gap-0.5 ${
                isUp ? 'text-[#00ff88]' : 'text-[#ff1a4f]'
              }`}
            >
              {isUp ? <TrendingUp className="h-3 w-3" /> : <TrendingDown className="h-3 w-3" />}
              {Math.abs(variation)}%
            </span>
          )}
          <span className="text-[8px] text-[#3a4a5a] tracking-widest uppercase">LIVE</span>
        </div>
      </div>

      {/* Hover accent bar */}
      <div
        className="absolute bottom-0 left-0 right-0 h-[2px] opacity-0 group-hover:opacity-100 transition-opacity duration-300"
        style={{ background: `linear-gradient(90deg, transparent, ${color}, transparent)` }}
      />
    </div>
  );
}

/* ───────────────────────────────────────────────────────────
   Donut chart — pure CSS conic gradient
   ─────────────────────────────────────────────────────────── */
function DonutChart({ entries, colors, size = 100 }) {
  const total = entries.reduce((a, [, c]) => a + c, 0) || 1;
  let cumulative = 0;
  const segments = entries.map(([label, count]) => {
    const pct = count / total;
    const start = cumulative;
    const end = cumulative + pct;
    cumulative = end;
    return { label, count, pct, start, end, color: colors[label] || '#3a4a5a' };
  });

  const conicStops = segments
    .map((s) => {
      const startPct = (s.start * 100).toFixed(1);
      const endPct = (s.end * 100).toFixed(1);
      return `${s.color} ${startPct}% ${endPct}%`;
    })
    .join(', ');

  return (
    <div className="flex items-center gap-3">
      <div
        className="shrink-0 rounded-full relative"
        style={{
          width: size,
          height: size,
          background: `conic-gradient(${conicStops})`,
          boxShadow: '0 0 20px rgba(0,0,0,0.4), inset 0 0 10px rgba(0,0,0,0.3)',
        }}
      >
        <div
          className="absolute rounded-full"
          style={{
            top: '20%',
            left: '20%',
            width: '60%',
            height: '60%',
            background: 'var(--soc-bg-secondary)',
            border: '1px solid var(--soc-border)',
          }}
        />
      </div>
      <div className="space-y-1.5">
        {segments.map((s) => (
          <div key={s.label} className="flex items-center gap-2 text-[10px]">
            <span
              className="w-2 h-2 rounded-sm shrink-0"
              style={{ background: s.color }}
            />
            <span className="text-[#8899aa] tracking-wider uppercase">{s.label}</span>
            <span className="font-bold text-[#e0e6ed]">{s.count}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────
   Microservice tool card
   ─────────────────────────────────────────────────────────── */
const MICROSERVICES = [
  { id: 'audit', mode: 'scan',       label: 'Network Scan',      icon: Search,   desc: 'Port scanning, service discovery, CVE & OSINT',         status: 'online' },
  { id: 'audit', mode: 'scan',       label: 'IP Recon',          icon: Globe,    desc: 'Geolocation, DNS, WHOIS & MITRE ATT&CK mapping',        status: 'online' },
  { id: 'audit', mode: 'bruteforce', label: 'Brute Force',       icon: Key,      desc: 'Authentication testing on exposed services',           status: 'online' },
  { id: 'audit', mode: 'sqlmap',     label: 'SQLMap Engine',     icon: Droplets, desc: 'SQL injection detection (error, time, boolean, union)', status: 'online' },
  { id: 'audit', mode: 'msf',        label: 'Metasploit',        icon: Terminal, desc: 'Exploitation modules & post-exploitation framework',   status: 'online' },
  { id: 'audit', mode: 'wifi',       label: 'Wi-Fi Scanner',     icon: Wifi,    desc: 'Wi-Fi network scanning & wired device discovery',      status: 'online' },
];

function ToolCard({ tool, onNavigate, index }) {
  const Icon = tool.icon;
  const isOnline = tool.status === 'online';
  return (
    <div
      className="soc-card p-4 cursor-pointer group animate-fade-in relative"
      style={{ animationDelay: `${index * 80}ms`, animationFillMode: 'both' }}
      onClick={() => onNavigate(tool.id, tool.mode)}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => { if (e.key === 'Enter') onNavigate(tool.id, tool.mode); }}
    >
      {/* Corner decoration */}
      <div className="corner-decor corner-decor-tl" style={{ borderColor: isOnline ? 'rgba(0,255,136,0.25)' : 'rgba(90,106,122,0.25)' }} />
      <div className="corner-decor corner-decor-br" style={{ borderColor: isOnline ? 'rgba(0,180,216,0.25)' : 'rgba(90,106,122,0.25)' }} />

      <div className="flex items-center gap-3 mb-3">
        <div
          className="p-2 rounded-sm border transition-colors"
          style={{
            borderColor: isOnline ? 'rgba(0,180,216,0.2)' : 'rgba(90,106,122,0.15)',
          }}
        >
          <Icon
            className="h-4 w-4 transition-colors"
            style={{
              color: isOnline ? 'var(--soc-accent-blue)' : 'var(--soc-text-dim)',
            }}
          />
        </div>
        <div className="flex-1 min-w-0">
          <span className="text-[11px] font-bold tracking-wider text-[#c0c0c0] block truncate">
            {tool.label}
          </span>
        </div>
        <span
          className={`soc-badge ${isOnline ? 'soc-badge--success' : ''} text-[8px] !px-2 !py-0.5`}
          style={!isOnline ? { borderColor: 'rgba(90,106,122,0.25)', color: '#5a6a7a' } : {}}
        >
          <span
            className={`w-1.5 h-1.5 rounded-sm ${isOnline ? 'bg-[#00ff88]' : 'bg-[#5a6a7a]'}`}
            style={isOnline ? { boxShadow: '0 0 6px rgba(0,255,136,0.5)' } : {}}
          />
          {isOnline ? 'ONLINE' : 'OFFLINE'}
        </span>
      </div>

      <p className="text-[10px] text-[#5a6a7a] leading-relaxed mb-3 min-h-[2.5em]">
        {tool.desc}
      </p>

      <div className="flex items-center justify-between">
        <span className="text-[8px] text-[#3a4a5a] tracking-widest uppercase font-semibold">
          MICROSERVICE
        </span>
        <ArrowRight className="h-3 w-3 text-[#00b4d8] transition-all opacity-0 group-hover:opacity-100 -translate-x-2 group-hover:translate-x-0" />
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────
   Severity Bar (horizontal gradient bar)
   ─────────────────────────────────────────────────────────── */
function SeverityBar({ severity, count, total, color }) {
  const pct = total > 0 ? (count / total) * 100 : 0;
  return (
    <div className="group">
      <div className="flex justify-between text-[10px] mb-1">
        <span className="text-[#8899aa] tracking-wider flex items-center gap-2">
          <span className="w-2 h-2 rounded-sm" style={{ background: color }} />
          {severity.toUpperCase()}
        </span>
        <span className="font-bold" style={{ color }}>
          {count}
          <span className="text-[#5a6a7a] font-normal ml-1">
            ({pct.toFixed(0)}%)
          </span>
        </span>
      </div>
      <div className="soc-progress" style={{ height: 6 }}>
        <div
          className="soc-progress-fill rounded-sm"
          style={{
            width: `${pct}%`,
            background: `linear-gradient(90deg, ${color}, ${color}cc)`,
            boxShadow: `0 0 8px ${color}60`,
            animation: 'none',
          }}
        />
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────
   MITRE Technique Bar
   ─────────────────────────────────────────────────────────── */
function MitreBar({ technique, count, maxCount }) {
  const pct = maxCount > 0 ? (count / maxCount) * 100 : 0;
  return (
    <div>
      <div className="flex justify-between text-[10px] mb-1">
        <span className="text-[#8899aa] truncate mr-2 tracking-wider text-[9px]">
          {technique}
        </span>
        <span className="font-bold shrink-0 text-[#00b4d8]">{count}</span>
      </div>
      <div className="soc-progress" style={{ height: 4 }}>
        <div
          className="rounded-sm"
          style={{
            width: `${pct}%`,
            height: '100%',
            background: 'linear-gradient(90deg, #00b4d8, #7c3aed)',
            boxShadow: '0 0 8px rgba(0,180,216,0.3)',
            transition: 'width 0.6s cubic-bezier(0.34, 1.56, 0.64, 1)',
          }}
        />
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────
   Status Badge for campaigns
   ─────────────────────────────────────────────────────────── */
function StatusBadge({ status }) {
  const config = {
    completed: { cls: 'soc-badge--success', label: 'COMPLETED' },
    running:   { cls: 'soc-badge--info',    label: 'RUNNING' },
    failed:    { cls: 'soc-badge--error',   label: 'FAILED' },
    pending:   { cls: 'soc-badge--warning', label: 'PENDING' },
  };
  const c = config[status] || { cls: '', label: status?.toUpperCase() || 'UNKNOWN' };
  return (
    <span className={`soc-badge ${c.cls} text-[8px] !px-2 !py-0.5`}>
      {status === 'running' && <span className="w-1.5 h-1.5 bg-[#00b4d8] rounded-sm" />}
      {c.label}
    </span>
  );
}

/* ───────────────────────────────────────────────────────────
   Log line (terminal-style)
   ─────────────────────────────────────────────────────────── */
function LogLine({ log, index }) {
  const isBlocked = log.decision === 'blocked';
  return (
    <div
      className="flex items-center gap-3 text-[11px] px-3 py-2 rounded-sm transition-all duration-200 hover:bg-[rgba(255,255,255,0.02)] animate-fade-in"
      style={{ animationDelay: `${index * 30}ms`, animationFillMode: 'both' }}
    >
      {/* Timestamp */}
      <span className="text-[#3a4a5a] shrink-0 font-mono text-[9px] w-14 text-right hidden sm:block">
        {log.timestamp ? new Date(log.timestamp).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }) : '--:--'}
      </span>

      {/* Decision dot */}
      <span
        className={`w-1.5 h-1.5 rounded-sm shrink-0 ${isBlocked ? 'bg-[#ff1a4f]' : 'bg-[#00ff88]'}`}
        style={isBlocked ? { boxShadow: '0 0 6px rgba(255,26,79,0.5)' } : { boxShadow: '0 0 6px rgba(0,255,136,0.5)' }}
      />

      {/* Action */}
      <span className="text-[#c0c0c0] truncate font-mono flex-1">
        {isBlocked ? '⛔' : '✓'} {log.action}
      </span>

      {/* Target */}
      {log.target && (
        <span className="text-[#5a6a7a] truncate hidden md:inline text-[10px]">
          → {log.target}
        </span>
      )}

      {/* Decision label */}
      <span
        className={`shrink-0 text-[9px] px-2 py-0.5 border tracking-wider font-bold rounded-sm ${
          isBlocked
            ? 'border-[rgba(255,26,79,0.3)] text-[#ff1a4f] bg-[rgba(255,26,79,0.06)]'
            : 'border-[rgba(0,255,136,0.3)] text-[#00ff88] bg-[rgba(0,255,136,0.06)]'
        }`}
      >
        {isBlocked ? 'BLOCKED' : 'ALLOWED'}
      </span>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────
   Skeleton loader
   ─────────────────────────────────────────────────────────── */
function DashboardSkeleton() {
  return (
    <div className="space-y-6 animate-fade-in">
      {/* Hero skeleton */}
      <div className="soc-card p-6">
        <div className="soc-skeleton !h-8 !w-72 mb-3" />
        <div className="soc-skeleton !h-4 !w-96 mb-4" />
        <div className="flex gap-4">
          <div className="soc-skeleton !h-3 !w-32" />
          <div className="soc-skeleton !h-3 !w-32" />
          <div className="soc-skeleton !h-3 !w-32" />
        </div>
      </div>

      {/* KPI skeletons */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
        {[...Array(6)].map((_, i) => (
          <div key={i} className="soc-card p-4">
            <div className="soc-skeleton !h-4 !w-20 mb-4" />
            <div className="soc-skeleton !h-8 !w-16 mb-2" />
            <div className="soc-skeleton !h-3 !w-12" />
          </div>
        ))}
      </div>

      {/* Tools skeleton */}
      <div className="soc-card p-5">
        <div className="soc-skeleton !h-4 !w-40 mb-6" />
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
          {[...Array(6)].map((_, i) => (
            <div key={i} className="soc-skeleton !h-28 !w-full" />
          ))}
        </div>
      </div>

      {/* Charts skeleton */}
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2 soc-card p-5">
          <div className="soc-skeleton !h-4 !w-48 mb-6" />
          <div className="space-y-4">
            {[...Array(4)].map((_, i) => (
              <div key={i}>
                <div className="soc-skeleton !h-3 !w-full mb-2" />
                <div className="soc-skeleton !h-4 !w-full" />
              </div>
            ))}
          </div>
        </div>
        <div className="soc-card p-5">
          <div className="soc-skeleton !h-4 !w-32 mb-6" />
          <div className="soc-skeleton !h-24 !w-24 rounded-full mx-auto mb-4" />
          <div className="soc-skeleton !h-3 !w-full mb-2" />
          <div className="soc-skeleton !h-3 !w-full mb-2" />
          <div className="soc-skeleton !h-3 !w-2/3" />
        </div>
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────
   Error state
   ─────────────────────────────────────────────────────────── */
function DashboardError({ error, onRetry }) {
  return (
    <div className="flex items-center justify-center min-h-[70vh]">
      <div className="text-center max-w-md soc-card p-8">
        <div className="mx-auto w-16 h-16 border border-[#ff1a4f] flex items-center justify-center mb-4 rounded-sm">
          <AlertOctagon className="h-8 w-8 text-[#ff1a4f]" />
        </div>
        <p className="text-sm font-bold text-[#ff1a4f] tracking-wider uppercase mb-1">
          CONNECTION::FAILED
        </p>
        <p className="text-xs text-[#5a6a7a] mb-2 font-mono">
          {error || 'Backend inaccessible'}
        </p>
        <div className="soc-divider--subtle my-4" style={{ height: 1, background: 'var(--soc-border)' }} />
        <p className="text-[10px] text-[#3a4a5a] mb-6">
          The dashboard could not reach the API. Verify that the backend is running and accessible.
        </p>
        <button onClick={onRetry} className="soc-btn soc-btn--primary text-xs">
          <Activity className="h-3.5 w-3.5" />
          RETRY CONNECTION
        </button>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════
   MAIN DASHBOARD COMPONENT
   ═══════════════════════════════════════════════════════════ */
export default function Dashboard({ onNavigate }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [activeServices, setActiveServices] = useState(null);
  const logsContainerRef = useRef(null);

  // ─── Fetch dashboard data ───
  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);

    fetch(`${apiUrl}/api/dashboard`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}: ${r.statusText}`);
        return r.json();
      })
      .then((d) => {
        if (!cancelled) {
          setData(d);
          setLoading(false);
        }
      })
      .catch((e) => {
        if (!cancelled) {
          setError(e.message);
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, []);

  // ─── Compute active services count from array ───
  useEffect(() => {
    if (!data) return;
    // data.active_services is an array of {name, status} objects; count how many are "ok"
    const svcArr = data.active_services;
    const count = Array.isArray(svcArr)
      ? svcArr.filter((s) => s?.status === 'ok').length
      : null;
    setActiveServices(count);
  }, [data]);

  // ─── Derived data ───
  const successRate = useMemo(() => {
    if (!data) return 0;
    const t = (data.allowed_count || 0) + (data.blocked_count || 0);
    return t > 0 ? Math.round(((data.allowed_count || 0) / t) * 100) : 0;
  }, [data]);

  const sevColors = useMemo(() => ({
    Critique: '#ff1a4f',
    Élevée: '#ff6600',
    Moyenne: '#ffaa00',
    Faible: '#00ff88',
    Inconnu: '#5a6a7a',
  }), []);

  const scanColors = useMemo(() => ({
    scan: '#ff1a4f',
    bruteforce: '#ffaa00',
    sqlmap: '#00b4d8',
    wifi: '#7c3aed',
    msf: '#ff6600',
  }), []);

  const scanLabels = useMemo(() => ({
    scan: 'SCAN',
    bruteforce: 'BRUTE',
    sqlmap: 'SQLi',
    wifi: 'Wi-Fi',
    msf: 'MSF',
  }), []);

  // ─── Trend data (API does not provide historical data yet) ───
  const genTrend = () => [];

  // ─── KPI definitions ───
  const kpiDefs = useMemo(() => {
    if (!data) return [];
    const sr = successRate;
    return [
      {
        label: 'SCOPES',
        value: data.total_scopes ?? 0,
        icon: Shield,
        color: '#ff1a4f',
        variation: 0,
      },
      {
        label: 'HOSTS',
        value: data.hosts_detected ?? 0,
        icon: Server,
        color: '#00b4d8',
        variation: 0,
      },
      {
        label: 'CAMPAIGNS',
        value: data.total_campaigns ?? 0,
        icon: BarChart3,
        color: '#7c3aed',
        variation: 0,
      },
      {
        label: 'REQUESTS',
        value: (data.total_requests || 0).toLocaleString(),
        icon: Activity,
        color: '#00ff88',
        variation: 0,
      },
      {
        label: 'SUCCESS RATE',
        value: `${sr}%`,
        icon: sr >= 75 ? CheckCircle2 : AlertTriangle,
        color: sr >= 75 ? '#00ff88' : '#ffaa00',
        variation: 0,
      },
      {
        label: 'SERVICES',
        value: activeServices ?? '--',
        icon: CpuIcon,
        color: '#00b4d8',
        variation: 0,
      },
    ];
  }, [data, successRate, activeServices]);

  // ─── Attach trend data to KPI defs ───
  const sparkKpis = useMemo(
    () => kpiDefs.map((k) => ({ ...k, trend: genTrend() })),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [kpiDefs]
  );

  // ─── Format helpers ───
  const formatShort = (iso) => {
    if (!iso) return '--';
    return new Date(iso).toLocaleDateString('fr-FR', {
      day: '2-digit',
      month: 'short',
    });
  };

  const formatFull = (iso) => {
    if (!iso) return '--';
    return new Date(iso).toLocaleDateString('fr-FR', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  };

  // ─── Loading state ───
  if (loading) {
    return <DashboardSkeleton />;
  }

  // ─── Error state ───
  if (error || !data) {
    return (
      <DashboardError
        error={error}
        onRetry={() => {
          setLoading(true);
          setError(null);
          fetch(`${apiUrl}/api/dashboard`)
            .then((r) => r.json())
            .then((d) => { setData(d); setLoading(false); })
            .catch((e) => { setError(e.message); setLoading(false); });
        }}
      />
    );
  }

  // ─── Destructure data ───
  const sevEntries = Object.entries(data.by_severity || {});
  const scanEntries = Object.entries(data.scan_types_count || {});
  const techniques = data.by_technique || [];
  const maxTech = Math.max(...techniques.map((t) => t.count), 1);
  const campaigns = data.recent_campaigns || [];
  const logs = data.recent_logs || [];
  const totalSev = sevEntries.reduce((a, [, c]) => a + c, 0);

  /* ════════════════════════════════════════════════════════
     RENDER
     ════════════════════════════════════════════════════════ */
  return (
    <div className="space-y-6 animate-fade-in">

      {/* ════════════════════════════════════════════════════
          HERO SECTION
          ════════════════════════════════════════════════════ */}
      <div className="soc-card p-6 relative overflow-hidden">
        {/* Decorative gradient orbs */}
        <div
          className="absolute -top-20 -right-20 w-64 h-64 rounded-full opacity-[0.04] pointer-events-none"
          style={{ background: 'radial-gradient(circle, #ff1a4f, transparent 70%)' }}
        />
        <div
          className="absolute -bottom-20 -left-20 w-64 h-64 rounded-full opacity-[0.04] pointer-events-none"
          style={{ background: 'radial-gradient(circle, #00b4d8, transparent 70%)' }}
        />

        <div className="relative z-10">
          {/* Title row */}
          <div className="flex items-center justify-between flex-wrap gap-4">
            <div>
              <h1 className="text-xl font-bold tracking-[0.2em] uppercase glow-red font-display">
                SYSTEM::DASHBOARD
              </h1>
              <p className="text-[11px] text-[#5a6a7a] tracking-widest mt-1 font-mono">
                CYBERSECURITY OSINT PLATFORM — REAL-TIME MONITORING
              </p>
            </div>

            {/* Global status bar */}
            <div className="flex items-center gap-4 text-[9px]">
              <span className="flex items-center gap-1.5 text-[#00ff88]">
                <span
                  className="w-2 h-2 rounded-sm"
                  style={{
                    background: '#00ff88',
                    boxShadow: '0 0 8px rgba(0,255,136,0.6)',
                  }}
                />
                <span className="font-bold tracking-wider">SYSTEM::ONLINE</span>
              </span>
              <span className="text-[#3a4a5a]">|</span>
              <span className="flex items-center gap-1.5 text-[#e0e6ed]">
                <Layers className="h-3 w-3 text-[#00b4d8]" />
                <span className="tracking-wider">
                  <span className="text-[#00b4d8] font-bold">{activeServices ?? '--'}</span>
                  {' '}SERVICES
                </span>
              </span>
              <span className="text-[#3a4a5a]">|</span>
              <span className="flex items-center gap-1.5 text-[#e0e6ed]">
                <HardDrive className="h-3 w-3 text-[#7c3aed]" />
                <span className="tracking-wider">
                  <span className="text-[#7c3aed] font-bold">{data.total_campaigns ?? 0}</span>
                  {' '}CAMPAIGNS
                </span>
              </span>
            </div>
          </div>

          {/* Bottom stats bar */}
          <div className="mt-4 pt-4 border-t border-[rgba(255,255,255,0.04)]">
            <div className="flex items-center gap-6 text-[10px] text-[#5a6a7a] flex-wrap">
              <span className="flex items-center gap-1.5">
                <Clock className="h-3 w-3" />
                Last update: {data.last_update ? formatFull(data.last_update) : 'realtime'}
              </span>
              <span className="flex items-center gap-1.5">
                <Activity className="h-3 w-3 text-[#00ff88]" />
                Success rate:
                <span className={`font-bold ${successRate >= 75 ? 'text-[#00ff88]' : 'text-[#ffaa00]'}`}>
                  {successRate}%
                </span>
              </span>
              <span className="flex items-center gap-1.5">
                <Users className="h-3 w-3" />
                {data.allowed_count ?? 0} allowed / {data.blocked_count ?? 0} blocked
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* ════════════════════════════════════════════════════
          KPI CARDS GRID (6 cards)
          ════════════════════════════════════════════════════ */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
        {sparkKpis.map((k, i) => (
          <KpiCard key={k.label} {...k} delay={i * 80} />
        ))}
      </div>

      {/* ════════════════════════════════════════════════════
          MICROSERVICES / TOOLS GRID
          ════════════════════════════════════════════════════ */}
      <div>
        <div className="flex items-center gap-3 mb-4">
          <div className="h-px flex-1 bg-gradient-to-r from-[rgba(255,26,79,0.3)] to-transparent" />
          <span className="text-[10px] font-bold tracking-[0.2em] text-[#5a6a7a] uppercase flex items-center gap-2">
            <Zap className="h-3.5 w-3.5 text-[#ff1a4f]" />
            MICROSERVICES :: AVAILABLE
          </span>
          <div className="h-px flex-1 bg-gradient-to-l from-[rgba(0,180,216,0.3)] to-transparent" />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
          {MICROSERVICES.map((tool, i) => (
            <ToolCard key={`${tool.mode}-${i}`} tool={tool} onNavigate={onNavigate} index={i} />
          ))}
        </div>
      </div>

      {/* ════════════════════════════════════════════════════
          CHARTS ROW
          ════════════════════════════════════════════════════ */}
      <div className="grid gap-4 lg:grid-cols-3">

        {/* ─── Vulnerabilities by Severity (col-span-2) ─── */}
        <div className="lg:col-span-2 soc-card p-5">
          <div className="flex items-center gap-2 mb-5">
            <div className="p-1.5 rounded-sm border border-[rgba(255,26,79,0.2)]">
              <PieChart className="h-3.5 w-3.5 text-[#ff1a4f]" />
            </div>
            <span className="text-[10px] font-bold tracking-[0.15em] text-[#5a6a7a] uppercase">
              Vulnerabilities by Severity
            </span>
            {totalSev > 0 && (
              <span className="text-[9px] text-[#3a4a5a] ml-auto">
                {totalSev} total
              </span>
            )}
          </div>

          {sevEntries.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-10 text-[#3a4a5a]">
              <AlertTriangle className="h-6 w-6 mb-2" />
              <p className="text-xs tracking-wider">NO VULNERABILITY DATA</p>
            </div>
          ) : (
            <div className="space-y-4">
              {sevEntries.map(([severity, count]) => (
                <SeverityBar
                  key={severity}
                  severity={severity}
                  count={count}
                  total={totalSev}
                  color={sevColors[severity] || '#5a6a7a'}
                />
              ))}
            </div>
          )}
        </div>

        {/* ─── Scan Types (donut) ─── */}
        <div className="soc-card p-5">
          <div className="flex items-center gap-2 mb-5">
            <div className="p-1.5 rounded-sm border border-[rgba(0,180,216,0.2)]">
              <Radio className="h-3.5 w-3.5 text-[#00b4d8]" />
            </div>
            <span className="text-[10px] font-bold tracking-[0.15em] text-[#5a6a7a] uppercase">
              Scan Types
            </span>
          </div>

          {scanEntries.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-10 text-[#3a4a5a]">
              <AlertTriangle className="h-6 w-6 mb-2" />
              <p className="text-xs tracking-wider">NO SCAN DATA</p>
            </div>
          ) : (
            <div className="flex flex-col items-center">
              <DonutChart
                entries={scanEntries}
                colors={scanColors}
                size={80}
              />
              <div className="mt-2 w-full space-y-1">
                {scanEntries.map(([type, count]) => {
                  const total = scanEntries.reduce((a, [, c]) => a + c, 0) || 1;
                  return (
                    <div key={type} className="flex items-center justify-between text-[10px]">
                      <span className="flex items-center gap-2 text-[#8899aa]">
                        <span className="w-2 h-2 rounded-sm" style={{ background: scanColors[type] || '#5a6a7a' }} />
                        {scanLabels[type] || type.toUpperCase()}
                      </span>
                      <span className="font-bold text-[#e0e6ed]">{count}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* ════════════════════════════════════════════════════
          MITRE ATT&CK TECHNIQUES
          ════════════════════════════════════════════════════ */}
      {techniques.length > 0 && (
        <div className="soc-card p-5">
          <div className="flex items-center gap-2 mb-5">
            <div className="p-1.5 rounded-sm border border-[rgba(0,180,216,0.2)]">
              <Target className="h-3.5 w-3.5 text-[#00b4d8]" />
            </div>
            <span className="text-[10px] font-bold tracking-[0.15em] text-[#5a6a7a] uppercase">
              MITRE ATT&CK Techniques
            </span>
            <span className="text-[9px] text-[#3a4a5a] ml-auto">
              TOP {Math.min(techniques.length, 8)}
            </span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {techniques.slice(0, 8).map((t, i) => (
              <MitreBar key={i} technique={t.technique} count={t.count} maxCount={maxTech} />
            ))}
          </div>
        </div>
      )}

      {/* ════════════════════════════════════════════════════
          RECENT CAMPAIGNS (table-like)
          ════════════════════════════════════════════════════ */}
      <div className="soc-card p-5">
        <div className="flex items-center gap-2 mb-4">
          <div className="p-1.5 rounded-sm border border-[rgba(0,255,136,0.2)]">
            <CalendarDays className="h-3.5 w-3.5 text-[#00ff88]" />
          </div>
          <span className="text-[10px] font-bold tracking-[0.15em] text-[#5a6a7a] uppercase">
            Recent Campaigns
          </span>
          <span className="text-[9px] text-[#3a4a5a] ml-auto">
            {campaigns.length} {campaigns.length > 1 ? 'entries' : 'entry'}
          </span>
        </div>

        {campaigns.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-8 text-[#3a4a5a]">
            <FileText className="h-6 w-6 mb-2" />
            <p className="text-xs tracking-wider">NO CAMPAIGNS FOUND</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="soc-table min-w-[600px]">
              <thead>
                <tr>
                  <th style={{ width: 10 }} />
                  <th>Name</th>
                  <th>Targets</th>
                  <th>MITRE</th>
                  <th>Status</th>
                  <th>Date</th>
                  <th style={{ width: 20 }} />
                </tr>
              </thead>
              <tbody>
                {campaigns.map((c, i) => {
                  const targets = Array.isArray(c.targets)
                    ? c.targets.join(', ')
                    : c.target || '--';
                  const mitre = c.mitre_techniques || [];
                  return (
                    <tr
                      key={c.id || i}
                      className="cursor-pointer transition-all duration-200"
                      onClick={() => onNavigate('campaigns', c.id)}
                    >
                      {/* Status dot */}
                      <td>
                        <span
                          className={`block w-1.5 h-1.5 rounded-sm ${
                            c.status === 'completed' ? 'bg-[#00ff88]' :
                            c.status === 'failed' ? 'bg-[#ff1a4f]' :
                            c.status === 'running' ? 'bg-[#00b4d8]' :
                            'bg-[#ffaa00]'
                          }`}
                          style={c.status === 'completed' ? { boxShadow: '0 0 6px rgba(0,255,136,0.5)' } : {}}
                        />
                      </td>
                      <td className="font-bold text-[#e0e6ed] text-[11px]">
                        {c.name || 'Untitled Campaign'}
                      </td>
                      <td className="text-[#8899aa] text-[10px] max-w-[160px] truncate">
                        {targets}
                      </td>
                      <td>
                        {mitre.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {mitre.slice(0, 2).map((m, idx) => (
                              <span
                                key={idx}
                                className="soc-tag soc-tag--blue text-[8px] !px-1.5 !py-0.5"
                              >
                                {m.id || m.name || m}
                              </span>
                            ))}
                            {mitre.length > 2 && (
                              <span className="text-[8px] text-[#3a4a5a]">+{mitre.length - 2}</span>
                            )}
                          </div>
                        ) : (
                          <span className="text-[#3a4a5a] text-[9px]">—</span>
                        )}
                      </td>
                      <td>
                        <StatusBadge status={c.status} />
                      </td>
                      <td className="text-[#5a6a7a] text-[10px] whitespace-nowrap">
                        {formatShort(c.created_at)}
                      </td>
                      <td>
                        <ChevronRight className="h-3 w-3 text-[#3a4a5a] opacity-0 group-hover:opacity-100 transition-opacity" />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* ════════════════════════════════════════════════════
          ACTIVITY LOG (terminal-style)
          ════════════════════════════════════════════════════ */}
      <div className="soc-terminal">
        {/* Terminal header */}
        <div className="soc-terminal-header">
          <span className="soc-terminal-dot soc-terminal-dot--red" />
          <span className="soc-terminal-dot soc-terminal-dot--yellow" />
          <span className="soc-terminal-dot soc-terminal-dot--green" />
          <span className="soc-terminal-title flex items-center gap-2">
            <Terminal className="h-3 w-3" />
            ACTIVITY LOG
          </span>
          <div className="ml-auto flex items-center gap-3 text-[9px]">
            <span className="flex items-center gap-1 text-[#00ff88]">
              <span className="w-1.5 h-1.5 bg-[#00ff88] rounded-sm" />
              {' '}{data.allowed_count ?? 0} ALLOWED
            </span>
            <span className="flex items-center gap-1 text-[#ff1a4f]">
              <span className="w-1.5 h-1.5 bg-[#ff1a4f] rounded-sm" />
              {' '}{data.blocked_count ?? 0} BLOCKED
            </span>
            <span className="text-[#3a4a5a]">
              {logs.length} events
            </span>
          </div>
        </div>

        {/* Terminal body */}
        <div
          ref={logsContainerRef}
          className="soc-terminal-body max-h-[300px]"
        >
          {logs.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-6 text-[#3a4a5a]">
              <Terminal className="h-5 w-5 mb-2" />
              <p className="text-xs tracking-wider">NO ACTIVITY LOGGED</p>
              <p className="text-[9px] mt-1">Waiting for events...</p>
            </div>
          ) : (
            <div className="space-y-0.5">
              {logs.slice(0, 50).map((log, idx) => (
                <LogLine key={idx} log={log} index={idx} />
              ))}
            </div>
          )}

          {/* Cursor blink when empty */}
          {logs.length > 0 && (
            <div className="flex items-center gap-2 px-3 py-1.5 text-[#3a4a5a] text-[10px] font-mono">
              <span className="text-[#00ff88]">$</span>
              <span>▌</span>
            </div>
          )}
        </div>
      </div>

    </div>
  );
}
