import React, { useEffect, useState, useMemo } from 'react';
import {
  Shield, Server, BarChart3, Activity, CheckCircle2,
  AlertTriangle, Target, List, Radio,
  AlertOctagon, PieChart, Search, Key, Droplets, Wifi, Globe, Zap,
  CalendarDays, Network, ShieldAlert, Terminal, Eye, FileText,
  ArrowRight
} from 'lucide-react';
import { apiUrl } from '../shared.js';

function genSpark(base) {
  const pts = [];
  let v = Math.max(2, base * (0.3 + Math.random() * 0.3));
  for (let i = 0; i < 8; i++) {
    v = Math.max(2, v + (Math.random() - 0.5) * base * 0.5);
    pts.push(Math.round(v));
  }
  return pts;
}

function SparkLine({ data, color, height = 28, width = 80 }) {
  const max = Math.max(...data, 1);
  const min = Math.min(...data, 0);
  const rng = max - min || 1;
  const pad = 2;
  const hh = height - pad * 2;
  const xStep = width / (data.length - 1);
  const pts = data.map((d, i) =>
    `${(i * xStep).toFixed(1)},${(pad + hh - ((d - min) / rng) * hh).toFixed(1)}`
  ).join(' ');
  const area = `M0,${height - pad} ${pts} ${((data.length - 1) * xStep).toFixed(1)},${height - pad} Z`;
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="shrink-0">
      <defs>
        <linearGradient id={`sparkGrad-${color.replace('#', '')}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.25" />
          <stop offset="100%" stopColor={color} stopOpacity="0.02" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#sparkGrad-${color.replace('#', '')})`} />
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx={pts.split(' ').pop().split(',')[0]} cy={pts.split(' ').pop().split(',')[1]} r="1.5" fill={color} />
    </svg>
  );
}

function BarChart({ data, colors, height = 200 }) {
  const [anim, setAnim] = useState(false);
  useEffect(() => { const t = setTimeout(() => setAnim(true), 200); return () => clearTimeout(t); }, []);
  const max = Math.max(...data.map(([, v]) => v), 1);
  const gap = 12;
  const barW = Math.max(8, (100 - gap * (data.length + 1)) / data.length);
  const baseH = height - 24;
  return (
    <div className="relative" style={{ height }}>
      <svg width="100%" height={height} viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" className="overflow-visible">
        {data.map(([label, val], i) => {
          const pct = val / max;
          const barH = pct * baseH;
          const x = gap + i * (barW + gap);
          const y = anim ? baseH - barH : baseH;
          return (
            <g key={label}>
              <rect
                x={x} y={y} width={barW} height={anim ? barH : 0}
                fill={colors[label] || '#64748b'}
                rx="3" ry="3"
                style={{ transition: 'all 0.8s cubic-bezier(0.34, 1.56, 0.64, 1)' }}
              />
              <text
                x={x + barW / 2} y={y - 6}
                textAnchor="middle" fill="#1e3c72"
                fontSize="4" fontFamily="Segoe UI, sans-serif"
                style={{ opacity: anim ? 1 : 0, transition: 'opacity 0.4s ease 0.6s' }}
              >
                {val}
              </text>
              <text
                x={x + barW / 2} y={height - 4}
                textAnchor="middle" fill="#666"
                fontSize="3" fontFamily="Segoe UI, sans-serif"
              >
                {label.length > 8 ? label.slice(0, 6) + '…' : label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function DonutChart({ data, colors, labels }) {
  const [anim, setAnim] = useState(false);
  useEffect(() => { const t = setTimeout(() => setAnim(true), 300); return () => clearTimeout(t); }, []);
  const total = data.reduce((a, [, v]) => a + v, 0) || 1;
  const r = 36;
  const circ = 2 * Math.PI * r;
  const cx = 50; const cy = 50;
  let offset = 0;
  const segs = data.map(([type, count]) => {
    const pct = count / total;
    const len = pct * circ;
    const s = { type, count, pct: +(pct * 100).toFixed(0), color: colors[type] || '#64748b', label: labels[type] || type, len, offset };
    offset += len;
    return s;
  });
  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 100 100" className="w-36 h-36 -rotate-90">
        {segs.map((s) => (
          <circle
            key={s.type}
            cx={cx} cy={cy} r={r}
            fill="none"
            stroke={s.color}
            strokeWidth="10"
            strokeDasharray={anim ? `${s.len} ${circ - s.len}` : `0 ${circ}`}
            strokeDashoffset={-s.offset}
            strokeLinecap="round"
            style={{ transition: 'stroke-dasharray 1s cubic-bezier(0.34, 1.56, 0.64, 1), stroke-dashoffset 1s cubic-bezier(0.34, 1.56, 0.64, 1)' }}
          />
        ))}
      </svg>
      <div className="flex flex-wrap justify-center gap-3 mt-3">
        {segs.map((s) => (
          <div key={s.type} className="flex items-center gap-1.5 text-xs">
            <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ background: s.color }} />
            <span className="text-[#666]">{s.label}</span>
            <span className="text-[#1e3c72] font-bold">{s.pct}%</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// Outils disponibles avec leurs icônes et couleurs
const TOOLS = [
  { id: 'audit', mode: 'scan', label: 'Scan & Découverte', icon: Search, color: 'blue', desc: 'Scan de ports, services, CVE, géolocalisation, DNS, WHOIS et mapping MITRE', badge: 'Basique' },
  { id: 'audit', mode: 'bruteforce', label: 'Audit d\'Accès', icon: Key, color: 'orange', desc: 'Tests d\'authentification par force brute sur services exposés', badge: 'Avancé' },
  { id: 'audit', mode: 'sqlmap', label: 'sqlmap', icon: Droplets, color: 'purple', desc: 'Détection de vulnérabilités SQLi (error-based, time, boolean, union)', badge: 'Avancé' },
  { id: 'audit', mode: 'wifi', label: 'Wi-Fi & Filaire', icon: Wifi, color: 'green', desc: 'Scan des réseaux Wi-Fi et découverte de périphériques filaires', badge: 'Basique' },
];

const BADGE_CLASSES = {
  'Basique': 'badge-basic',
  'Avancé': 'badge-advanced',
  'Expert': 'badge-expert',
};

export default function Dashboard({ onNavigate }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    fetch(`${apiUrl}/api/dashboard`)
      .then(r => r.json())
      .then(d => { if (!cancelled) { setData(d); setLoading(false); } })
      .catch(e => { if (!cancelled) { setError(e.message); setLoading(false); } });
    return () => { cancelled = true; };
  }, []);

  const sevColors = {
    Critique: '#dc3545', Élevée: '#fd7e14',
    Moyenne: '#ffc107', Faible: '#28a745',
    Inconnu: '#6c757d',
  };
  const scanColors = { scan: '#667eea', bruteforce: '#f5576c', sqlmap: '#a855f7' };
  const scanLabels = { scan: 'Scan', bruteforce: 'Brute-force', sqlmap: 'SQLMap' };

  const successRate = useMemo(() => {
    const t = data ? data.allowed_count + data.blocked_count : 0;
    return t > 0 ? Math.round((data.allowed_count / t) * 100) : 0;
  }, [data]);

  const kpiDefs = useMemo(() => {
    if (!data) return [];
    return [
      { label: 'Scopes autorisés', value: data.total_scopes, icon: Shield, color: '#667eea', css: 'blue' },
      { label: 'Hôtes détectés', value: data.hosts_detected, icon: Server, color: '#11998e', css: 'green' },
      { label: 'Campagnes', value: data.total_campaigns, icon: BarChart3, color: '#4facfe', css: 'purple' },
      { label: 'Requêtes', value: (data.total_requests || 0).toLocaleString(), icon: Activity, color: '#f093fb', css: 'orange' },
      { label: 'Succès', value: `${successRate}%`, icon: successRate >= 75 ? CheckCircle2 : AlertTriangle, color: successRate >= 75 ? '#28a745' : '#dc3545', css: successRate >= 75 ? 'green' : 'red' },
    ];
  }, [data, successRate]);

  const sparkData = useMemo(() => kpiDefs.map(k => ({ ...k, spark: genSpark(typeof k.value === 'number' ? k.value : successRate) })), [kpiDefs, successRate]);

  const formatShort = (iso) => {
    if (!iso) return '—';
    return new Date(iso).toLocaleDateString('fr-FR', { day: '2-digit', month: 'short' });
  };

  // Tool click handler
  const handleToolClick = (tool) => {
    onNavigate(tool.id, tool.mode);
  };

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="flex items-center gap-3 mb-1">
          <div className="skeleton h-12 w-12 rounded-xl" />
          <div><div className="skeleton h-7 w-56 mb-1" /><div className="skeleton h-4 w-36" /></div>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-4">
          {[...Array(5)].map((_, i) => (
            <div key={i} className="bg-white rounded-xl p-5 shadow-sm"><div className="skeleton h-12 w-12 rounded-lg mb-3" /><div className="skeleton h-8 w-20 mb-2" /><div className="skeleton h-4 w-24" /></div>
          ))}
        </div>
        <div className="grid gap-6 lg:grid-cols-2">
          {[...Array(2)].map((_, i) => (
            <div key={i} className="bg-white rounded-xl p-5 shadow-sm"><div className="skeleton h-5 w-40 mb-6" /><div className="skeleton h-44 w-full rounded-lg" /></div>
          ))}
        </div>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="text-center max-w-md bg-white rounded-xl shadow-sm p-8">
          <div className="mx-auto w-16 h-16 rounded-xl bg-[#f8d7da] flex items-center justify-center mb-4">
            <AlertOctagon className="h-8 w-8 text-[#721c24]" />
          </div>
          <p className="text-sm font-semibold text-[#1e3c72] mb-1">Impossible de charger les données</p>
          <p className="text-xs text-[#666] mb-4">{error || 'Backend inaccessible'}</p>
          <button onClick={() => window.location.reload()} className="btn-secondary text-xs">Réessayer</button>
        </div>
      </div>
    );
  }

  const sevEntries = Object.entries(data.by_severity);
  const scanEntries = Object.entries(data.scan_types_count || {});
  const techniques = data.by_technique || [];
  const maxTech = Math.max(...techniques.map(t => t.count), 1);
  const campaigns = data.recent_campaigns || [];
  const logs = data.recent_logs || [];

  return (
    <div className="space-y-8 animate-fadeInUp">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-white mb-1">Tableau de Bord</h1>
        <p className="text-sm text-white/60">Vue d'ensemble de la plateforme d'audit réseau</p>
      </div>

      {/* Stats Cards */}
      <div className="stats-grid">
        {sparkData.map((k) => {
          const Icon = k.icon;
          return (
            <div key={k.label} className="stat-card card-hover">
              <div className={`stat-icon ${k.css}`}>
                <Icon className="h-6 w-6" />
              </div>
              <div className="stat-info">
                <h3>{k.value}</h3>
                <p>{k.label}</p>
              </div>
            </div>
          );
        })}
      </div>

      {/* Outils disponibles */}
      <div>
        <h2 className="section-title">🔧 Outils disponibles</h2>
        <div className="tools-grid">
          {TOOLS.map((tool) => {
            const Icon = tool.icon;
            return (
              <div key={tool.mode} className="tool-card" onClick={() => handleToolClick(tool)}>
                <div className="tool-header">
                  <div className={`tool-icon-box ${tool.color}`}>
                    <Icon className="h-5 w-5" />
                  </div>
                  <h3>{tool.label}</h3>
                </div>
                <p>{tool.desc}</p>
                <div className="flex items-center justify-between mt-3 gap-2">
                  <span className={`badge ${BADGE_CLASSES[tool.badge]}`}>{tool.badge}</span>
                  <button className="btn-primary text-xs !py-1.5 !px-3">
                    Lancer <ArrowRight className="h-3 w-3" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Actions rapides et Graphiques */}
      <div className="grid gap-6 lg:grid-cols-3">
        {/* Quick Actions */}
        <div className="lg:col-span-1 quick-actions">
          <h2>⚡ Actions rapides</h2>
          <div className="action-list">
            <a href="#" className="action-item" onClick={(e) => { e.preventDefault(); onNavigate('automation'); }}>
              <div className="action-icon">
                <Zap className="h-4 w-4" />
              </div>
              <div className="action-text">
                <h4>Automatisation</h4>
                <p>Workflows automatisés</p>
              </div>
            </a>
            <a href="#" className="action-item" onClick={(e) => { e.preventDefault(); onNavigate('audit'); }}>
              <div className="action-icon">
                <Network className="h-4 w-4" />
              </div>
              <div className="action-text">
                <h4>Nouvel audit</h4>
                <p>Lancer un scan ou test</p>
              </div>
            </a>
            <a href="#" className="action-item" onClick={(e) => { e.preventDefault(); onNavigate('audit'); }}>
              <div className="action-icon">
                <FileText className="h-4 w-4" />
              </div>
              <div className="action-text">
                <h4>Rapports</h4>
                <p>Générer des rapports d'audit</p>
              </div>
            </a>
          </div>
        </div>

        {/* Vulnérabilités Chart */}
        <div className="lg:col-span-2 bg-white rounded-xl p-5 shadow-sm">
          <div className="flex items-center gap-2 mb-4">
            <div className="p-1.5 rounded-lg bg-[#f8d7da]">
              <PieChart className="h-4 w-4 text-[#721c24]" />
            </div>
            <h3 className="text-sm font-bold text-[#1e3c72] uppercase tracking-wider">Vulnérabilités par Criticité</h3>
          </div>
          <BarChart data={sevEntries} colors={sevColors} height={200} />
        </div>
      </div>

      {/* Types de scan + MITRE */}
      <div className="grid gap-6 lg:grid-cols-5">
        <div className="lg:col-span-2 bg-white rounded-xl p-5 shadow-sm">
          <div className="flex items-center gap-2 mb-4">
            <div className="p-1.5 rounded-lg bg-[#d1ecf1]">
              <Radio className="h-4 w-4 text-[#0c5460]" />
            </div>
            <h3 className="text-sm font-bold text-[#1e3c72] uppercase tracking-wider">Types de Scan</h3>
          </div>
          {scanEntries.length === 0 ? (
            <p className="text-sm text-[#666] text-center py-8">Aucun scan enregistré</p>
          ) : (
            <DonutChart data={scanEntries} colors={scanColors} labels={scanLabels} />
          )}
        </div>

        <div className="lg:col-span-3 bg-white rounded-xl p-5 shadow-sm">
          <div className="flex items-center gap-2 mb-4">
            <div className="p-1.5 rounded-lg bg-[#e7f3ff]">
              <Target className="h-4 w-4 text-[#007BFF]" />
            </div>
            <h3 className="text-sm font-bold text-[#1e3c72] uppercase tracking-wider">Techniques MITRE ATT&CK</h3>
          </div>
          {techniques.length === 0 ? (
            <p className="text-sm text-[#666] text-center py-8">Aucune technique enregistrée</p>
          ) : (
            <div className="space-y-3">
              {techniques.slice(0, 6).map((t, i) => (
                <div key={i}>
                  <div className="flex justify-between text-sm mb-1">
                    <span className="text-[#666] truncate mr-2">{t.technique}</span>
                    <span className="text-[#667eea] font-bold shrink-0">{t.count}</span>
                  </div>
                  <div className="h-2 bg-[#e9ecef] rounded-full overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-[#667eea] to-[#764ba2] transition-all duration-1000 ease-out"
                      style={{ width: `${(t.count / maxTech) * 100}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Campagnes récentes */}
      <div className="bg-white rounded-xl p-5 shadow-sm">
        <div className="flex items-center gap-2 mb-4">
          <div className="p-1.5 rounded-lg bg-[#d4edda]">
            <CalendarDays className="h-4 w-4 text-[#155724]" />
          </div>
          <h3 className="text-sm font-bold text-[#1e3c72] uppercase tracking-wider">Campagnes Récentes</h3>
          <span className="text-xs text-[#666] ml-auto">{campaigns.length} entrée{campaigns.length > 1 ? 's' : ''}</span>
        </div>
        {campaigns.length === 0 ? (
          <p className="text-sm text-[#666] text-center py-8">Aucune campagne pour le moment</p>
        ) : (
          <div className="space-y-1">
            {campaigns.map((c, i) => (
              <div key={c.id || i} className="flex items-center gap-4 px-3 py-2.5 rounded-lg hover:bg-[#f8f9fa] transition-all duration-200">
                <div className={`w-2 h-2 rounded-full shrink-0 ${
                  c.status === 'completed' ? 'bg-[#28a745]' :
                  c.status === 'failed' ? 'bg-[#dc3545]' :
                  c.status === 'running' ? 'bg-[#007BFF] animate-pulse' : 'bg-[#ffc107]'
                }`} />
                <div className="flex-1 min-w-0">
                  <span className="text-sm text-[#1e3c72] truncate font-medium">{c.name || c.targets?.join(', ') || '—'}</span>
                  {c.mitre_techniques?.length > 0 && (
                    <div className="flex flex-wrap gap-1 mt-1">
                      {c.mitre_techniques.slice(0, 3).map((m, idx) => (
                        <span key={idx} className="text-[9px] px-1.5 py-0.5 rounded-full font-medium"
                          style={{
                            background: m.tactic === 'Reconnaissance' ? '#e3f2fd' : m.tactic === 'Credential Access' ? '#fce4ec' : m.tactic === 'Initial Access' ? '#d4edda' : '#f3e5f5',
                            color: m.tactic === 'Reconnaissance' ? '#0d47a1' : m.tactic === 'Credential Access' ? '#c62828' : m.tactic === 'Initial Access' ? '#155724' : '#6a1b9a',
                          }}>
                          {m.id || m.technique?.split(' - ')[0] || m.name}
                        </span>
                      ))}
                      {c.mitre_techniques.length > 3 && (
                        <span className="text-[9px] text-[#666]">+{c.mitre_techniques.length - 3}</span>
                      )}
                    </div>
                  )}
                </div>
                <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${
                  c.status === 'completed' ? 'bg-[#d4edda] text-[#155724]' :
                  c.status === 'failed' ? 'bg-[#f8d7da] text-[#721c24]' :
                  c.status === 'running' ? 'bg-[#d1ecf1] text-[#0c5460]' :
                  'bg-[#fff3cd] text-[#856404]'
                }`}>{c.status}</span>
                <span className="text-xs text-[#666]">{formatShort(c.created_at)}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Activité récente */}
      <div className="bg-white rounded-xl p-5 shadow-sm">
        <div className="flex items-center gap-2 mb-4">
          <div className="p-1.5 rounded-lg bg-[#fff3cd]">
            <List className="h-4 w-4 text-[#856404]" />
          </div>
          <h3 className="text-sm font-bold text-[#1e3c72] uppercase tracking-wider">Activité Récente</h3>
          <div className="ml-auto flex items-center gap-3">
            <span className="flex items-center gap-1 text-xs text-[#155724]">
              <span className="w-1.5 h-1.5 rounded-full bg-[#28a745]" /> {data.allowed_count} autorisé
            </span>
            <span className="flex items-center gap-1 text-xs text-[#721c24]">
              <span className="w-1.5 h-1.5 rounded-full bg-[#dc3545]" /> {data.blocked_count} bloqué
            </span>
          </div>
        </div>
        {logs.length === 0 ? (
          <p className="text-sm text-[#666] text-center py-6">Aucune activité récente</p>
        ) : (
          <div className="max-h-[300px] overflow-y-auto space-y-0.5">
            {logs.slice(0, 20).map((log, idx) => (
              <div key={idx} className="flex items-center gap-3 text-sm px-3 py-2 rounded-lg transition-all duration-200 hover:bg-[#f8f9fa]">
                <div className={`w-1.5 h-1.5 rounded-full shrink-0 ${log.decision === 'blocked' ? 'bg-[#dc3545]' : 'bg-[#28a745]'}`} />
                <span className="text-[#666] truncate">{log.action}</span>
                {log.target && <span className="text-[#999] truncate hidden sm:inline">→ {log.target}</span>}
                <span className={`ml-auto shrink-0 text-xs px-2 py-0.5 rounded-full font-medium ${
                  log.decision === 'blocked'
                    ? 'bg-[#f8d7da] text-[#721c24]'
                    : 'bg-[#d4edda] text-[#155724]'
                }`}>
                  {log.decision === 'blocked' ? 'BLOQUÉ' : 'AUTORISÉ'}
                </span>
                <span className="text-[#999] shrink-0 text-xs w-14 text-right hidden sm:block">
                  {formatShort(log.timestamp)}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
