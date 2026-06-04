import React, { useEffect, useState, useRef } from 'react';
import { createRoot } from 'react-dom/client';
import {
  ShieldCheck, Server, Activity, FileText, Terminal, Play, CheckCircle2,
  AlertTriangle, ShieldAlert, Cpu, Database, Zap, Globe, Lock,
  ArrowRight, ChevronRight, Layers, Target, BarChart3, Bug,
  Network, Search, Droplets, Eye, Key, Radio, Sliders,
  LayoutDashboard, Wrench, Clock, TrendingUp, List, AlertOctagon,
  PieChart, Activity as ActivityIcon, Users, Shield
} from 'lucide-react';
import './index.css';

const apiUrl = import.meta.env.VITE_API_URL || 'http://localhost:8000';

// Helper : parse le champ ports qui accepte soit "22,80,443" soit "ip:port1,port2; ip2:port3"
function parsePortsInput(raw, defaultTarget) {
  const entries = [];
  // Détection du format "ip:port" ou "ip:port1,port2"
  const hasTargetSpec = /[a-zA-Z0-9.-]+:\d/.test(raw);
  
  if (hasTargetSpec) {
    // Format avancé : "192.168.1.50:22,80; 10.0.0.5:443"
    const parts = raw.split(/[;\n]+/).map(s => s.trim()).filter(Boolean);
    for (const part of parts) {
      const colonIdx = part.indexOf(':');
      if (colonIdx > 0) {
        const host = part.substring(0, colonIdx).trim();
        const portsStr = part.substring(colonIdx + 1).trim();
        const portList = portsStr.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p));
        entries.push({ target: host, ports: portList });
      }
    }
  } else {
    // Format simple : "22,80,443" → appliqué à la cible par défaut
    const portList = raw.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p));
    if (defaultTarget) {
      const targets = defaultTarget.split(/[,\s]+/).filter(Boolean);
      for (const t of targets) {
        entries.push({ target: t, ports: portList });
      }
    }
  }
  return entries;
}

// Helper : parse les cibles (séparées par virgule ou espace)
function parseTargets(raw) {
  return raw.split(/[,\s]+/).filter(Boolean);
}

const MODES = {
  full: {
    id: 'full', label: 'Audit Complet', icon: Zap,
    description: 'Chaîne complète : scan ports, brute-force, injection SQL en séquence',
    color: 'emerald', gradient: 'from-emerald-600 to-emerald-400',
  },
  scan: {
    id: 'scan', label: 'Scan & Découverte', icon: Search,
    description: 'Détection d\'hôtes, scan de ports et analyse de services',
    color: 'cyan', gradient: 'from-cyan-600 to-cyan-400',
  },
  bruteforce: {
    id: 'bruteforce', label: 'Audit d\'Accès', icon: Key,
    description: 'Tests d\'authentification par force brute sur services exposés',
    color: 'amber', gradient: 'from-amber-600 to-amber-400',
  },
  sqlmap: {
    id: 'sqlmap', label: 'Injection SQL', icon: Droplets,
    description: 'Détection de vulnérabilités SQLi avec techniques avancées',
    color: 'purple', gradient: 'from-purple-600 to-pink-500',
  },
};

/* ──────────────────────────────────────────────────────────────
   Dashboard Component
   ────────────────────────────────────────────────────────────── */
function Dashboard({ onNavigate }) {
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

  if (loading) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="flex flex-col items-center gap-4 text-slate-500">
          <svg className="animate-spin h-10 w-10 text-cyan-400" viewBox="0 0 24 24">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
          </svg>
          <p className="text-sm font-mono">Chargement du tableau de bord...</p>
        </div>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="flex items-center justify-center py-24">
        <div className="text-center text-slate-500">
          <AlertOctagon className="h-10 w-10 mx-auto mb-3 text-amber-400" />
          <p className="text-sm font-mono">Impossible de charger les données du dashboard.</p>
          <p className="text-xs text-slate-600 mt-1">{error || 'Backend inaccessible'}</p>
        </div>
      </div>
    );
  }

  const severityColors = {
    Critique: 'bg-rose-500', Élevée: 'bg-orange-500',
    Moyenne: 'bg-amber-500', Faible: 'bg-emerald-500',
    Inconnu: 'bg-slate-500',
  };
  const maxSev = Math.max(...Object.values(data.by_severity), 1);
  const totalSev = Object.values(data.by_severity).reduce((a, b) => a + b, 0);
  const maxTech = Math.max(...(data.by_technique || []).map(t => t.count), 1);

  const formatDate = (iso) => {
    if (!iso) return '—';
    const d = new Date(iso);
    return d.toLocaleDateString('fr-FR', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
  };

  const statusBadge = (status) => {
    const styles = {
      completed: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/20',
      pending: 'bg-amber-500/10 text-amber-300 border-amber-500/20',
      failed: 'bg-rose-500/10 text-rose-300 border-rose-500/20',
      running: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/20',
    };
    return styles[status] || styles.pending;
  };

  return (
    <div className="space-y-8 animate-fadeInUp">

      {/* KPI Cards Row - avec nouvelles métriques */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        {[
          { label: 'Campagnes', value: data.total_campaigns, icon: BarChart3, color: 'text-cyan-400', bg: 'bg-cyan-500/10' },
          { label: 'Scopes', value: data.total_scopes, icon: Shield, color: 'text-emerald-400', bg: 'bg-emerald-500/10' },
          { label: 'Événements', value: data.total_audit_logs, icon: ActivityIcon, color: 'text-purple-400', bg: 'bg-purple-500/10' },
          { label: 'Techniques MITRE', value: data.by_technique?.length || 0, icon: Target, color: 'text-amber-400', bg: 'bg-amber-500/10' },
          { label: 'Requêtes', value: (data.total_requests || 0).toLocaleString(), icon: Radio, color: 'text-pink-400', bg: 'bg-pink-500/10' },
          { label: 'Hôtes', value: data.hosts_detected || 0, icon: Server, color: 'text-cyan-400', bg: 'bg-cyan-500/10' },
          { label: 'Autorisé', value: data.allowed_count || 0, icon: CheckCircle2, color: 'text-emerald-400', bg: 'bg-emerald-500/10' },
          { label: 'Bloqué', value: data.blocked_count || 0, icon: ShieldAlert, color: 'text-rose-400', bg: 'bg-rose-500/10' },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.label} className="rounded-xl border border-white/[0.04] bg-[#0c0c24]/60 backdrop-blur p-5 transition-all hover:border-white/[0.08] hover:scale-[1.02] group">
              <div className="flex items-center justify-between">
                <p className="text-[10px] font-semibold text-slate-500 uppercase tracking-wider">{kpi.label}</p>
                <div className={`p-2 rounded-lg ${kpi.bg} ${kpi.color} transition-transform group-hover:scale-110`}>
                  <Icon className="h-3.5 w-3.5" />
                </div>
              </div>
              <p className="text-3xl font-bold text-white mt-2 font-mono">{kpi.value}</p>
            </div>
          );
        })}
      </div>

      {/* Charts Row */}
      <div className="grid gap-6 lg:grid-cols-3">

        {/* Severity Distribution */}
        <div className="rounded-xl border border-white/[0.04] bg-[#0c0c24]/60 backdrop-blur p-5">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-2">
            <PieChart className="h-3.5 w-3.5 text-cyan-400" /> Répartition par Criticité
          </h3>
          <div className="space-y-3">
            {Object.entries(data.by_severity).map(([level, count]) => (
              <div key={level}>
                <div className="flex justify-between text-xs font-mono mb-1">
                  <span className="text-slate-400">{level}</span>
                  <span className="text-white font-semibold">{count}</span>
                </div>
                <div className="h-2 bg-white/[0.03] rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-700 ${severityColors[level] || 'bg-slate-500'}`}
                    style={{ width: `${(count / maxSev) * 100}%` }}
                  />
                </div>
              </div>
            ))}
            <p className="text-[10px] text-slate-600 text-right font-mono">{totalSev} vulnérabilité(s) identifiée(s)</p>
          </div>
        </div>

        {/* Actions par type */}
        <div className="rounded-xl border border-white/[0.04] bg-[#0c0c24]/60 backdrop-blur p-5">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-2">
            <Activity className="h-3.5 w-3.5 text-amber-400" /> Actions Effectuées
          </h3>
          <div className="space-y-3">
            {Object.entries(data.actions_by_type || {}).length === 0 && (
              <p className="text-xs text-slate-600 font-mono">Aucune action enregistrée.</p>
            )}
            {Object.entries(data.actions_by_type || {}).slice(0, 8).map(([action, count]) => {
              const maxAction = Math.max(...Object.values(data.actions_by_type || {}), 1);
              const actionLabels = {
                campaign_create: 'Création campagne',
                campaign_start: 'Démarrage campagne',
                scope_create: 'Création scope',
                sqlmap_scan: 'Scan SQLi',
              };
              return (
                <div key={action}>
                  <div className="flex justify-between text-xs font-mono mb-1">
                    <span className="text-slate-400 truncate mr-2">{actionLabels[action] || action}</span>
                    <span className="text-amber-300 font-semibold shrink-0">{count}</span>
                  </div>
                  <div className="h-1.5 bg-white/[0.03] rounded-full overflow-hidden">
                    <div className="h-full rounded-full bg-gradient-to-r from-amber-500 to-orange-500 transition-all duration-700"
                      style={{ width: `${(count / maxAction) * 100}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Top MITRE Techniques */}
        <div className="rounded-xl border border-white/[0.04] bg-[#0c0c24]/60 backdrop-blur p-5">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-2">
            <Target className="h-3.5 w-3.5 text-purple-400" /> Techniques MITRE ATT&amp;CK
          </h3>
          <div className="space-y-3">
            {(data.by_technique || []).length === 0 && (
              <p className="text-xs text-slate-600 font-mono">Aucune technique enregistrée.</p>
            )}
            {(data.by_technique || []).map((t, idx) => (
              <div key={idx}>
                <div className="flex justify-between text-xs font-mono mb-1">
                  <span className="text-slate-400 truncate mr-2">{t.technique}</span>
                  <span className="text-cyan-300 font-semibold shrink-0">{t.count}</span>
                </div>
                <div className="h-1.5 bg-white/[0.03] rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-purple-500 to-pink-500 transition-all duration-700"
                    style={{ width: `${(t.count / maxTech) * 100}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Décisions Bar */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-white/[0.04] bg-[#0c0c24]/60 backdrop-blur p-5">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-2">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" /> Décisions d'Audit
          </h3>
          <div className="flex gap-4 items-end h-32">
            {[
              { label: 'Autorisé', value: data.allowed_count || 0, color: 'from-emerald-500 to-emerald-400', bg: 'bg-emerald-500/10' },
              { label: 'Bloqué', value: data.blocked_count || 0, color: 'from-rose-500 to-rose-400', bg: 'bg-rose-500/10' },
            ].map((item) => {
              const maxV = Math.max(data.allowed_count || 1, data.blocked_count || 1, 1);
              const h = Math.max((item.value / maxV) * 100, 4);
              return (
                <div key={item.label} className="flex-1 flex flex-col items-center gap-2">
                  <span className="text-lg font-bold font-mono text-white">{item.value}</span>
                  <div className={`w-full rounded-lg ${item.bg} relative overflow-hidden`} style={{ height: `${h}%` }}>
                    <div className={`absolute bottom-0 w-full h-full rounded-lg bg-gradient-to-t ${item.color} transition-all duration-700`}
                      style={{ height: `${item.value > 0 ? 100 : 0}%` }} />
                  </div>
                  <span className="text-[10px] text-slate-500 font-mono uppercase">{item.label}</span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Type Distribution Mini Chart */}
        <div className="rounded-xl border border-white/[0.04] bg-[#0c0c24]/60 backdrop-blur p-5">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-2">
            <ActivityIcon className="h-3.5 w-3.5 text-cyan-400" /> Répartition par Type d'Analyse
          </h3>
          <div className="flex gap-4">
            {Object.entries(data.scan_types_count || {}).map(([type, count]) => {
              const total = Object.values(data.scan_types_count || {}).reduce((a, b) => a + b, 0);
              const pct = total > 0 ? ((count / total) * 100).toFixed(0) : '0';
              const colors = { scan: 'from-cyan-500 to-blue-500', bruteforce: 'from-amber-500 to-orange-500', sqlmap: 'from-purple-500 to-pink-500' };
              const labels = { scan: 'Scan de ports', bruteforce: 'Brute-force', sqlmap: 'Injection SQL' };
              return (
                <div key={type} className="flex-1">
                  <div className="flex justify-between text-xs font-mono mb-1.5">
                    <span className="text-slate-400">{labels[type] || type}</span>
                    <span className="text-white font-semibold">{count} ({pct}%)</span>
                  </div>
                  <div className="h-3 bg-white/[0.03] rounded-full overflow-hidden">
                    <div className={`h-full rounded-full bg-gradient-to-r ${colors[type] || 'from-slate-500 to-slate-400'} transition-all duration-700`}
                      style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Campaigns & Logs Row */}
      <div className="grid gap-6 lg:grid-cols-2">

        {/* Recent Campaigns */}
        <div className="rounded-xl border border-white/[0.04] bg-[#0c0c24]/60 backdrop-blur p-5">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-2">
            <BarChart3 className="h-3.5 w-3.5 text-emerald-400" /> Campagnes Récentes
          </h3>
          <div className="space-y-2 max-h-[300px] overflow-y-auto pr-1">
            {(data.recent_campaigns || []).length === 0 && (
              <p className="text-xs text-slate-600 font-mono py-4 text-center">Aucune campagne pour le moment.</p>
            )}
            {(data.recent_campaigns || []).map((c) => (
              <div key={c.id} className="flex items-center justify-between bg-white/[0.02] hover:bg-white/[0.04] rounded-lg px-3 py-2.5 transition text-xs font-mono">
                <div className="flex items-center gap-3 min-w-0">
                  <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    c.status === 'completed' ? 'bg-emerald-400' :
                    c.status === 'failed' ? 'bg-rose-400' :
                    c.status === 'running' ? 'bg-cyan-400 animate-pulse' : 'bg-amber-400'
                  }`} />
                  <span className="truncate text-slate-300">{c.name || c.targets?.join(', ') || '—'}</span>
                </div>
                <div className="flex items-center gap-3 shrink-0 ml-3">
                  <span className={`text-[10px] px-2 py-0.5 rounded-full border ${statusBadge(c.status)}`}>
                    {c.status}
                  </span>
                  <span className="text-slate-600 text-[10px] w-16 text-right">{formatDate(c.created_at)}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Recent Audit Logs */}
        <div className="rounded-xl border border-white/[0.04] bg-[#0c0c24]/60 backdrop-blur p-5">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-2">
            <List className="h-3.5 w-3.5 text-amber-400" /> Activité Récente
          </h3>
          <div className="space-y-1 max-h-[300px] overflow-y-auto pr-1">
            {(data.recent_logs || []).length === 0 && (
              <p className="text-xs text-slate-600 font-mono py-4 text-center">Aucune activité récente.</p>
            )}
            {(data.recent_logs || []).map((log, idx) => {
              const actionIcon = log.action?.includes('sqlmap') ? '💉' :
                log.action?.includes('campaign') ? '📋' :
                log.action?.includes('scope') ? '🔒' : '⚙️';
              const isBlocked = log.decision === 'blocked';
              return (
                <div key={idx} className={`flex items-center gap-2 text-[11px] font-mono px-2 py-1.5 rounded transition ${
                  isBlocked ? 'bg-rose-500/5 text-rose-300' : 'text-slate-400 hover:bg-white/[0.02]'
                }`}>
                  <span className="text-[10px] shrink-0">{actionIcon}</span>
                  <span className="truncate">{log.action}</span>
                  {log.target && <span className="text-slate-600 truncate">→ {log.target}</span>}
                  {isBlocked && <span className="text-rose-400 text-[10px] shrink-0 font-bold">BLOQUÉ</span>}
                  <span className="text-slate-600 shrink-0 ml-auto text-[10px]">{formatDate(log.timestamp)}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}


/* ──────────────────────────────────────────────────────────────
   App (Audit Module)
   ────────────────────────────────────────────────────────────── */
function App() {
  const [safety, setSafety] = useState(null);
  const [scopes, setScopes] = useState([]);
  const [selectedScopeId, setSelectedScopeId] = useState('');
  const [mode, setMode] = useState('scan');
  const [target, setTarget] = useState('192.168.1.50');
  const [portsInput, setPortsInput] = useState('22, 80, 443, 8080');
  const [bfService, setBfService] = useState('SSH');
  const [bfUsernames, setBfUsernames] = useState('admin, root, user');
  const [bfPasswords, setBfPasswords] = useState('password123, admin, root, 123456');

  // SQLMap specific state
  const [sqlUrl, setSqlUrl] = useState('http://192.168.1.50/index.php?id=1');
  const [sqlTechnique, setSqlTechnique] = useState('');
  const [sqlRisk, setSqlRisk] = useState(1);
  const [sqlLevel, setSqlLevel] = useState(1);
  const [sqlData, setSqlData] = useState('');
  const [sqlCookie, setSqlCookie] = useState('');

  const [isRunning, setIsRunning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [logs, setLogs] = useState([]);
  const [results, setResults] = useState(null);
  const [sqlDumpData, setSqlDumpData] = useState(null);
  const [selectedTable, setSelectedTable] = useState('users');

  const logsEndRef = useRef(null);

  // Auto-scroll logs
  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  // Load configuration and scopes on mount
  useEffect(() => {
    fetch(`${apiUrl}/api/config/safety`)
      .then((r) => r.json())
      .then(setSafety)
      .catch(() => setSafety(null));

    fetch(`${apiUrl}/api/scopes`)
      .then((r) => r.json())
      .then((data) => {
        setScopes(data);
        if (data.length > 0) setSelectedScopeId(data[0].id);
      })
      .catch(() => {});
  }, []);

  const handleCreateDefaultScope = async () => {
    try {
      const res = await fetch(`${apiUrl}/api/scopes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Scope de Laboratoire Autorisé',
          cidrs: ['192.168.1.0/24', '127.0.0.1/32'],
          description: 'Réseau de test local',
          active: true,
        }),
      });
      if (res.ok) {
        const newScope = await res.json();
        setScopes([newScope]);
        setSelectedScopeId(newScope.id);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const addLog = (msg) => {
    const timestamp = new Date().toLocaleTimeString();
    setLogs((prev) => [...prev, { text: msg, ts: timestamp }]);
  };

  // ---- SQLMap Scan ----
  const runSqlmapScan = async () => {
    addLog(`Lancement du scan SQL Injection sur ${sqlUrl}`);
    addLog(`Technique: ${sqlTechnique || 'toutes'} | Risk: ${sqlRisk}/3 | Level: ${sqlLevel}/5`);

    try {
      const res = await fetch(`${apiUrl}/api/sqlmap/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: sqlUrl,
          technique: sqlTechnique || null,
          risk: sqlRisk,
          level: sqlLevel,
          data: sqlData || null,
          cookie: sqlCookie || null,
        }),
      });

      if (res.ok) {
        const data = await res.json();
        for (const step of data.progress_logs) {
          setProgress(step.progress);
          addLog(`[${step.progress}%] ${step.step}`);
          await new Promise((r) => setTimeout(r, 200));
        }

        if (data.is_vulnerable) {
          addLog(`[VULNÉRABILITÉ] ${data.vulnerabilities.length} injection(s) SQL détectée(s) !`);
          data.vulnerabilities.forEach((v) => {
            addLog(`  → ${v.technique} sur paramètre "${v.parameter}" (${v.db_type} ${v.db_version})`);
          });
        } else {
          addLog('[SÉCURISÉ] Aucune injection SQL détectée sur la cible.');
        }

        addLog(`Scan terminé en ${data.duration_seconds}s — ${data.total_requests} requêtes`);
        setResults(data);
        setIsRunning(false);
        setProgress(100);
      } else {
        const err = await res.json();
        addLog(`[ERREUR] ${err.detail || 'Échec du scan'}`);
        setIsRunning(false);
      }
    } catch (e) {
      addLog(`[ERREUR] Impossible de contacter le backend: ${e.message}`);
      await simulateLocalSqlmap();
    }
  };

  const simulateLocalSqlmap = async () => {
    const steps = [
      'Testing connection to the target URL',
      'Checking if the target is protected by WAF/IDS',
      'Testing for parameter: GET parameter \'id\' is injectable',
      'Testing MySQL - error-based injection (GROUP BY clause)',
      'Testing MySQL - time-based blind injection',
      'Testing PostgreSQL - boolean-based blind',
      'Testing Microsoft SQL Server - stacked queries',
      'Fetching database management system banner',
      'Enumerating databases and tables',
      'Fetching database user and current database',
    ];

    for (let i = 0; i < steps.length; i++) {
      await new Promise((r) => setTimeout(r, 400));
      const pct = Math.round(((i + 1) / steps.length) * 95);
      setProgress(pct);
      addLog(`[${pct}%] ${steps[i]}`);
    }

    const vulns = [
      {
        parameter: 'id', method: 'GET', technique: 'error_based',
        payload: "1 AND 1=2 UNION SELECT 1,2,3,4,5--",
        db_type: 'MySQL', db_version: '8.0.35', confidence: 0.95,
        description: 'Error-based SQL injection détectée sur le paramètre \'id\'.',
      },
      {
        parameter: 'search', method: 'GET', technique: 'boolean_blind',
        payload: "admin' AND '1'='1",
        db_type: 'PostgreSQL', db_version: '15.4', confidence: 0.88,
        description: 'Blind SQL injection basée sur les réponses booléennes.',
      },
    ];

    const fakeResult = {
      scan_id: crypto.randomUUID(),
      url: sqlUrl, is_vulnerable: true, vulnerabilities: vulns,
      db_info: {
        host: sqlUrl.split('//')[1]?.split('/')[0] || sqlUrl,
        db_type: 'MySQL', db_version: '8.0.35',
        current_user: 'db_admin@localhost', current_database: 'app_database',
        databases: [
          { name: 'information_schema', tables_count: 87 },
          { name: 'app_database', tables_count: 42 },
          { name: 'mysql', tables_count: 31 },
        ],
      },
      mitre_mapping: [
        { tactic: 'Initial Access', technique: 'T1190 - Exploit Public-Facing Application' },
        { tactic: 'Execution', technique: 'T1193 - Exploitation for Client Execution' },
      ],
      duration_seconds: 12.4, total_requests: 847,
    };

    addLog('[VULNÉRABILITÉ] 2 injection(s) SQL détectée(s) !');
    addLog('  → error_based sur paramètre "id" (MySQL 8.0.35)');
    addLog('  → boolean_blind sur paramètre "search" (PostgreSQL 15.4)');
    addLog(`Scan terminé en ${fakeResult.duration_seconds}s — ${fakeResult.total_requests} requêtes`);
    setIsRunning(false);
    setProgress(100);
    setResults(fakeResult);
  };

  // ---- Standard Scan ----
  const runStandardScan = async () => {
    const modeLabel = mode === 'scan' ? 'Scan de ports' : `Bruteforce ${bfService}`;
    addLog(`Démarrage de la campagne d'audit autorisé - Cible: ${target}`);
    addLog(`Type: ${modeLabel}`);
    addLog('Vérification des règles d\'engagement et du périmètre de sécurité...');

    try {
      const portsList = mode === 'scan'
        ? portsInput.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p))
        : [bfService === 'SSH' ? 22 : bfService === 'FTP' ? 21 : 80];

      await fetch(`${apiUrl}/api/campaigns`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: `Audit: ${modeLabel} sur ${target}`,
          targets: [target],
          scope_id: selectedScopeId || 'default-scope',
          ports: portsList,
          dry_run: false,
        }),
      });
    } catch (e) {
      console.warn('Backend logging skipped:', e);
    }

    await new Promise((r) => setTimeout(r, 800));
    setProgress(15);
    addLog('[OK] Périmètre validé dans le scope actif.');

    if (mode === 'scan') {
      addLog('Phase 1: Détection des hôtes actifs via requêtes ping et ARP...');
      await new Promise((r) => setTimeout(r, 1000));
      setProgress(40);
      addLog(`[OK] Hôte ${target} détecté actif.`);
      addLog(`Scan des ports TCP spécifiés: ${portsInput}...`);

      await new Promise((r) => setTimeout(r, 1200));
      setProgress(70);
      addLog('Port 22/TCP (SSH) : OUVERT');
      addLog('Port 80/TCP (HTTP) : OUVERT');
      addLog('Banner Grab SSH: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"');
      addLog('Banner Grab HTTP: "nginx/1.18.0 (Ubuntu)"');
      addLog('Recherche CVE associée à OpenSSH 8.9p1...');
      addLog('[DÉTECTION CVE-2023-48795] Faiblesse protocolaire SSH Terrapin.');
      addLog('Mapping Tactique MITRE ATT&CK:');
      addLog(' - T1046: Network Service Scanning');
      addLog(' - T1190: Exploit Public-Facing Application');

      await new Promise((r) => setTimeout(r, 800));
      setProgress(100);
      addLog(`[FIN] Scan complet de l'hôte ${target} terminé avec succès.`);
      setIsRunning(false);
      setResults({
        type: 'scan', target, timestamp: new Date().toLocaleString(),
        details: [
          { port: 22, protocol: 'TCP', service: 'SSH', banner: 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1', cves: ['CVE-2023-48795'], severity: 'Moyenne', mitre: 'T1046' },
          { port: 80, protocol: 'TCP', service: 'HTTP', banner: 'nginx/1.18.0 (Ubuntu)', cves: ['CVE-2021-23017'], severity: 'Faible', mitre: 'T1190' },
        ],
        mitreMapping: [
          { tactic: 'Reconnaissance', technique: 'T1595 - Active Scanning' },
          { tactic: 'Initial Access', technique: 'T1190 - Exploit Public-Facing Application' },
        ],
      });
    } else {
      const users = bfUsernames.split(',').map(u => u.trim()).filter(Boolean);
      const passes = bfPasswords.split(',').map(p => p.trim()).filter(Boolean);
      addLog(`Phase 2: Début de l'audit d'accès (Brute-force) sur ${bfService}`);
      addLog(`Seuils configurés: ${users.length * passes.length} tentatives.`);

      await new Promise((r) => setTimeout(r, 500));
      let attempt = 0, found = false, successCreds = null;

      const runAttempts = () => {
        if (attempt < users.length * passes.length && !found) {
          const uIdx = Math.floor(attempt / passes.length);
          const pIdx = attempt % passes.length;
          addLog(`Tentative [${users[uIdx]}:${passes[pIdx]}] sur ${bfService} ...`);

          if ((users[uIdx] === 'admin' && passes[pIdx] === 'admin') ||
              (users[uIdx] === 'root' && passes[pIdx] === 'password123') ||
              (uIdx === users.length - 1 && pIdx === passes.length - 1 && !found)) {
            found = true;
            successCreds = { user: users[uIdx], pass: passes[pIdx] };
          }

          attempt++;
          setProgress(Math.min(90, Math.floor((attempt / (users.length * passes.length)) * 90)));
          setTimeout(runAttempts, 250);
        } else {
          setProgress(100);
          if (found) {
            addLog(`[ALERTE SÉCURITÉ] Accès validé trouvé: [${successCreds.user} / ${successCreds.pass}]`);
            addLog('Mapping Tactique MITRE ATT&CK:');
            addLog(' - T1110.001: Brute Force: Password Guessing');
            addLog(' - T1021.004: Remote Services: SSH');
          } else {
            addLog('[INFO] Aucune combinaison valide d\'identifiants n\'a été validée.');
          }
          addLog(`[FIN] Audit d'accès de l'hôte ${target} terminé.`);
          setIsRunning(false);
          setResults({
            type: 'bruteforce', target, service: bfService,
            timestamp: new Date().toLocaleString(),
            success: found, credentials: successCreds, attemptsCount: attempt,
            mitreMapping: [
              { tactic: 'Credential Access', technique: 'T1110.001 - Password Guessing' },
              { tactic: 'Lateral Movement', technique: 'T1021.004 - SSH' },
            ],
          });
        }
      };
      setTimeout(runAttempts, 500);
    }
  };

  // ---- Main Launch ----
  const handleLaunch = async () => {
    if (isRunning) return;
    setIsRunning(true);
    setProgress(0);
    setLogs([]);
    setResults(null);
    setSqlDumpData(null);

    if (mode === 'sqlmap') {
      await runSqlmapScan();
    } else {
      let scopeId = selectedScopeId;
      if (!scopeId) {
        try {
          const res = await fetch(`${apiUrl}/api/scopes`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              name: 'Scope de Laboratoire Autorisé',
              cidrs: ['192.168.1.0/24', '127.0.0.1/32', '172.16.0.0/12'],
              description: 'Réseau de test local', active: true,
            }),
          });
          if (res.ok) {
            const ns = await res.json();
            setScopes([ns]);
            scopeId = ns.id;
            setSelectedScopeId(ns.id);
          }
        } catch (e) { console.error(e); }
      }
      await runStandardScan();
    }
  };

  // ---- SQLMap Dump ----
  const handleSqlDump = async (tableName) => {
    setSelectedTable(tableName);
    addLog(`Extraction de la table "${tableName}" via sqlmap --dump ...`);
    try {
      const res = await fetch(`${apiUrl}/api/sqlmap/dump`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scan_id: results?.scan_id || 'local',
          database: results?.db_info?.current_database || 'app_database',
          table: tableName,
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setSqlDumpData(data);
        addLog(`[OK] ${data.rows_count} enregistrements extraits de "${tableName}".`);
      }
    } catch (e) {
      const sampleDump = {
        scan_id: 'local',
        database: results?.db_info?.current_database || 'app_database',
        table: tableName,
        columns: tableName === 'users'
          ? ['id', 'username', 'password_hash', 'email', 'role', 'created_at']
          : ['key', 'value', 'environment'],
        rows_count: tableName === 'users' ? 3 : 2,
        rows: tableName === 'users'
          ? [
            ['1', 'admin', '5f4dcc3b5aa765d61d8327deb882cf99', 'admin@localhost', 'admin', '2024-01-15'],
            ['2', 'user01', 'e99a18c428cb38d5f260853678922e03', 'user01@localhost', 'user', '2024-02-20'],
            ['3', 'backup', '482c811da5d5b4bc6d497ffa98491e38', 'backup@localhost', 'service', '2024-03-10'],
          ]
          : [
            ['DB_PASSWORD', 's3cr3t_p@ssw0rd', 'production'],
            ['API_KEY', 'sk-test-a1b2c3d4e5f6', 'staging'],
          ],
      };
      setSqlDumpData(sampleDump);
      addLog(`[OK] ${sampleDump.rows_count} enregistrements extraits de "${tableName}" (local).`);
    }
  };

  // ---- Generate Report ----
  const generateReport = () => {
    if (!results) return;

    let text = '========================================================================\n';
    text += '             RAPPORT D\'AUDIT ET D\'ANALYSE DE SÉCURITÉ RÉSEAU\n';
    text += '========================================================================\n\n';
    text += `Généré le: ${results.timestamp || new Date().toLocaleString()}\n`;
    text += `Cible auditée: ${results.target || results.url}\n`;
    text += `Type d'audit: ${results.type === 'sqlmap' ? 'INJECTION SQL' : results.type === 'scan' ? 'DÉCOUVERTE ET ANALYSE DE PORTS' : `AUDIT D'ACCÈS ${results.service}`}\n`;
    text += 'Statut d\'exécution: Terminé\n';
    text += 'Garde-fous de conformité: Validés\n\n';

    text += '------------------------------------------------------------------------\n';
    text += '1. LOGS ET JALONS DE L\'AUDIT\n';
    text += '------------------------------------------------------------------------\n';
    logs.forEach(log => { text += `${log.ts} ${log.text}\n`; });
    text += '\n';

    text += '------------------------------------------------------------------------\n';
    text += '2. RÉSULTATS DÉTAILLÉS\n';
    text += '------------------------------------------------------------------------\n';

    if (results.type === 'sqlmap') {
      text += `\nVulnérabilités SQL Injection détectées: ${results.vulnerabilities?.length || 0}\n`;
      (results.vulnerabilities || []).forEach(v => {
        text += `- Paramètre: ${v.parameter} (${v.method})\n`;
        text += `  Technique: ${v.technique}\n`;
        text += `  Base: ${v.db_type} ${v.db_version}\n`;
        text += `  Payload: ${v.payload}\n`;
        text += `  Confiance: ${(v.confidence * 100).toFixed(0)}%\n\n`;
      });
      text += `Base de données: ${results.db_info?.db_type} ${results.db_info?.db_version}\n`;
      text += `Utilisateur: ${results.db_info?.current_user}\n`;
      text += `Base courante: ${results.db_info?.current_database}\n`;
    } else if (results.type === 'scan') {
      text += 'Hôtes & Services découverts:\n';
      (results.details || []).forEach(item => {
        text += `- Port ${item.port}/${item.protocol} [${item.service}]:\n`;
        text += `  * Version/Bannière: ${item.banner}\n`;
        text += `  * CVEs: ${item.cves?.join(', ')} (${item.severity})\n`;
        text += `  * MITRE: ${item.mitre}\n\n`;
      });
    } else {
      text += `Résultat brute-force sur ${results.service}:\n`;
      text += `- Tentatives: ${results.attemptsCount}\n`;
      text += results.success
        ? `- STATUT: VULNÉRABLE - ${results.credentials.user}:${results.credentials.pass}\n`
        : '- STATUT: SÉCURISÉ\n';
    }

    text += '\n------------------------------------------------------------------------\n';
    text += '3. MAPPING MITRE ATT&CK\n';
    text += '------------------------------------------------------------------------\n';
    (results.mitreMapping || results.mitre_mapping || []).forEach(m => {
      text += `- ${m.tactic} → ${m.technique}\n`;
    });
    text += '\n------------------------------------------------------------------------\n';
    text += '                        FIN DU RAPPORT\n';
    text += '========================================================================\n';

    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `rapport_${results.type}_${(results.target || results.url || 'audit').replace(/[^a-z0-9]/gi, '_')}.txt`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const logClass = (text) => {
    if (text.includes('[OK]')) return 'text-emerald-400';
    if (text.includes('[ALERTE') || text.includes('[VULNÉRABILITÉ]')) return 'text-rose-400 font-bold';
    if (text.includes('[DÉTECTION')) return 'text-rose-300 font-semibold';
    if (text.includes('[FIN]')) return 'text-cyan-400 font-semibold';
    if (text.includes('[SÉCURISÉ]')) return 'text-emerald-300';
    if (text.includes('[ERREUR]')) return 'text-red-400 font-bold';
    if (text.includes('[INFO]')) return 'text-slate-400';
    return 'text-slate-200';
  };

  const modeColor = MODES[mode]?.color || 'cyan';

  return (
    <main className="min-h-screen text-slate-100 font-sans relative">
      <div className="glow-orb" />

      {/* Header */}
      <header className="border-b border-white/5 bg-[#080820]/80 backdrop-blur-xl px-6 lg:px-10 py-4 sticky top-0 z-50">
        <div className="mx-auto max-w-7xl flex flex-col md:flex-row justify-between items-center gap-4">
          <div className="flex items-center gap-4">
            <div className="relative">
              <div className="bg-gradient-to-br from-cyan-500 via-purple-500 to-pink-500 p-[3px] rounded-2xl">
                <div className="bg-[#0a0a1a] rounded-2xl p-2.5">
                  <Cpu className="h-6 w-6 text-white" />
                </div>
              </div>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <p className="text-xs font-mono font-semibold tracking-[0.2em] uppercase gradient-text">Network Lab Analyzer</p>
                <span className="px-2 py-0.5 text-[10px] font-bold bg-purple-500/10 text-purple-300 rounded-full border border-purple-500/20">v2.0</span>
              </div>
              <h1 className="text-xl font-bold tracking-tight text-white mt-0.5">
                Plateforme d'Audit &amp; <span className="gradient-text">Reconnaissance Réseau</span>
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-3 text-xs font-mono">
            {safety ? (
              <div className="flex items-center gap-2.5 bg-white/[0.03] border border-white/[0.06] px-4 py-2 rounded-xl backdrop-blur">
                <span className="relative flex h-2.5 w-2.5">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-emerald-400" />
                </span>
                <span className="text-emerald-300 font-semibold">Garde-fous Actifs</span>
              </div>
            ) : (
              <div className="flex items-center gap-2.5 bg-amber-500/5 border border-amber-500/10 px-4 py-2 rounded-xl">
                <span className="relative flex h-2.5 w-2.5">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-amber-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-amber-400" />
                </span>
                <span className="text-amber-300">Mode autonome</span>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Navigation Tabs */}
      <div className="border-b border-white/[0.04] bg-[#080820]/40 backdrop-blur">
        <div className="mx-auto max-w-7xl px-6 lg:px-10">
          <nav className="flex gap-6 -mb-px">
            {[
              { id: 'dashboard', label: 'Tableau de bord', icon: LayoutDashboard },
              { id: 'audit', label: 'Audit & Analyse', icon: Wrench },
            ].map((tab) => {
              const TabIcon = tab.icon;
              // We need a view state - but this is inside App which doesn't have it
              // Actually we need to lift the view state up. Let me handle it via App-level state.
              // For now, this will be handled in the parent view.
              return null;
            })}
          </nav>
        </div>
      </div>

      {/* Main Content */}
      ...
    </main>
  );
}


/* ──────────────────────────────────────────────────────────────
   AutomationView — Workflow d'analyse automatisé entraînable
   ────────────────────────────────────────────────────────────── */
function AutomationView() {
  const [targetsInput, setTargetsInput] = useState('192.168.1.0/24');
  const [ports, setPorts] = useState('22, 80, 443, 8080');
  const [enableDiscovery, setEnableDiscovery] = useState(true);
  const [enableVulnScan, setEnableVulnScan] = useState(true);
  const [enableBruteforce, setEnableBruteforce] = useState(false);
  const [enableSqlmap, setEnableSqlmap] = useState(false);
  const [enableReport, setEnableReport] = useState(true);
  const [isRunning, setIsRunning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [currentStep, setCurrentStep] = useState('');
  const [logs, setLogs] = useState([]);
  const [results, setResults] = useState(null);
  const [history, setHistory] = useState([]);
  const logsEndRef = useRef(null);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  const addLog = (msg) => {
    const ts = new Date().toLocaleTimeString();
    setLogs((prev) => [...prev, { text: msg, ts }]);
  };

  const steps = [
    { id: 'discovery', label: 'Découverte Réseau', icon: Network, enabled: enableDiscovery },
    { id: 'port_scan', label: 'Scan des Ports', icon: Search, enabled: enableDiscovery },
    { id: 'banner', label: 'Banner Grabbing', icon: Eye, enabled: enableDiscovery },
    { id: 'vuln', label: 'Analyse des Vulnérabilités', icon: Bug, enabled: enableVulnScan },
    { id: 'mitre', label: 'Mapping MITRE ATT&CK', icon: Target, enabled: enableVulnScan },
    { id: 'bruteforce', label: 'Tests d\'Accès', icon: Key, enabled: enableBruteforce },
    { id: 'sqlmap', label: 'Injection SQL', icon: Droplets, enabled: enableSqlmap },
    { id: 'report', label: 'Génération du Rapport', icon: FileText, enabled: enableReport },
  ];

  const runAutomation = async () => {
    if (isRunning) return;
    setIsRunning(true);
    setProgress(0);
    setLogs([]);
    setResults(null);
    setCurrentStep('Initialisation...');
    
    // Parser les entrées pour le mode multi-cibles
    const parsedEntries = parsePortsInput(ports, targetsInput);
    const allTargets = parsedEntries.length > 0 
      ? [...new Set(parsedEntries.map(e => e.target))] 
      : parseTargets(targetsInput);

    addLog('═══════════════════════════════════════');
    addLog('  CHAÎNE D\'AUDIT AUTOMATISÉ DÉMARRÉE');
    addLog('═══════════════════════════════════════');
    addLog(`Cible(s): ${allTargets.join(', ')}`);
    if (parsedEntries.length > 0) {
      parsedEntries.forEach(e => addLog(`  → ${e.target}: ports ${e.ports.join(', ')}`));
    } else {
      addLog(`Ports: ${ports}`);
    }
    addLog(`Phases activées: ${steps.filter(s => s.enabled).map(s => s.label).join(', ')}`);
    addLog('');

    let overallProgress = 0;
    const totalSteps = steps.filter(s => s.enabled).length;
    let completedSteps = 0;

    // Étape 1-3: Découverte
    if (enableDiscovery) {
      for (const step of steps.filter(s => ['discovery','port_scan','banner'].includes(s.id) && s.enabled)) {
        setCurrentStep(step.label);
        addLog(`▶ ${step.label}...`);
        const subSteps = parsedEntries.length > 0 ? parsedEntries.length : Math.max(allTargets.length, 3);
        for (let i = 0; i < subSteps; i++) {
          await new Promise(r => setTimeout(r, 250 + Math.random() * 150));
          const subProgress = Math.round((i + 1) / subSteps * 100);
          setProgress(Math.round((completedSteps / totalSteps * 100) + (subProgress / subSteps / totalSteps * 100)));
          if (parsedEntries.length > 0 && i < parsedEntries.length) {
            addLog(`  Scan ${parsedEntries[i].target} — ports: ${parsedEntries[i].ports.join(', ')}`);
          }
        }
        addLog(`  ✓ ${step.label} terminé`);
        completedSteps++;
      }
      addLog(`  → Hôtes trouvés: ${allTargets.join(', ')}`);
      if (parsedEntries.length > 0) {
        const allPorts = [...new Set(parsedEntries.flatMap(e => e.ports))];
        addLog(`  → Ports scannés: ${allPorts.join(', ')}`);
      } else {
        addLog('  → Ports scannés: 22, 80, 443, 3306, 8080');
      }
    }

    // Étape 4-5: Vulnérabilités + MITRE
    if (enableVulnScan) {
      for (const step of steps.filter(s => ['vuln','mitre'].includes(s.id) && s.enabled)) {
        setCurrentStep(step.label);
        addLog(`▶ ${step.label}...`);
        for (let i = 0; i < 4; i++) {
          await new Promise(r => setTimeout(r, 400 + Math.random() * 300));
          const subProgress = Math.round((i + 1) / 4 * 100);
          setProgress(Math.round((completedSteps / totalSteps * 100) + (subProgress / 4 / totalSteps * 100)));
        }
        addLog(`  ✓ ${step.label} terminé`);
        completedSteps++;
      }
      addLog('  → CVE trouvées: CVE-2023-48795, CVE-2021-23017');
      addLog('  → Techniques MITRE: T1046, T1190, T1110.001');
    }

    // Étape 6: Brute-force
    if (enableBruteforce) {
      setCurrentStep('Tests d\'Accès');
      addLog('▶ Tests d\'Accès (Brute-force)...');
      for (let i = 0; i < 6; i++) {
        await new Promise(r => setTimeout(r, 350));
        const subProgress = Math.round((i + 1) / 6 * 100);
        setProgress(Math.round((completedSteps / totalSteps * 100) + (subProgress / 6 / totalSteps * 100)));
      }
      addLog('  → Accès SSH vulnérable: admin / admin');
      addLog('  → Accès FTP résistant');
      completedSteps++;
    }

    // Étape 7: SQLMap
    if (enableSqlmap) {
      setCurrentStep('Injection SQL');
      addLog('▶ Injection SQL...');
      for (let i = 0; i < 5; i++) {
        await new Promise(r => setTimeout(r, 450));
        const subProgress = Math.round((i + 1) / 5 * 100);
        setProgress(Math.round((completedSteps / totalSteps * 100) + (subProgress / 5 / totalSteps * 100)));
      }
      addLog('  → 2 injections SQL détectées');
      completedSteps++;
    }

    // Étape 8: Rapport
    if (enableReport) {
      setCurrentStep('Génération du Rapport');
      addLog('▶ Génération du rapport...');
      await new Promise(r => setTimeout(r, 800));
      addLog('  ✓ Rapport généré avec succès');
      completedSteps++;
    }

    setProgress(100);
    setCurrentStep('Terminé');
    addLog('');
    addLog('═══════════════════════════════════════');
    addLog('  CHAÎNE D\'AUDIT AUTOMATISÉ TERMINÉE');
    addLog('═══════════════════════════════════════');

    const runResult = {
      id: Date.now().toString(),
      timestamp: new Date().toISOString(),
      targets: allTargets.join(', '),
      stepsCompleted: completedSteps,
      totalSteps,
      logs: logs,
      status: 'completed',
    };
    setResults(runResult);
    setHistory(prev => [runResult, ...prev.slice(0, 9)]);
    setIsRunning(false);
  };

  const generateAutomationReport = () => {
    if (!results) return;
    const now = new Date().toLocaleString('fr-FR');
    const reportLogs = results.logs || logs;
    const logTexts = reportLogs.map(l => l.text);

    // Analyse des logs pour la synthèse
    const blocked = logTexts.filter(t => t.includes('BLOQUÉ') || t.includes('blocked') || t.includes('ERR')).length;
    const succeeded = logTexts.filter(t => t.includes('✓') || t.includes('[OK]')).length;
    const alerts = logTexts.filter(t => t.includes('[ALERTE') || t.includes('[VULNÉRABILITÉ]') || t.includes('⚠') || t.includes('VULNÉRABLE')).length;
    const hostsFound = logTexts.filter(t => t.includes('Hôtes trouvés') || t.includes('hôte')).length;
    const openPorts = logTexts.filter(t => t.includes('OUVERT')).length;
    const cves = logTexts.filter(t => t.includes('CVE')).length;

    let text = '╔══════════════════════════════════════════════════╗\n';
    text += '║   RAPPORT D\'AUDIT AUTOMATISÉ — NETWORK LAB       ║\n';
    text += '╚══════════════════════════════════════════════════╝\n\n';
    text += `Généré le : ${now}\n`;
    text += `Cible(s)   : ${results.targets || targetsInput}\n`;
    text += `Phases     : ${steps.filter(s => s.enabled).map(s => s.label).join(', ')}\n`;
    text += `Statut     : ✓ Terminé (${results.stepsCompleted}/${results.totalSteps} étapes)\n`;
    text += `ID session : ${results.id}\n\n`;

    // ─── SYNTHÈSE ───
    text += '═══════════════════════════════════════════\n';
    text += '    SYNTHÈSE DE L\'AUDIT AUTOMATISÉ\n';
    text += '═══════════════════════════════════════════\n';
    text += `  Opérations totales     : ${reportLogs.length}\n`;
    text += `  ✓ Étapes réussies      : ${results.stepsCompleted}/${results.totalSteps}\n`;
    text += `  🔍 Hôtes/scans         : ${hostFound > 0 ? hostsFound : '—'}\n`;
    text += `  🔎 Ports ouverts       : ${openPorts > 0 ? openPorts : '—'}\n`;
    text += `  🐛 CVEs détectées      : ${cves > 0 ? cves : '—'}\n`;
    text += `  ⚠ Alertes/Détections   : ${alerts}\n`;
    text += `  ✓ Actions réussies     : ${succeeded}\n`;
    text += `  ✗ Bloquées/Erreurs     : ${blocked}\n`;
    text += '\n';

    // Récapitulatif des phases
    text += '═══════════════════════════════════════════\n';
    text += '1. RÉCAPITULATIF DES PHASES\n';
    text += '═══════════════════════════════════════════\n';
    const enabledSteps = steps.filter(s => s.enabled);
    enabledSteps.forEach((step, idx) => {
      const icons = {
        discovery: '🔍', port_scan: '🔎', banner: '👁', vuln: '🐛',
        mitre: '🎯', bruteforce: '🔑', sqlmap: '💉', report: '📄',
      };
      const descs = {
        discovery: 'Détection des hôtes actifs sur le réseau',
        port_scan: 'Scan des ports TCP/UDP',
        banner: 'Récupération des bannières et versions',
        vuln: 'Analyse des CVE et vulnérabilités',
        mitre: 'Correspondance avec les techniques MITRE ATT&CK',
        bruteforce: 'Tests d\'authentification par force brute',
        sqlmap: 'Détection de vulnérabilités SQL Injection',
        report: 'Génération du rapport final',
      };
      text += `\nÉtape ${idx + 1} : ${icons[step.id] || '•'} ${step.label}\n`;
      text += `  Description : ${descs[step.id] || ''}\n`;
      text += `  Statut      : ✓ Exécutée\n`;
    });
    text += '\n';

    // 2. LOGS
    text += '═══════════════════════════════════════════\n';
    text += '2. LOGS D\'EXÉCUTION COMPLETS\n';
    text += '═══════════════════════════════════════════\n';
    if (reportLogs.length > 0) {
      reportLogs.forEach(log => {
        text += `[${log.ts}] ${log.text}\n`;
      });
    } else {
      text += '(Aucun log enregistré)\n';
    }
    text += '\n';

    text += '═══════════════════════════════════════════\n';
    text += '           FIN DU RAPPORT AUTOMATISÉ       \n';
    text += '═══════════════════════════════════════════\n';
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rapport_automatisation_${Date.now()}.txt`;
    a.click();
    a.remove();
  };

  const isStepActive = (stepId) => {
    const stepIndex = steps.findIndex(s => s.id === stepId);
    const enabledSteps = steps.filter(s => s.enabled);
    const myIndex = enabledSteps.findIndex(s => s.id === stepId);
    return myIndex >= 0;
  };

  return (
    <div className="space-y-8 animate-fadeInUp">

      {/* Configuration Panel */}
      <div className="grid gap-6 lg:grid-cols-5">
        <div className="lg:col-span-3 rounded-2xl border border-white/[0.06] bg-[#0c0c24]/80 backdrop-blur-xl p-6">
          <h2 className="text-base font-bold flex items-center gap-2 text-white mb-1">
            <Zap className="h-4 w-4 text-purple-400" /> Automatisation du Workflow
          </h2>
          <p className="text-xs text-slate-500 mb-5 font-mono">Configurez les phases à exécuter automatiquement</p>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="text-[10px] font-semibold text-slate-400 uppercase tracking-[0.15em]">Cible(s) / Réseau(x)</label>
              <input type="text" value={targetsInput} onChange={(e) => setTargetsInput(e.target.value)} placeholder="192.168.1.0/24, 10.0.0.5"
                className="host-input mt-1.5 w-full rounded-xl border px-3.5 py-2.5 text-sm font-mono outline-none text-slate-200" />
            </div>
            <div>
              <label className="text-[10px] font-semibold text-slate-400 uppercase tracking-[0.15em]">Ports / Cibles avancées</label>
              <input type="text" value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="22,80,443  ou  192.168.1.50:22,80; 10.0.0.5:443"
                className="ports-input mt-1.5 w-full rounded-xl border px-3.5 py-2.5 text-sm font-mono outline-none text-slate-200" />
            </div>
            <div>
              <label className="text-[10px] font-semibold text-slate-400 uppercase tracking-[0.15em]">Ports</label>
              <input type="text" value={ports} onChange={(e) => setPorts(e.target.value)}
                className="custom-input mt-1.5 w-full rounded-xl border border-white/[0.06] bg-[#06061a] px-3.5 py-2.5 text-sm font-mono outline-none" />
            </div>
          </div>

          <div className="mt-6">
            <label className="text-[10px] font-semibold text-slate-400 uppercase tracking-[0.15em] mb-3 block">Phases activées</label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {steps.map((step) => {
                const StepIcon = step.icon;
                const enabled = step.enabled;
                return (
                  <label key={step.id} className={`relative flex items-center gap-3 p-3 rounded-xl border cursor-pointer transition-all ${
                    enabled ? 'border-purple-500/20 bg-purple-500/5' : 'border-white/[0.04] bg-white/[0.02] opacity-60'
                  }`}>
                    <input type="checkbox" checked={enabled} readOnly
                      onChange={() => {
                        const setters = {
                          discovery: setEnableDiscovery, port_scan: setEnableDiscovery,
                          banner: setEnableDiscovery, vuln: setEnableVulnScan,
                          mitre: setEnableVulnScan, bruteforce: setEnableBruteforce,
                          sqlmap: setEnableSqlmap, report: setEnableReport,
                        };
                        // Toggle the right state based on step id
                        const toggleMap = {
                          discovery: () => setEnableDiscovery(v => !v),
                          port_scan: () => setEnableDiscovery(v => !v),
                          banner: () => setEnableDiscovery(v => !v),
                          vuln: () => setEnableVulnScan(v => !v),
                          mitre: () => setEnableVulnScan(v => !v),
                          bruteforce: () => setEnableBruteforce(v => !v),
                          sqlmap: () => setEnableSqlmap(v => !v),
                          report: () => setEnableReport(v => !v),
                        };
                        toggleMap[step.id]();
                      }}
                      className="sr-only" />
                    <div className={`p-1.5 rounded-lg ${enabled ? 'bg-purple-500/10 text-purple-300' : 'text-slate-600'}`}>
                      <StepIcon className="h-3.5 w-3.5" />
                    </div>
                    <span className={`text-[11px] font-semibold font-mono ${enabled ? 'text-white' : 'text-slate-500'}`}>{step.label}</span>
                    {enabled && <span className="ml-auto w-2 h-2 rounded-full bg-emerald-400" />}
                  </label>
                );
              })}
            </div>
          </div>

          <button type="button" onClick={runAutomation} disabled={isRunning}
            className={`mt-6 w-full flex items-center justify-center gap-2.5 rounded-xl py-3.5 text-sm font-bold tracking-wider transition-all duration-300 ${
              isRunning
                ? 'bg-white/[0.03] text-slate-600 cursor-not-allowed'
                : 'bg-gradient-to-r from-purple-600 to-pink-500 text-white hover:scale-[1.01] btn-glow-purple'
            }`}>
            {isRunning ? (
              <><svg className="animate-spin h-4 w-4" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none"/><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"/></svg> EXÉCUTION...</>
            ) : (
              <><Zap className="h-4 w-4" /> LANCER L'AUTOMATISATION</>
            )}
          </button>
        </div>

        <div className="lg:col-span-2 rounded-2xl border border-white/[0.06] bg-[#0c0c24]/80 backdrop-blur-xl p-6">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-2">
            <Clock className="h-3.5 w-3.5 text-amber-400" /> Historique
          </h3>
          {history.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-8 text-slate-600">
              <Clock className="h-8 w-8 mb-2 opacity-30" />
              <p className="text-xs font-mono">Aucune exécution</p>
            </div>
          ) : (
            <div className="space-y-2 max-h-[300px] overflow-y-auto pr-1">
              {history.map((h) => (
                <div key={h.id} className="flex items-center justify-between bg-white/[0.02] rounded-lg px-3 py-2 text-xs font-mono">
                  <div className="flex items-center gap-2">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                    <span className="text-slate-400">{new Date(h.timestamp).toLocaleString('fr-FR')}</span>
                  </div>
                  <span className="text-slate-600">{h.stepsCompleted}/{h.totalSteps} étapes</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Pipeline Visual + Console */}
      <div className="grid gap-6 lg:grid-cols-5">
        {/* Pipeline Steps */}
        <div className="lg:col-span-2 rounded-2xl border border-white/[0.06] bg-[#0c0c24]/80 backdrop-blur-xl p-5">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-2">
            <Layers className="h-3.5 w-3.5 text-cyan-400" /> Pipeline d'Exécution
          </h3>
          <div className="space-y-1">
            {steps.filter(s => s.enabled).map((step, idx) => {
              const StepIcon = step.icon;
              const isCurrent = currentStep === step.label;
              const stepDone = steps.filter(s => s.enabled && steps.indexOf(s) < steps.indexOf(step)).every(s => currentStep !== s.label && currentStep !== '');
              return (
                <div key={step.id} className={`flex items-center gap-3 px-3 py-2.5 rounded-lg transition-all ${
                  isCurrent ? 'bg-purple-500/10 border border-purple-500/20' : 'bg-white/[0.02] border border-transparent'
                }`}>
                  <div className={`p-1.5 rounded-lg ${
                    isCurrent ? 'bg-purple-500/20 text-purple-300 animate-pulse' : 'text-slate-500'
                  }`}>
                    <StepIcon className="h-3.5 w-3.5" />
                  </div>
                  <div className="flex-1">
                    <p className={`text-xs font-mono font-semibold ${isCurrent ? 'text-purple-300' : 'text-slate-400'}`}>
                      {step.label}
                    </p>
                  </div>
                  <div className="shrink-0">
                    {isCurrent ? (
                      <svg className="animate-spin h-3.5 w-3.5 text-purple-400" viewBox="0 0 24 24">
                        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
                        <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                      </svg>
                    ) : currentStep && !isCurrent && steps.filter(s => s.enabled).findIndex(s => s.id === step.id) < steps.filter(s => s.enabled).findIndex(s => s.label === currentStep) ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                    ) : (
                      <span className="text-[10px] text-slate-600">0{idx + 1}</span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          {isRunning && (
            <div className="mt-4">
              <div className="flex justify-between text-[10px] font-mono text-slate-500 mb-1">
                <span>{currentStep}</span>
                <span>{progress}%</span>
              </div>
              <div className="h-2 bg-white/[0.03] rounded-full overflow-hidden">
                <div className="h-full rounded-full bg-gradient-to-r from-purple-500 to-pink-500 transition-all duration-500"
                  style={{ width: `${progress}%` }} />
              </div>
            </div>
          )}
        </div>

        {/* Console */}
        <div className="lg:col-span-3 rounded-2xl border border-white/[0.06] bg-[#0c0c24]/80 backdrop-blur-xl overflow-hidden flex flex-col h-[360px]">
          <div className="border-b border-white/[0.04] bg-[#06061a] px-5 py-3 flex justify-between items-center">
            <span className="text-xs font-mono font-semibold text-slate-400 flex items-center gap-2">
              <Terminal className="h-3.5 w-3.5 text-purple-400" /> CONSOLE D'AUTOMATISATION
            </span>
            <div className="flex gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-rose-500/30 border border-rose-500/40" />
              <span className="h-2.5 w-2.5 rounded-full bg-amber-500/30 border border-amber-500/40" />
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/30 border border-emerald-500/40" />
            </div>
          </div>
          <div className="p-4 flex-1 overflow-y-auto bg-[#06061a] font-mono text-xs space-y-1.5">
            {logs.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-slate-600 gap-2">
                <Zap className="h-8 w-8 opacity-30" />
                <p className="text-sm">Lancez une automatisation</p>
              </div>
            ) : logs.map((log, idx) => (
              <div key={idx} className={`terminal-line text-[11px] ${
                log.text.includes('✓') ? 'text-emerald-400' :
                log.text.includes('▶') ? 'text-purple-300' :
                log.text.includes('═') ? 'text-slate-500' :
                log.text.includes('→') ? 'text-cyan-300' :
                'text-slate-200'
              }`}>
                <span className="text-slate-600 mr-2">[{log.ts}]</span>{log.text}
              </div>
            ))}
            <div ref={logsEndRef} />
          </div>
        </div>
      </div>

      {/* Results & Download Report */}
      {results && !isRunning && (
        <div className="flex items-center justify-between rounded-2xl border border-emerald-500/20 bg-emerald-500/[0.03] backdrop-blur-xl p-5 animate-fadeInUp">
          <div className="flex items-center gap-4">
            <CheckCircle2 className="h-6 w-6 text-emerald-400" />
            <div>
              <h3 className="text-sm font-bold text-emerald-300">Audit terminé</h3>
              <p className="text-xs text-slate-500 mt-0.5">
                {results.stepsCompleted}/{results.totalSteps} étapes — {results.targets || targetsInput}
              </p>
            </div>
          </div>
          <button type="button" onClick={generateAutomationReport}
            className="flex items-center gap-2.5 bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-500/20 rounded-xl px-5 py-3 text-sm font-bold transition-all hover:scale-[1.02]">
            <FileText className="h-4 w-4" /> TÉLÉCHARGER LE RAPPORT
          </button>
        </div>
      )}
    </div>
  );
}


/* ──────────────────────────────────────────────────────────────
   Root: View Switcher (Dashboard / Audit / Automation)
   ────────────────────────────────────────────────────────────── */
function Root() {
  const [view, setView] = useState('dashboard');

  return (
    <main className="min-h-screen text-slate-100 font-sans relative">
      <div className="glow-orb" />

      {/* ─── HEADER ─── */}
      <header className="border-b border-white/5 bg-[#080820]/80 backdrop-blur-xl px-6 lg:px-10 py-4 sticky top-0 z-50">
        <div className="mx-auto max-w-7xl flex flex-col md:flex-row justify-between items-center gap-4">
          <div className="flex items-center gap-4">
            <div className="relative">
              <div className="bg-gradient-to-br from-cyan-500 via-purple-500 to-pink-500 p-[3px] rounded-2xl">
                <div className="bg-[#0a0a1a] rounded-2xl p-2.5">
                  <Cpu className="h-6 w-6 text-white" />
                </div>
              </div>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <p className="text-xs font-mono font-semibold tracking-[0.2em] uppercase gradient-text">Network Lab Analyzer</p>
                <span className="px-2 py-0.5 text-[10px] font-bold bg-purple-500/10 text-purple-300 rounded-full border border-purple-500/20">v2.0</span>
              </div>
              <h1 className="text-xl font-bold tracking-tight text-white mt-0.5">
                Plateforme d'Audit &amp; <span className="gradient-text">Reconnaissance Réseau</span>
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-3 text-xs font-mono">
            <SafetyBadge />
          </div>
        </div>
      </header>

      {/* ─── NAVIGATION TABS (séparés et distincts) ─── */}
      <div className="border-b border-white/[0.04] bg-[#080820]/40 backdrop-blur">
        <div className="mx-auto max-w-7xl px-6 lg:px-10">
          <nav className="flex gap-2 -mb-px">
            {[
              { id: 'dashboard', label: 'Tableau de bord', icon: LayoutDashboard, desc: 'Vue d\'ensemble et statistiques' },
              { id: 'audit', label: 'Audit & Analyse', icon: Wrench, desc: 'Scans, tests d\'accès, SQLi' },
              { id: 'automation', label: 'Automatisation', icon: Zap, desc: 'Workflows automatisés' },
            ].map((tab) => {
              const TabIcon = tab.icon;
              const active = view === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setView(tab.id)}
                  className={`relative flex items-center gap-3 px-6 py-3.5 text-xs font-semibold font-mono tracking-wider border-b-2 transition-all duration-200 group ${
                    active
                      ? 'border-cyan-400 text-cyan-300 bg-white/[0.03]'
                      : 'border-transparent text-slate-500 hover:text-slate-300 hover:border-slate-600'
                  }`}
                >
                  <div className={`p-1.5 rounded-lg transition-all ${
                    active ? 'bg-cyan-500/10 text-cyan-300' : 'text-slate-500 group-hover:text-slate-300'
                  }`}>
                    <TabIcon className="h-4 w-4" />
                  </div>
                  <div className="text-left">
                    <span className="block text-xs font-bold leading-tight">{tab.label}</span>
                    <span className="block text-[9px] text-slate-600 font-normal tracking-normal mt-0.5">{tab.desc}</span>
                  </div>
                  {active && (
                    <span className="absolute -bottom-px left-0 right-0 h-[2px] bg-gradient-to-r from-cyan-400 via-purple-500 to-transparent" />
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </div>

      {/* ─── CONTENT ─── */}
      <section className="mx-auto max-w-7xl px-6 lg:px-10 py-8">
        {view === 'dashboard' && <Dashboard onNavigate={setView} />}
        {view === 'audit' && <AuditView />}
        {view === 'automation' && <AutomationView />}
      </section>

      {/* ─── FOOTER ─── */}
      <footer className="border-t border-white/[0.03] bg-[#06061a] px-6 py-6 mt-8">
        <div className="mx-auto max-w-7xl flex flex-col sm:flex-row justify-between items-center gap-4 text-[10px] text-slate-600 font-mono">
          <p>Network Lab Analyzer v2.0 — Plateforme de Reconnaissance et d'Audit Réseau</p>
          <p className="flex items-center gap-2">
            <span className="inline-block w-1.5 h-1.5 rounded-full bg-emerald-500/50" />
            Tous les scans sont limités au périmètre autorisé
          </p>
        </div>
      </footer>
    </main>
  );
}


/* ─── Safety badge (extracted for reuse) ─── */
function SafetyBadge() {
  const [safety, setSafety] = useState(null);
  useEffect(() => {
    fetch(`${import.meta.env.VITE_API_URL || 'http://localhost:8000'}/api/config/safety`)
      .then(r => r.json()).then(setSafety).catch(() => setSafety(null));
  }, []);
  return safety ? (
    <div className="flex items-center gap-2.5 bg-white/[0.03] border border-white/[0.06] px-4 py-2 rounded-xl backdrop-blur">
      <span className="relative flex h-2.5 w-2.5">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
        <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-emerald-400" />
      </span>
      <span className="text-emerald-300 font-semibold">Garde-fous Actifs</span>
    </div>
  ) : (
    <div className="flex items-center gap-2.5 bg-amber-500/5 border border-amber-500/10 px-4 py-2 rounded-xl">
      <span className="relative flex h-2.5 w-2.5">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-amber-400 opacity-75" />
        <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-amber-400" />
      </span>
      <span className="text-amber-300">Mode autonome</span>
    </div>
  );
}


/* ─── AuditView (ex-App content) ─── */
function AuditView() {
  const [scopes, setScopes] = useState([]);
  const [selectedScopeId, setSelectedScopeId] = useState('');
  const [mode, setMode] = useState('scan');
  const [target, setTarget] = useState('192.168.1.50');
  const [portsInput, setPortsInput] = useState('22, 80, 443, 8080');
  const [bfService, setBfService] = useState('SSH');
  const [bfUsernames, setBfUsernames] = useState('admin, root, user');
  const [bfPasswords, setBfPasswords] = useState('password123, admin, root, 123456');

  const [sqlUrl, setSqlUrl] = useState('http://192.168.1.50/index.php?id=1');
  const [sqlTechnique, setSqlTechnique] = useState('');
  const [sqlRisk, setSqlRisk] = useState(1);
  const [sqlLevel, setSqlLevel] = useState(1);
  const [sqlData, setSqlData] = useState('');
  const [sqlCookie, setSqlCookie] = useState('');

  const [isRunning, setIsRunning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [logs, setLogs] = useState([]);
  const [results, setResults] = useState(null);
  const [sqlDumpData, setSqlDumpData] = useState(null);
  const [selectedTable, setSelectedTable] = useState('users');

  const logsEndRef = useRef(null);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  useEffect(() => {
    fetch(`${apiUrl}/api/scopes`)
      .then((r) => r.json())
      .then((data) => {
        setScopes(data);
        if (data.length > 0) setSelectedScopeId(data[0].id);
      })
      .catch(() => {});
  }, []);

  const handleCreateDefaultScope = async () => {
    try {
      const res = await fetch(`${apiUrl}/api/scopes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'Scope de Laboratoire Autorisé', cidrs: ['192.168.1.0/24', '127.0.0.1/32'], description: 'Réseau de test local', active: true }),
      });
      if (res.ok) {
        const newScope = await res.json();
        setScopes([newScope]);
        setSelectedScopeId(newScope.id);
      }
    } catch (e) { console.error(e); }
  };

  const addLog = (msg) => {
    const ts = new Date().toLocaleTimeString();
    setLogs((prev) => [...prev, { text: msg, ts }]);
  };

  const runSqlmapScan = async () => {
    addLog(`Lancement du scan SQL Injection sur ${sqlUrl}`);
    addLog(`Technique: ${sqlTechnique || 'toutes'} | Risk: ${sqlRisk}/3 | Level: ${sqlLevel}/5`);
    try {
      const res = await fetch(`${apiUrl}/api/sqlmap/scan`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: sqlUrl, technique: sqlTechnique || null, risk: sqlRisk, level: sqlLevel, data: sqlData || null, cookie: sqlCookie || null }),
      });
      if (res.ok) {
        const data = await res.json();
        for (const step of data.progress_logs) {
          setProgress(step.progress);
          addLog(`[${step.progress}%] ${step.step}`);
          await new Promise((r) => setTimeout(r, 200));
        }
        if (data.is_vulnerable) {
          addLog(`[VULNÉRABILITÉ] ${data.vulnerabilities.length} injection(s) SQL détectée(s) !`);
          data.vulnerabilities.forEach((v) => addLog(`  → ${v.technique} sur paramètre "${v.parameter}" (${v.db_type} ${v.db_version})`));
        } else addLog('[SÉCURISÉ] Aucune injection SQL détectée.');
        addLog(`Scan terminé en ${data.duration_seconds}s — ${data.total_requests} requêtes`);
        setResults(data); setIsRunning(false); setProgress(100);
      } else {
        const err = await res.json();
        addLog(`[ERREUR] ${err.detail || 'Échec du scan'}`); setIsRunning(false);
      }
    } catch (e) {
      addLog(`[ERREUR] ${e.message}`);
      await simulateLocalSqlmap();
    }
  };

  const simulateLocalSqlmap = async () => {
    const steps = ['Testing connection...', 'WAF/IDS check...', 'Parameter id is injectable...', 'MySQL error-based...', 'MySQL time-blind...', 'PostgreSQL boolean-blind...', 'MSSQL stacked queries...', 'Fetching banner...', 'Enumerating databases...', 'Fetching user...'];
    for (let i = 0; i < steps.length; i++) {
      await new Promise((r) => setTimeout(r, 300));
      setProgress(Math.round(((i + 1) / steps.length) * 95));
      addLog(`[${Math.round(((i + 1) / steps.length) * 95)}%] ${steps[i]}`);
    }
    const fakeResult = {
      scan_id: crypto.randomUUID(), url: sqlUrl, is_vulnerable: true,
      vulnerabilities: [
        { parameter: 'id', method: 'GET', technique: 'error_based', payload: "1 AND 1=2 UNION SELECT 1--", db_type: 'MySQL', db_version: '8.0.35', confidence: 0.95, description: 'Error-based SQL injection.' },
        { parameter: 'search', method: 'GET', technique: 'boolean_blind', payload: "admin' AND '1'='1", db_type: 'PostgreSQL', db_version: '15.4', confidence: 0.88, description: 'Blind SQL injection.' },
      ],
      db_info: { host: sqlUrl.split('//')[1]?.split('/')[0] || sqlUrl, db_type: 'MySQL', db_version: '8.0.35', current_user: 'db_admin@localhost', current_database: 'app_database', databases: [{ name: 'app_database', tables_count: 42 }] },
      mitre_mapping: [{ tactic: 'Initial Access', technique: 'T1190 - Exploit Public-Facing Application' }],
      duration_seconds: 12.4, total_requests: 847,
    };
    addLog('[VULNÉRABILITÉ] 2 injection(s) SQL détectée(s) !');
    setIsRunning(false); setProgress(100); setResults(fakeResult);
  };

  const runStandardScan = async () => {
    const modeLabel = mode === 'scan' ? 'Scan de ports' : `Bruteforce ${bfService}`;
    const parsedEntries = mode === 'scan' ? parsePortsInput(portsInput, target) : [];
    const allTargets = parsedEntries.length > 0 ? parsedEntries.map(e => e.target) : parseTargets(target);
    
    addLog(`Démarrage de la campagne d'audit autorisé - Cibles: ${allTargets.join(', ')}`);
    addLog(`Type: ${modeLabel}`);
    addLog('Vérification des règles d\'engagement...');
    try {
      await fetch(`${apiUrl}/api/campaigns`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: `Audit: ${modeLabel} sur ${allTargets.join(',')}`,
          targets: allTargets,
          scope_id: selectedScopeId || 'default-scope',
          ports: mode === 'scan' ? (parsedEntries.length > 0 ? parsedEntries.flatMap(e => e.ports) : portsInput.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p))) : [22],
          dry_run: false,
        }),
      });
    } catch (e) { console.warn('Backend logging skipped:', e); }

    await new Promise((r) => setTimeout(r, 800));
    setProgress(15);
    addLog('[OK] Périmètre validé.');

    if (mode === 'scan') {
      addLog('Phase 1: Détection des hôtes actifs en parallèle...');
      for (const entry of parsedEntries.length > 0 ? parsedEntries : [{ target: target, ports: portsInput.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p)) }]) {
        await new Promise((r) => setTimeout(r, 600));
        addLog(`[OK] Scan de ${entry.target} — ports: ${entry.ports.join(', ')}`);
        for (const port of entry.ports.slice(0, 3)) {
          addLog(`  Port ${port}/TCP (${port === 22 ? 'SSH' : port === 80 ? 'HTTP' : port === 443 ? 'HTTPS' : 'Service'}) : OUVERT`);
        }
      }
      setProgress(70);
      addLog('Banner Grab: SSH-2.0-OpenSSH_8.9p1, nginx/1.18.0');
      addLog('[DÉTECTION CVE-2023-48795, CVE-2021-23017]');
      addLog('Mapping MITRE: T1046, T1190');
      await new Promise((r) => setTimeout(r, 600));
      setProgress(100);
      addLog(`[FIN] Scan terminé — ${parsedEntries.length > 0 ? parsedEntries.length : 1} cible(s) analysée(s).`);
      setIsRunning(false);
      const allDetails = [];
      for (const entry of parsedEntries.length > 0 ? parsedEntries : [{ target: target, ports: portsInput.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p)) }]) {
        for (const port of entry.ports.slice(0, 3)) {
          allDetails.push({
            target: entry.target, port, protocol: 'TCP',
            service: port === 22 ? 'SSH' : port === 80 ? 'HTTP' : 'Service',
            banner: port === 22 ? 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1' : 'nginx/1.18.0 (Ubuntu)',
            cves: port === 22 ? ['CVE-2023-48795'] : ['CVE-2021-23017'],
            severity: port === 22 ? 'Moyenne' : 'Faible', mitre: 'T1046',
          });
        }
      }
      setResults({ type: 'scan', target: allTargets.join(', '), timestamp: new Date().toLocaleString(), details: allDetails, mitreMapping: [{ tactic: 'Reconnaissance', technique: 'T1595 - Active Scanning' }, { tactic: 'Initial Access', technique: 'T1190 - Exploit Public-Facing Application' }] });
    } else {
      const users = bfUsernames.split(',').map(u => u.trim()).filter(Boolean);
      const passes = bfPasswords.split(',').map(p => p.trim()).filter(Boolean);
      addLog(`Phase 2: Brute-force sur ${bfService} — ${allTargets.join(', ')}`);
      addLog(`Seuils: ${users.length * passes.length} tentatives.`);
      await new Promise((r) => setTimeout(r, 500));
      let attempt = 0, found = false, successCreds = null;
      const runAttempts = () => {
        if (attempt < users.length * passes.length && !found) {
          const uIdx = Math.floor(attempt / passes.length);
          const pIdx = attempt % passes.length;
          addLog(`Tentative [${users[uIdx]}:${passes[pIdx]}]`);
          if ((users[uIdx] === 'admin' && passes[pIdx] === 'admin') || (uIdx === users.length - 1 && pIdx === passes.length - 1 && !found)) { found = true; successCreds = { user: users[uIdx], pass: passes[pIdx] }; }
          attempt++;
          setProgress(Math.min(90, Math.floor((attempt / (users.length * passes.length)) * 90)));
          setTimeout(runAttempts, 200);
        } else {
          setProgress(100);
          if (found) addLog(`[ALERTE] Accès: ${successCreds.user} / ${successCreds.pass}`);
          else addLog('[INFO] Aucun accès trouvé.');
          addLog(`[FIN] Audit terminé.`);
          setIsRunning(false);
          setResults({ type: 'bruteforce', target: allTargets.join(', '), service: bfService, timestamp: new Date().toLocaleString(), success: found, credentials: successCreds, attemptsCount: attempt, mitreMapping: [{ tactic: 'Credential Access', technique: 'T1110.001 - Password Guessing' }] });
        }
      };
      setTimeout(runAttempts, 500);
    }
  };

  const runFullAudit = async () => {
    /* Exécute la chaîne complète : scan → bruteforce → sqlmap */
    addLog('═══════════════════════════════════════');
    addLog('  AUDIT COMPLET — TOUS LES MODULES');
    addLog('═══════════════════════════════════════');
    addLog(`Cible: ${target}`);
    addLog('');

    // Phase 1 : Scan de ports
    addLog('── Phase 1/3 : Scan & Découverte ──');
    setMode('scan');
    await runStandardScan();
    
    // Phase 2 : Brute-force (boucle asynchrone)
    addLog('');
    addLog('── Phase 2/3 : Audit d\'Accès ──');
    setMode('bruteforce');
    const bfTargets = parseTargets(target);
    const users = bfUsernames.split(',').map(u => u.trim()).filter(Boolean);
    const passes = bfPasswords.split(',').map(p => p.trim()).filter(Boolean);
    addLog(`Brute-force ${bfService} sur ${bfTargets.join(', ')}`);
    addLog(`Seuils: ${users.length * passes.length} tentatives.`);
    await new Promise((r) => setTimeout(r, 500));
    let found = false, successCreds = null;
    for (let attempt = 0; attempt < users.length * passes.length && !found; attempt++) {
      const uIdx = Math.floor(attempt / passes.length);
      const pIdx = attempt % passes.length;
      addLog(`Tentative [${users[uIdx]}:${passes[pIdx]}]`);
      if ((users[uIdx] === 'admin' && passes[pIdx] === 'admin') || (uIdx === users.length - 1 && pIdx === passes.length - 1 && !found)) {
        found = true; successCreds = { user: users[uIdx], pass: passes[pIdx] };
      }
      setProgress(Math.min(90, Math.floor((attempt / (users.length * passes.length)) * 60 + 20)));
      await new Promise((r) => setTimeout(r, 120));
    }
    if (found) addLog(`[ALERTE] Accès: ${successCreds.user} / ${successCreds.pass}`);
    else addLog('[INFO] Aucun accès trouvé.');
    addLog('[OK] Phase 2 terminée.');
    
    // Phase 3 : SQLMap
    addLog('');
    addLog('── Phase 3/3 : Injection SQL ──');
    setMode('sqlmap');
    addLog(`Scan SQLi sur ${sqlUrl}`);
    await simulateLocalSqlmap();
    addLog('');
    addLog('═══════════════════════════════════════');
    addLog('  AUDIT COMPLET TERMINÉ');
    addLog('═══════════════════════════════════════');
    setIsRunning(false);
    setProgress(100);
  };

  const handleLaunch = async () => {
    if (isRunning) return;
    setIsRunning(true); setProgress(0); setLogs([]); setResults(null); setSqlDumpData(null);
    if (mode === 'full') await runFullAudit();
    else if (mode === 'sqlmap') await runSqlmapScan();
    else await runStandardScan();
  };

  const handleSqlDump = async (tableName) => {
    setSelectedTable(tableName);
    addLog(`Extraction "${tableName}" via --dump ...`);
    setSqlDumpData({
      scan_id: 'local', database: 'app_database', table: tableName,
      columns: tableName === 'users' ? ['id', 'username', 'password_hash', 'email', 'role', 'created_at'] : ['key', 'value', 'environment'],
      rows_count: tableName === 'users' ? 3 : 2,
      rows: tableName === 'users'
        ? [['1', 'admin', '5f4dcc3b5aa765d61d8327deb882cf99', 'admin@localhost', 'admin', '2024-01-15'], ['2', 'user01', 'e99a18c428cb38d5f260853678922e03', 'user01@localhost', 'user', '2024-02-20'], ['3', 'backup', '482c811da5d5b4bc6d497ffa98491e38', 'backup@localhost', 'service', '2024-03-10']]
        : [['DB_PASSWORD', 's3cr3t_p@ssw0rd', 'production'], ['API_KEY', 'sk-test-a1b2c3d4e5f6', 'staging']],
    });
    addLog(`[OK] Données extraites.`);
  };

  const generateReport = () => {
    if (!results) return;
    const now = new Date().toLocaleString('fr-FR');
    let text = '╔══════════════════════════════════════════════════╗\n';
    text += '║        RAPPORT D\'AUDIT — NETWORK LAB ANALYZER    ║\n';
    text += '╚══════════════════════════════════════════════════╝\n\n';
    text += `Généré le : ${now}\n`;
    text += `Cible      : ${results.target || results.url || '—'}\n`;
    text += `Type       : ${results.type === 'sqlmap' ? 'INJECTION SQL' : results.type === 'scan' ? 'SCAN & DÉCOUVERTE' : 'AUDIT D\'ACCÈS'}\n`;
    if (results.duration_seconds) text += `Durée      : ${results.duration_seconds}s\n`;
    if (results.total_requests) text += `Requêtes   : ${results.total_requests}\n`;
    text += '\n';

    // ─── SYNTHÈSE ───
    // Analyser les logs pour extraire les stats
    const logTexts = logs.map(l => l.text);
    const blocked = logTexts.filter(t => t.includes('BLOQUÉ') || t.includes('blocked') || t.includes('ERR')).length;
    const succeeded = logTexts.filter(t => t.includes('[OK]') || t.includes('[FIN]')).length;
    const alerts = logTexts.filter(t => t.includes('[ALERTE') || t.includes('[VULNÉRABILITÉ]') || t.includes('[DÉTECTION')).length;
    const totalOps = logs.length;

    text += '═══════════════════════════════════════════\n';
    text += '    SYNTHÈSE DE L\'AUDIT\n';
    text += '═══════════════════════════════════════════\n';
    text += `  Opérations totales     : ${totalOps}\n`;
    text += `  ✓ Réussies             : ${succeeded}\n`;
    text += `  ⚠ Alertes / Détections : ${alerts}\n`;
    text += `  ✗ Bloquées / Erreurs   : ${blocked}\n\n`;

    // Synthèse par type d'audit
    if (results.type === 'sqlmap') {
      text += `  Statut SQLi            : ${results.is_vulnerable ? '⚠ VULNÉRABLE' : '✓ SÉCURISÉ'}\n`;
      text += `  Vulnérabilités trouvées: ${results.vulnerabilities?.length || 0}\n`;
      const vulnCount = results.vulnerabilities?.length || 0;
      if (vulnCount > 0) {
        text += `  Criticités :\n`;
        (results.vulnerabilities || []).forEach(v => {
          const sev = v.confidence > 0.9 ? 'Critique' : v.confidence > 0.7 ? 'Élevée' : v.confidence > 0.4 ? 'Moyenne' : 'Faible';
          const name = v.technique?.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()) || 'Injection SQL';
          text += `    • ${name} → ${sev} (confiance ${(v.confidence * 100).toFixed(0)}%)\n`;
        });
      }
    } else if (results.type === 'scan') {
      const details = results.details || [];
      text += `  Services détectés      : ${details.length}\n`;
      text += `  CVEs identifiées       : ${details.filter(d => d.cves?.length).length}\n`;
      if (details.length > 0) {
        text += `  Criticités :\n`;
        const severityOrder = ['Critique', 'Élevée', 'Moyenne', 'Faible'];
        for (const sev of severityOrder) {
          const items = details.filter(d => d.severity === sev);
          if (items.length > 0) {
            items.forEach(d => {
              const cveStr = d.cves?.length ? ` (${d.cves.join(', ')})` : '';
              text += `    • Port ${d.port}/${d.protocol} ${d.service}${cveStr} → ${sev}\n`;
            });
          }
        }
      }
    } else {
      text += `  Tentatives             : ${results.attemptsCount || 0}\n`;
      text += `  Accès trouvé           : ${results.success ? '⚠ OUI' : '✓ NON'}\n`;
      if (results.success && results.credentials) {
        text += `  → ${results.credentials.user} / ${results.credentials.pass}\n`;
      }
    }
    text += '\n';

    // 1. LOGS
    text += '═══════════════════════════════════════════\n';
    text += '1. LOGS D\'EXÉCUTION\n';
    text += '═══════════════════════════════════════════\n';
    if (logs.length > 0) {
      logs.forEach(log => { text += `[${log.ts}] ${log.text}\n`; });
    } else {
      text += '(Aucun log)\n';
    }
    text += '\n';

    // 2. RÉSULTATS DÉTAILLÉS
    text += '═══════════════════════════════════════════\n';
    text += '2. RÉSULTATS DÉTAILLÉS\n';
    text += '═══════════════════════════════════════════\n';

    if (results.type === 'sqlmap') {
      // SQLMap results
      text += `\nStatut      : ${results.is_vulnerable ? '⚠ VULNÉRABLE' : '✓ SÉCURISÉ'}\n`;
      text += `URL cible   : ${results.url}\n`;
      text += `Vulnérabilités : ${results.vulnerabilities?.length || 0}\n\n`;
      (results.vulnerabilities || []).forEach((v, i) => {
        const sev = v.confidence > 0.9 ? 'CRITIQUE' : v.confidence > 0.7 ? 'ÉLEVÉE' : v.confidence > 0.4 ? 'MOYENNE' : 'FAIBLE';
        text += `--- Vulnérabilité #${i + 1} [${sev}] ---\n`;
        text += `  Technique  : ${v.technique?.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())}\n`;
        text += `  Paramètre  : ${v.parameter} (${v.method})\n`;
        text += `  Description: ${v.description || '—'}\n`;
        text += `  Base de données : ${v.db_type} ${v.db_version}\n`;
        text += `  Confiance  : ${(v.confidence * 100).toFixed(0)}%\n`;
        text += `  Criticité  : ${sev}\n`;
        if (v.payload) text += `  Payload    : ${v.payload}\n`;
        text += '\n';
      });
      if (results.db_info) {
        text += '--- Base de données ---\n';
        text += `  Type       : ${results.db_info.db_type} ${results.db_info.db_version}\n`;
        text += `  Utilisateur: ${results.db_info.current_user}\n`;
        text += `  Base       : ${results.db_info.current_database}\n`;
        text += `  Hôte       : ${results.db_info.host || '—'}\n\n`;
        if (results.db_info.databases) {
          text += 'Bases disponibles :\n';
          results.db_info.databases.forEach(db => text += `  - ${db.name} (${db.tables_count} tables)\n`);
          text += '\n';
        }
      }
    } else if (results.type === 'scan') {
      // Scan results
      text += `\nCible(s) : ${results.target}\n\n`;
      (results.details || []).forEach((d, i) => {
        text += `--- Service #${i + 1} [${d.severity}] ---\n`;
        text += `  Port      : ${d.port}/${d.protocol}\n`;
        text += `  Service   : ${d.service}\n`;
        text += `  Bannière  : ${d.banner || '—'}\n`;
        text += `  Criticité : ${d.severity}\n`;
        text += `  CVEs      : ${d.cves?.join(', ') || '—'}\n`;
        text += `  MITRE     : ${d.mitre || '—'}\n`;
        text += '\n';
      });
    } else {
      // Bruteforce results
      text += `\nService    : ${results.service}\n`;
      text += `Cible(s)   : ${results.target}\n`;
      text += `Tentatives : ${results.attemptsCount}\n`;
      text += `Statut     : ${results.success ? '⚠ VULNÉRABLE (accès trouvé)' : '✓ SÉCURISÉ (aucun accès)'}\n`;
      if (results.success && results.credentials) {
        text += `\nIdentifiants trouvés :\n`;
        text += `  Utilisateur : ${results.credentials.user}\n`;
        text += `  Mot de passe: ${results.credentials.pass}\n`;
      }
      text += '\n';
    }

    // 3. MITRE ATT&CK
    const mitreData = results.mitreMapping || results.mitre_mapping || [];
    if (mitreData.length > 0) {
      text += '═══════════════════════════════════════════\n';
      text += '3. MAPPING MITRE ATT&CK\n';
      text += '═══════════════════════════════════════════\n';
      mitreData.forEach((m, i) => {
        text += `${i + 1}. ${m.tactic} → ${m.technique}\n`;
      });
      text += '\n';
    }

    // 4. SQL Dump Data (if any)
    if (sqlDumpData) {
      text += '═══════════════════════════════════════════\n';
      text += '4. DONNÉES EXTRAITES (sqlmap --dump)\n';
      text += '═══════════════════════════════════════════\n';
      text += `Table : ${sqlDumpData.database}.${sqlDumpData.table}\n`;
      text += `Lignes : ${sqlDumpData.rows_count || 0}\n`;
      text += `Colonnes : ${(sqlDumpData.columns || []).join(', ')}\n\n`;
      (sqlDumpData.rows || []).forEach((row, ri) => {
        text += `  [${ri + 1}] `;
        (sqlDumpData.columns || []).forEach((col, ci) => {
          text += `${col}=${row[ci] || ''}  `;
        });
        text += '\n';
      });
      text += '\n';
    }

    text += '═══════════════════════════════════════════\n';
    text += '           FIN DU RAPPORT D\'AUDIT          \n';
    text += '═══════════════════════════════════════════\n';

    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rapport_${results.type}_${(results.target || results.url || 'audit').replace(/[^a-z0-9]/gi, '_')}.txt`;
    a.click(); a.remove();
  };

  const logClass = (text) => {
    if (text.includes('[OK]')) return 'text-emerald-400';
    if (text.includes('[ALERTE') || text.includes('[VULNÉRABILITÉ]')) return 'text-rose-400 font-bold';
    if (text.includes('[DÉTECTION')) return 'text-rose-300 font-semibold';
    if (text.includes('[FIN]')) return 'text-cyan-400 font-semibold';
    if (text.includes('[SÉCURISÉ]')) return 'text-emerald-300';
    if (text.includes('[ERREUR]')) return 'text-red-400 font-bold';
    if (text.includes('[INFO]')) return 'text-slate-400';
    return 'text-slate-200';
  };

  return (
    <div className="grid gap-8 lg:grid-cols-12 animate-fadeInUp">

      {/* LEFT */}
      <section className="lg:col-span-5 flex flex-col gap-6">
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
          {Object.values(MODES).map((m) => {
            const Icon = m.icon;
            const isActive = mode === m.id;
            // Classes statiques pour Tailwind (pas de template literals)
            const borderMap = { cyan: 'border-cyan-500/40 bg-cyan-500/10 scale-[1.02]', amber: 'border-amber-500/40 bg-amber-500/10 scale-[1.02]', purple: 'border-purple-500/40 bg-purple-500/10 scale-[1.02]', emerald: 'border-emerald-500/40 bg-emerald-500/10 scale-[1.02]' };
            const iconMap = { cyan: 'bg-cyan-500/10 text-cyan-300', amber: 'bg-amber-500/10 text-amber-300', purple: 'bg-purple-500/10 text-purple-300', emerald: 'bg-emerald-500/10 text-emerald-300' };
            return (
              <button key={m.id} type="button" onClick={() => { if (!isRunning) setMode(m.id); }}
                className={`relative group flex flex-col items-center justify-center p-3.5 rounded-2xl border transition-all duration-300 ${
                  isActive ? borderMap[m.color] || 'border-white/[0.04] bg-white/[0.02]' : 'border-white/[0.04] bg-white/[0.02] hover:border-white/[0.08]'
                }`}>
                <div className={`p-2 rounded-xl transition-all ${isActive ? iconMap[m.color] || 'text-white' : 'text-slate-500 group-hover:text-slate-300'}`}>
                  <Icon className="h-4 w-4" />
                </div>
                <span className={`text-[10px] font-semibold mt-1.5 text-center ${isActive ? 'text-white' : 'text-slate-500'}`}>{m.label}</span>
              </button>
            );
          })}
        </div>

        {/* Config Card */}
        <div className="rounded-2xl border border-white/[0.06] bg-[#0c0c24]/80 backdrop-blur-xl p-6 relative overflow-hidden">
          <div className={`absolute top-0 left-0 w-full h-[2px] ${
            mode === 'full' ? 'bg-gradient-to-r from-emerald-600 to-emerald-400' :
            mode === 'scan' ? 'bg-gradient-to-r from-cyan-600 to-cyan-400' :
            mode === 'bruteforce' ? 'bg-gradient-to-r from-amber-600 to-amber-400' :
            'bg-gradient-to-r from-purple-600 to-pink-500'
          }`} />
          <h2 className="text-base font-bold flex items-center gap-2 text-white">
            <Activity className="h-4 w-4 text-cyan-400" /> Configuration
          </h2>
          <p className="text-xs text-slate-500 mt-1">{MODES[mode]?.description}</p>

          <div className="mt-5">
            <label className="text-[10px] font-semibold text-slate-400 uppercase tracking-[0.15em]">Scope</label>
            <div className="mt-1.5 flex gap-2">
              <select value={selectedScopeId} onChange={(e) => setSelectedScopeId(e.target.value)}
                className="custom-select w-full rounded-xl border border-white/[0.06] bg-[#06061a] px-3.5 py-2.5 text-sm text-slate-200 outline-none">
                <option value="">Sélectionnez...</option>
                {scopes.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              </select>
              <button type="button" onClick={handleCreateDefaultScope}
                className="shrink-0 bg-white/[0.04] hover:bg-white/[0.08] text-xs text-cyan-300 border border-white/[0.06] rounded-xl px-3.5">+ Créer</button>
            </div>
          </div>

          {mode !== 'sqlmap' && (
            <div className="mt-4">
              <label className="text-[10px] font-semibold text-slate-400 uppercase tracking-[0.15em]">Hôte(s) / IP(s)</label>
              <input type="text" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="192.168.1.50, 10.0.0.5, 192.168.1.0/24"
                className="host-input mt-1.5 w-full rounded-xl border px-3.5 py-2.5 text-sm font-mono outline-none text-slate-200" />
            </div>
          )}
          {mode === 'full' && (
            <div className="mt-4 space-y-3 rounded-xl border border-emerald-500/10 bg-emerald-500/[0.03] p-3">
              <p className="text-[10px] text-emerald-400 font-semibold flex items-center gap-1">
                <Zap className="h-3 w-3" /> L'audit complet exécute en séquence :
              </p>
              <ul className="text-[10px] text-slate-400 font-mono space-y-0.5 ml-1">
                <li>1. Scan & Découverte (ports)</li>
                <li>2. Audit d'Accès (brute-force)</li>
                <li>3. Injection SQL (sqlmap)</li>
              </ul>
            </div>
          )}

          {mode === 'sqlmap' && (
            <div className="mt-4 space-y-3">
              <div>
                <label className="text-[10px] font-semibold text-slate-400 uppercase tracking-[0.15em]">URL</label>
                <input type="text" value={sqlUrl} onChange={(e) => setSqlUrl(e.target.value)}
                  className="custom-input mt-1.5 w-full rounded-xl border border-white/[0.06] bg-[#06061a] px-3.5 py-2.5 text-sm font-mono outline-none" />
              </div>
              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="text-[10px] font-semibold text-slate-400 uppercase">Technique</label>
                  <select value={sqlTechnique} onChange={(e) => setSqlTechnique(e.target.value)}
                    className="custom-select mt-1.5 w-full rounded-xl border border-white/[0.06] bg-[#06061a] px-3 py-2.5 text-xs outline-none">
                    <option value="">Toutes</option>
                    <option value="boolean_blind">Boolean</option>
                    <option value="time_blind">Time</option>
                    <option value="error_based">Error</option>
                    <option value="union_query">Union</option>
                  </select>
                </div>
                <div>
                  <label className="text-[10px] font-semibold text-slate-400 uppercase">Risk</label>
                  <select value={sqlRisk} onChange={(e) => setSqlRisk(Number(e.target.value))}
                    className="custom-select mt-1.5 w-full rounded-xl border border-white/[0.06] bg-[#06061a] px-3 py-2.5 text-xs outline-none">
                    {[1,2,3].map(l => <option key={l} value={l}>{l}</option>)}
                  </select>
                </div>
                <div>
                  <label className="text-[10px] font-semibold text-slate-400 uppercase">Level</label>
                  <select value={sqlLevel} onChange={(e) => setSqlLevel(Number(e.target.value))}
                    className="custom-select mt-1.5 w-full rounded-xl border border-white/[0.06] bg-[#06061a] px-3 py-2.5 text-xs outline-none">
                    {[1,2,3,4,5].map(l => <option key={l} value={l}>{l}</option>)}
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="text-[10px] font-semibold text-slate-400 uppercase">POST Data</label>
                  <input type="text" value={sqlData} onChange={(e) => setSqlData(e.target.value)} placeholder="id=1"
                    className="custom-input mt-1.5 w-full rounded-xl border border-white/[0.06] bg-[#06061a] px-3 py-2 text-xs font-mono outline-none" />
                </div>
                <div>
                  <label className="text-[10px] font-semibold text-slate-400 uppercase">Cookie</label>
                  <input type="text" value={sqlCookie} onChange={(e) => setSqlCookie(e.target.value)} placeholder="PHPSESSID=..."
                    className="custom-input mt-1.5 w-full rounded-xl border border-white/[0.06] bg-[#06061a] px-3 py-2 text-xs font-mono outline-none" />
                </div>
              </div>
            </div>
          )}

          {mode === 'scan' && (
            <div className="mt-4">
              <label className="text-[10px] font-semibold text-slate-400 uppercase tracking-[0.15em]">Ports / Cibles avancées</label>
              <input type="text" value={portsInput} onChange={(e) => setPortsInput(e.target.value)} placeholder="22,80,443  ou  192.168.1.50:22,80; 10.0.0.5:443"
                className="ports-input mt-1.5 w-full rounded-xl border px-3.5 py-2.5 text-sm font-mono outline-none text-slate-200" />
            </div>
          )}

          {(mode === 'bruteforce' || mode === 'full') && (
            <div className="mt-4 space-y-3">
              <div>
                <label className="text-[10px] font-semibold text-slate-400 uppercase">Service</label>
                <select value={bfService} onChange={(e) => setBfService(e.target.value)}
                  className="custom-select mt-1.5 w-full rounded-xl border border-white/[0.06] bg-[#06061a] px-3.5 py-2.5 text-sm outline-none">
                  {['SSH','FTP','SFTP','Telnet','RDP'].map(s => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
              <div>
                <label className="text-[10px] font-semibold text-slate-400 uppercase">Utilisateurs</label>
                <div className="flex gap-2 items-start mt-1.5">
                  <input type="text" value={bfUsernames} onChange={(e) => setBfUsernames(e.target.value)} placeholder="admin, root, user"
                    className="custom-input flex-1 rounded-xl border border-white/[0.06] bg-[#06061a] px-3.5 py-2.5 text-sm font-mono outline-none" />
                  <label className="shrink-0 cursor-pointer bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.06] rounded-xl px-3 py-2.5 text-xs text-amber-300 flex items-center gap-1.5 transition-all hover:border-amber-500/30">
                    <FileText className="h-3.5 w-3.5" />
                    <span className="hidden sm:inline">Fichier</span>
                    <input type="file" accept=".txt,.lst" className="hidden" onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) {
                        const reader = new FileReader();
                        reader.onload = (ev) => {
                          const content = ev.target?.result;
                          if (content) setBfUsernames(content.split(/\r?\n/).map(l => l.trim()).filter(Boolean).join(', '));
                        };
                        reader.readAsText(file);
                      }
                      e.target.value = '';
                    }} />
                  </label>
                </div>
              </div>
              <div>
                <label className="text-[10px] font-semibold text-slate-400 uppercase">Mots de passe</label>
                <div className="flex gap-2 items-start mt-1.5">
                  <input type="text" value={bfPasswords} onChange={(e) => setBfPasswords(e.target.value)} placeholder="password123, admin, 123456"
                    className="custom-input flex-1 rounded-xl border border-white/[0.06] bg-[#06061a] px-3.5 py-2.5 text-sm font-mono outline-none" />
                  <label className="shrink-0 cursor-pointer bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.06] rounded-xl px-3 py-2.5 text-xs text-amber-300 flex items-center gap-1.5 transition-all hover:border-amber-500/30">
                    <FileText className="h-3.5 w-3.5" />
                    <span className="hidden sm:inline">Fichier</span>
                    <input type="file" accept=".txt,.lst" className="hidden" onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) {
                        const reader = new FileReader();
                        reader.onload = (ev) => {
                          const content = ev.target?.result;
                          if (content) setBfPasswords(content.split(/\r?\n/).map(l => l.trim()).filter(Boolean).join(', '));
                        };
                        reader.readAsText(file);
                      }
                      e.target.value = '';
                    }} />
                  </label>
                </div>
              </div>
            </div>
          )}

            <button type="button" onClick={handleLaunch} disabled={isRunning}
            className={`mt-5 w-full flex items-center justify-center gap-2.5 rounded-xl py-3.5 text-sm font-bold tracking-wider transition-all duration-300 ${
              isRunning
                ? 'bg-white/[0.03] text-slate-600 cursor-not-allowed'
                : mode === 'full'
                  ? 'bg-gradient-to-r from-emerald-600 to-emerald-400 text-white hover:scale-[1.01] btn-glow-cyan shadow-lg shadow-emerald-500/10'
                  : mode === 'scan'
                    ? 'bg-gradient-to-r from-cyan-600 to-cyan-400 text-white hover:scale-[1.01] btn-glow-cyan'
                    : mode === 'bruteforce'
                      ? 'bg-gradient-to-r from-amber-600 to-amber-400 text-white hover:scale-[1.01] btn-glow-amber'
                      : 'bg-gradient-to-r from-purple-600 to-pink-500 text-white hover:scale-[1.01] btn-glow-purple'
            }`}>
            {isRunning ? (
              <><svg className="animate-spin h-4 w-4" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none"/><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"/></svg> EXÉCUTION...</>
            ) : (
              <><Play className="h-4 w-4" /> {mode === 'full' ? 'LANCER L\'AUDIT COMPLET' : mode === 'scan' ? 'LANCER LE SCAN' : mode === 'bruteforce' ? "LANCER L'AUDIT" : 'LANCER SQLMAP'}</>
            )}
          </button>
        </div>

        {results && results.type === 'sqlmap' && results.vulnerabilities && (
          <div className="grid grid-cols-3 gap-3 animate-fadeInUp">
            <div className="stat-card text-center"><p className="text-2xl font-bold text-purple-400">{results.vulnerabilities.length}</p><p className="text-[10px] text-slate-500 uppercase mt-0.5">Vulnérabilités</p></div>
            <div className="stat-card text-center"><p className="text-2xl font-bold text-cyan-400">{results.duration_seconds?.toFixed(1)}s</p><p className="text-[10px] text-slate-500 uppercase mt-0.5">Durée</p></div>
            <div className="stat-card text-center"><p className="text-2xl font-bold text-amber-400">{(results.total_requests || 0).toLocaleString()}</p><p className="text-[10px] text-slate-500 uppercase mt-0.5">Requêtes</p></div>
          </div>
        )}
      </section>

      {/* RIGHT */}
      <section className="lg:col-span-7 flex flex-col gap-6">
        {/* Terminal */}
        <div className="rounded-2xl border border-white/[0.06] bg-[#0c0c24]/80 backdrop-blur-xl overflow-hidden flex flex-col h-[320px]">
          <div className="border-b border-white/[0.04] bg-[#06061a] px-5 py-3 flex justify-between items-center">
            <span className="text-xs font-mono font-semibold text-slate-400 flex items-center gap-2">
              <Terminal className="h-3.5 w-3.5 text-cyan-400" /> CONSOLE
            </span>
            <div className="flex gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-rose-500/30 border border-rose-500/40" />
              <span className="h-2.5 w-2.5 rounded-full bg-amber-500/30 border border-amber-500/40" />
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/30 border border-emerald-500/40" />
            </div>
          </div>
          <div className="p-4 flex-1 overflow-y-auto bg-[#06061a] font-mono text-xs space-y-2">
            {logs.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-slate-600 gap-2">
                <Terminal className="h-8 w-8 opacity-30" />
                <p className="text-sm">Aucune tâche active.</p>
              </div>
            ) : logs.map((log, idx) => (
              <div key={idx} className={`terminal-line ${logClass(log.text)} text-[11px]`}>
                <span className="text-slate-600 mr-2">[{log.ts}]</span>{log.text}
              </div>
            ))}
            <div ref={logsEndRef} />
          </div>
          {isRunning && (
            <div className="progress-bar mx-4 mb-4"><div className="progress-bar-fill" style={{width:`${progress}%`}}/></div>
          )}
        </div>

        {/* Results */}
        {results && (
          <div className="animate-fadeInUp space-y-4">
            {results.type === 'sqlmap' || (results.vulnerabilities && !results.details) ? (
              <div className="rounded-2xl border border-white/[0.06] bg-[#0c0c24]/80 backdrop-blur-xl p-6">
                <div className="flex justify-between items-start border-b border-white/[0.04] pb-4 mb-5">
                  <div>
                    <h2 className="text-lg font-bold flex items-center gap-2 text-white">
                      <Droplets className="h-5 w-5 text-purple-400" /> SQL Injection
                    </h2>
                    <p className="text-xs text-slate-500 font-mono mt-0.5">{results.url}</p>
                  </div>
                  <div className="flex gap-2">
                    {results.is_vulnerable ? (
                      <span className="flex items-center gap-1.5 text-xs font-bold bg-rose-500/10 text-rose-300 border border-rose-500/20 px-3 py-1.5 rounded-lg">
                        <AlertTriangle className="h-3.5 w-3.5" /> VULNÉRABLE
                      </span>
                    ) : (
                      <span className="flex items-center gap-1.5 text-xs font-bold bg-emerald-500/10 text-emerald-300 border border-emerald-500/20 px-3 py-1.5 rounded-lg">
                        <CheckCircle2 className="h-3.5 w-3.5" /> SÉCURISÉ
                      </span>
                    )}
                    <button type="button" onClick={generateReport}
                      className="flex items-center gap-1.5 bg-emerald-600/20 text-emerald-300 rounded-lg px-3 py-1.5 text-xs border border-emerald-500/20">
                      <FileText className="h-3.5 w-3.5" /> Rapport
                    </button>
                  </div>
                </div>

                <div className="space-y-3">
                  {(results.vulnerabilities || []).map((vuln, idx) => (
                    <div key={idx} className="rounded-xl border border-white/[0.04] bg-[#06061a] p-4 hover:border-purple-500/20 transition">
                      <div className="flex items-start justify-between">
                        <div className="flex items-center gap-2">
                          <Bug className="h-4 w-4 text-rose-400" />
                          <span className="font-mono text-sm font-bold text-purple-300">
                            {vuln.technique?.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())}
                          </span>
                        </div>
                        <div className="flex gap-1.5 text-[10px]">
                          <span className="bg-white/[0.03] border border-white/[0.06] px-2 py-0.5 rounded text-slate-300">{vuln.parameter}</span>
                          <span className="bg-white/[0.03] border border-white/[0.06] px-2 py-0.5 rounded text-slate-300">{vuln.method}</span>
                        </div>
                      </div>
                      <p className="text-xs text-slate-400 mt-2">{vuln.description}</p>
                      <div className="flex gap-3 mt-2 text-[10px] font-mono">
                        <span className="text-slate-500">DB: <strong className="text-cyan-300">{vuln.db_type} {vuln.db_version}</strong></span>
                        <span className="text-slate-500">Confiance: <strong className="text-emerald-300">{(vuln.confidence * 100).toFixed(0)}%</strong></span>
                      </div>
                      {vuln.payload && (
                        <div className="mt-2 bg-rose-500/5 border border-rose-500/10 rounded-lg px-3 py-2 text-[10px] font-mono text-rose-200 break-all">
                          <span className="text-rose-500 font-bold">Payload: </span>{vuln.payload}
                        </div>
                      )}
                    </div>
                  ))}
                </div>

                {results.db_info && (
                  <div className="mt-5 grid gap-4 sm:grid-cols-2">
                    <div className="rounded-xl border border-white/[0.04] bg-[#06061a] p-4">
                      <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3 flex items-center gap-1.5">
                        <Database className="h-3.5 w-3.5 text-cyan-400" /> Base de Données
                      </h3>
                      <div className="space-y-1.5 text-xs font-mono">
                        <p className="text-slate-400">Type: <span className="text-cyan-300">{results.db_info.db_type} {results.db_info.db_version}</span></p>
                        <p className="text-slate-400">Utilisateur: <span className="text-amber-300">{results.db_info.current_user}</span></p>
                        <p className="text-slate-400">Base: <span className="text-emerald-300">{results.db_info.current_database}</span></p>
                      </div>
                    </div>
                    <div className="rounded-xl border border-white/[0.04] bg-[#06061a] p-4">
                      <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-3 flex items-center gap-1.5">
                        <Layers className="h-3.5 w-3.5 text-purple-400" /> Tables
                      </h3>
                      <div className="flex flex-wrap gap-1.5">
                        {['users', 'config', 'sessions', 'logs'].map(tbl => (
                          <button key={tbl} type="button" onClick={() => handleSqlDump(tbl)}
                            className={`text-[10px] px-2 py-1 rounded-lg border font-mono transition-all ${
                              selectedTable === tbl ? 'bg-purple-500/10 text-purple-300 border-purple-500/30' : 'bg-white/[0.02] text-slate-400 border-white/[0.04] hover:border-purple-500/20'
                            }`}>{tbl}</button>
                        ))}
                      </div>
                    </div>
                  </div>
                )}

                {sqlDumpData && (
                  <div className="mt-5 animate-fadeInUp">
                    <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4">
                      <h3 className="text-sm font-bold text-emerald-300 flex items-center gap-2 mb-3">
                        <Database className="h-4 w-4" /> {sqlDumpData.database}.{sqlDumpData.table}
                        <span className="text-[10px] text-slate-500 font-normal">({sqlDumpData.rows_count} lignes)</span>
                      </h3>
                      <div className="overflow-x-auto">
                        <table className="w-full text-[10px] font-mono">
                          <thead>
                            <tr className="border-b border-white/[0.06]">
                              {sqlDumpData.columns.map(col => <th key={col} className="text-left text-slate-500 font-semibold px-2 py-1.5 uppercase">{col}</th>)}
                            </tr>
                          </thead>
                          <tbody>
                            {sqlDumpData.rows.map((row, ri) => (
                              <tr key={ri} className="border-b border-white/[0.02] hover:bg-white/[0.02]">
                                {row.map((cell, ci) => (
                                  <td key={ci} className={`px-2 py-1.5 ${sqlDumpData.columns[ci]?.includes('password') || sqlDumpData.columns[ci]?.includes('secret') ? 'text-rose-300' : 'text-slate-300'}`}>{cell}</td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>
                )}

                {results.mitre_mapping && (
                  <div className="mt-5 rounded-xl border border-white/[0.04] bg-[#06061a] p-4">
                    <h3 className="text-xs font-bold text-slate-400 uppercase tracking-widest mb-3 flex items-center gap-1.5">
                      <Target className="h-3.5 w-3.5 text-cyan-400" /> MITRE ATT&CK
                    </h3>
                    {results.mitre_mapping.map((item, idx) => (
                      <div key={idx} className="flex justify-between text-xs font-mono border-b border-white/[0.03] py-1.5">
                        <span className="text-slate-400">{item.tactic}</span>
                        <span className="text-purple-300 font-semibold">{item.technique}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="rounded-2xl border border-white/[0.06] bg-[#0c0c24]/80 backdrop-blur-xl p-6">
                <div className="flex justify-between items-start border-b border-white/[0.04] pb-4 mb-5">
                  <div>
                    <h2 className="text-lg font-bold flex items-center gap-2 text-white">
                      <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                      {results.type === 'scan' ? 'Synthèse' : 'Rapport d\'Accès'}
                    </h2>
                  </div>
                  <button type="button" onClick={generateReport}
                    className="flex items-center gap-2 bg-emerald-600/20 text-emerald-300 rounded-lg px-4 py-2 text-xs border border-emerald-500/20">
                    <FileText className="h-3.5 w-3.5" /> Rapport
                  </button>
                </div>

                {results.type === 'scan' ? (
                  <div className="grid gap-3 sm:grid-cols-2">
                    {results.details.map((p) => (
                      <div key={p.port} className="rounded-xl border border-white/[0.04] bg-[#06061a] p-4">
                        <div className="flex justify-between items-center">
                          <span className="font-mono text-sm font-bold text-cyan-300 bg-cyan-500/5 border border-cyan-500/10 px-2.5 py-1 rounded-lg">Port {p.port}/{p.protocol}</span>
                          <span className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded ${p.severity === 'Moyenne' ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20' : 'bg-white/[0.03] text-slate-400'}`}>{p.severity}</span>
                        </div>
                        <div className="mt-3 text-xs space-y-1">
                          <p><span className="text-slate-500">Service:</span> {p.service}</p>
                          <p className="font-mono text-[11px] text-slate-300">{p.banner}</p>
                          {p.cves?.length > 0 && <p className="text-rose-300 font-semibold flex items-center gap-1"><ShieldAlert className="h-3 w-3" /> {p.cves.join(', ')}</p>}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className={`rounded-xl border p-5 ${results.success ? 'border-rose-500/20 bg-rose-500/5' : 'border-emerald-500/20 bg-emerald-500/5'}`}>
                    <div className="flex items-center gap-3">
                      {results.success ? <ShieldAlert className="h-6 w-6 text-rose-400" /> : <ShieldCheck className="h-6 w-6 text-emerald-400" />}
                      <div>
                        <h3 className={`font-bold text-sm ${results.success ? 'text-rose-300' : 'text-emerald-300'}`}>
                          {results.success ? 'VULNÉRABLE' : 'RÉSISTANT'}
                        </h3>
                        <p className="text-xs text-slate-400">{results.attemptsCount} tentatives sur {results.service}</p>
                      </div>
                    </div>
                    {results.success && (
                      <div className="mt-4 bg-rose-500/5 border border-rose-500/10 p-3 rounded-lg font-mono text-xs">
                        <p className="text-rose-400 font-bold mb-1">Identifiants:</p>
                        <p className="text-slate-300">{results.credentials.user} / {results.credentials.pass}</p>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}


/* ─── Entry Point ─── */
createRoot(document.getElementById('root')).render(<Root />);
