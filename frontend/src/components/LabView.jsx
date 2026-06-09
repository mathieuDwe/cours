import React, { useEffect, useState } from 'react';
import { Shield, Server, Globe, Bug, Key, Terminal, Wifi, FileText,
         CheckCircle, XCircle, AlertTriangle, Loader2, RefreshCw,
         ExternalLink, ChevronDown, ChevronRight, Copy } from 'lucide-react';
import { apiUrl } from '../shared.js';

/* ─── Icones par feature ─── */
const FEATURE_ICONS = {
  'network-scan': Globe,
  'port-scan': Globe,
  'bruteforce-ssh': Key,
  'bruteforce-ftp': Key,
  'bruteforce-http': Key,
  'vuln-scan': Bug,
  'metasploit': Terminal,
  'sqli': Bug,
  'xss': Bug,
  'lfi': FileText,
  'cmd-injection': Terminal,
  'file-upload': FileText,
  'web-auth': Key,
};

/* ─── Couleurs par feature ─── */
const FEATURE_COLORS = {
  'network-scan': 'text-[#00b4d8] border-[#00b4d8] bg-[rgba(0,180,216,0.08)]',
  'port-scan': 'text-[#00b4d8] border-[#00b4d8] bg-[rgba(0,180,216,0.08)]',
  'bruteforce-ssh': 'text-[#ffaa00] border-[#ffaa00] bg-[rgba(255,170,0,0.08)]',
  'bruteforce-ftp': 'text-[#ffaa00] border-[#ffaa00] bg-[rgba(255,170,0,0.08)]',
  'bruteforce-http': 'text-[#ffaa00] border-[#ffaa00] bg-[rgba(255,170,0,0.08)]',
  'vuln-scan': 'text-[#ff1a4f] border-[#ff1a4f] bg-[rgba(255,26,79,0.08)]',
  'metasploit': 'text-[#ff6600] border-[#ff6600] bg-[rgba(255,102,0,0.08)]',
  'sqli': 'text-[#a855f7] border-[#a855f7] bg-[rgba(168,85,247,0.08)]',
  'xss': 'text-[#ec4899] border-[#ec4899] bg-[rgba(236,72,153,0.08)]',
  'lfi': 'text-[#f59e0b] border-[#f59e0b] bg-[rgba(245,158,11,0.08)]',
  'cmd-injection': 'text-[#ef4444] border-[#ef4444] bg-[rgba(239,68,68,0.08)]',
  'file-upload': 'text-[#3b82f6] border-[#3b82f6] bg-[rgba(59,130,246,0.08)]',
  'web-auth': 'text-[#10b981] border-[#10b981] bg-[rgba(16,185,129,0.08)]',
};

const FEATURE_LABELS = {
  'network-scan': 'Scan Réseau',
  'port-scan': 'Scan Ports',
  'bruteforce-ssh': 'Brute Force SSH',
  'bruteforce-ftp': 'Brute Force FTP',
  'bruteforce-http': 'Brute Force HTTP',
  'vuln-scan': 'Scan Vulnérabilités',
  'metasploit': 'Metasploit',
  'sqli': 'SQL Injection',
  'xss': 'XSS',
  'lfi': 'LFI/RFI',
  'cmd-injection': 'Injection Commande',
  'file-upload': 'Upload Fichier',
  'web-auth': 'Auth Web',
};

/* ─── Lazy loaded target hostname check ─── */
async function checkTarget(hostname) {
  try {
    const res = await fetch(`${apiUrl}/api/lab/status`);
    return { available: true };
  } catch { return { available: false }; }
}

/* ─── Copy to clipboard ─── */
function copyToClipboard(text) {
  navigator.clipboard?.writeText(text).catch(() => {});
}

export default function LabView({ onNavigate }) {
  const [targets, setTargets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState({});

  const toggleExpand = (id) => setExpanded(prev => ({ ...prev, [id]: !prev[id] }));

  useEffect(() => {
    let cancelled = false;
    const fetchTargets = async () => {
      try {
        const res = await fetch(`${apiUrl}/api/lab/targets`);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        if (!cancelled) setTargets(data);
      } catch (err) {
        if (!cancelled) setError(err.message);
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    fetchTargets();
    const interval = setInterval(fetchTargets, 30000);
    return () => { cancelled = true; clearInterval(interval); };
  }, []);

  return (
    <div className="max-w-5xl mx-auto space-y-6 animate-fade-in">

      {/* ─── Header ─── */}
      <div className="soc-card p-6">
        <div className="flex items-center gap-4">
          <div className="p-3 rounded-sm border border-[rgba(0,255,65,0.2)]">
            <Shield className="h-6 w-6 text-[#00ff41]" />
          </div>
          <div className="flex-1">
            <h1 className="text-lg font-bold tracking-[0.2em] uppercase glow-green">LABORATOIRE</h1>
            <p className="text-[11px] text-[#5a6a7a] tracking-widest mt-1 font-mono">
              CIELES DE TEST :: ENSEMBLE DES SERVICES VULNÉRABLES DISPONIBLES
            </p>
          </div>
          <button
            onClick={() => window.location.reload()}
            className="p-2 rounded border border-[rgba(255,255,255,0.08)] hover:border-[rgba(0,255,65,0.3)] transition-colors"
            title="Rafraîchir"
          >
            <RefreshCw className="h-4 w-4 text-[#5a6a7a]" />
          </button>
        </div>
      </div>

      {/* ─── Loading / Error ─── */}
      {loading && (
        <div className="flex items-center justify-center py-12">
          <Loader2 className="h-6 w-6 text-[#00ff41] animate-spin" />
          <span className="ml-3 text-[#5a6a7a] text-sm font-mono">DÉTECTION DES CIBLES...</span>
        </div>
      )}

      {error && !loading && (
        <div className="flex items-center gap-2 text-[12px] text-[#ff0040] bg-[rgba(255,0,64,0.06)] border border-[rgba(255,0,64,0.2)] rounded px-4 py-3">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>Erreur de connexion : {error}</span>
        </div>
      )}

      {/* ─── Targets ─── */}
      {!loading && targets.length === 0 && !error && (
        <div className="soc-card p-8 text-center">
          <Server className="h-12 w-12 text-[#303030] mx-auto mb-3" />
          <p className="text-[#5a6a7a] text-sm font-mono">Aucune cible disponible</p>
          <p className="text-[#303030] text-[11px] mt-1">Démarrez les services lab dans docker-compose</p>
        </div>
      )}

      {!loading && targets.map(target => (
        <div key={target.id} className="soc-card p-0 overflow-hidden">
          {/* ─── Target Header ─── */}
          <button
            onClick={() => toggleExpand(target.id)}
            className="w-full flex items-center gap-4 p-5 hover:bg-[rgba(255,255,255,0.01)] transition-colors text-left"
          >
            <div className={`w-3 h-3 rounded-full shrink-0 ${target.available ? 'bg-[#00ff41]' : 'bg-[#ff0040]'}`}
                 style={{ boxShadow: target.available ? '0 0 8px rgba(0,255,65,0.5)' : '0 0 8px rgba(255,0,64,0.3)' }} />
            <div className="flex-1 min-w-0">
              <h2 className="text-[14px] font-bold text-[#e0e6ed] tracking-wide truncate">
                {target.name}
              </h2>
              <p className="text-[11px] text-[#5a6a7a] mt-0.5 truncate">{target.description}</p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <span className={`text-[10px] px-2 py-1 rounded-full font-mono ${
                target.available ? 'text-[#00ff41] bg-[rgba(0,255,65,0.08)]' : 'text-[#ff0040] bg-[rgba(255,0,64,0.08)]'
              }`}>
                {target.available ? 'EN LIGNE' : 'HORS LIGNE'}
              </span>
              {expanded[target.id] ? <ChevronDown className="h-4 w-4 text-[#404040]" /> : <ChevronRight className="h-4 w-4 text-[#404040]" />}
            </div>
          </button>

          {/* ─── Expanded Details ─── */}
          {expanded[target.id] && (
            <div className="border-t border-[rgba(255,255,255,0.04)] px-5 pb-5 pt-4 space-y-5">

              {/* Features */}
              <div>
                <h3 className="text-[10px] text-[#5a6a7a] tracking-[0.2em] uppercase mb-2">Fonctionnalités testables</h3>
                <div className="flex flex-wrap gap-1.5">
                  {target.features?.map(f => (
                    <span key={f} className={`text-[10px] px-2 py-1 rounded border font-semibold tracking-wider uppercase ${FEATURE_COLORS[f] || 'text-[#5a6a7a] border-[#333] bg-[rgba(255,255,255,0.03)]'}`}>
                      {FEATURE_LABELS[f] || f}
                    </span>
                  ))}
                </div>
              </div>

              {/* Services */}
              <div>
                <h3 className="text-[10px] text-[#5a6a7a] tracking-[0.2em] uppercase mb-2">
                  Services exposés ({target.services?.length || 0})
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-[11px] font-mono">
                    <thead>
                      <tr className="text-[#5a6a7a] text-[9px] tracking-wider uppercase">
                        <th className="text-left py-1.5 pr-3">Service</th>
                        <th className="text-left py-1.5 pr-3">Port</th>
                        <th className="text-left py-1.5 pr-3">Protocole</th>
                        <th className="text-left py-1.5">Accès / Identifiants</th>
                      </tr>
                    </thead>
                    <tbody>
                      {target.services?.map((svc, i) => (
                        <tr key={i} className="border-t border-[rgba(255,255,255,0.03)]">
                          <td className="py-2 pr-3 text-[#e0e6ed] font-semibold">{svc.name}</td>
                          <td className="py-2 pr-3">
                            <code className="text-[#00b4d8]">{svc.port || '—'}{svc.path ? ' (HTTP)' : ''}</code>
                          </td>
                          <td className="py-2 pr-3 text-[#5a6a7a] uppercase">{svc.protocol || 'HTTP'}{svc.method ? ` ${svc.method}` : ''}</td>
                          <td className="py-2">
                            <code className="text-[#ffaa00] text-[10px] break-all">
                              {svc.creds || svc.note || svc.path || `${svc.params || ''}`}
                            </code>
                            {(svc.creds || svc.path) && (
                              <button
                                onClick={() => copyToClipboard(svc.creds || `http://${target.hostname}${svc.path || ''}`)}
                                className="ml-2 p-0.5 rounded hover:bg-[rgba(255,255,255,0.05)] inline-flex"
                                title="Copier"
                              >
                                <Copy className="h-3 w-3 text-[#404040]" />
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Target button */}
              <div className="flex gap-2">
                <button
                  onClick={() => {
                    // Navigate to relevant view based on features
                    if (target.features?.includes('sqli') || target.features?.includes('xss')) {
                      window.open(`http://localhost:${target.id === 'sqli-lab' ? '8081' : '8080'}/lab/`, '_blank');
                    } else {
                      window.open(`http://localhost:${target.id === 'lab-target' ? '8080' : '8081'}/`, '_blank');
                    }
                  }}
                  className="flex items-center gap-1.5 text-[10px] px-3 py-1.5 rounded border border-[rgba(0,180,216,0.3)] text-[#00b4d8] hover:bg-[rgba(0,180,216,0.08)] transition-colors uppercase tracking-wider font-semibold"
                >
                  <ExternalLink className="h-3 w-3" />
                  Ouvrir
                </button>
                <span className="text-[9px] text-[#303030] self-center ml-2 font-mono">
                  hostname: <span className="text-[#5a6a7a]">{target.hostname}</span>
                </span>
              </div>
            </div>
          )}
        </div>
      ))}

      {/* ─── Development note ─── */}
      <div className="border border-[rgba(255,255,255,0.04)] rounded p-4">
        <p className="text-[9px] text-[#303030] text-center tracking-wider flex items-center justify-center gap-2">
          <AlertTriangle className="h-3 w-3" />
          Pour ajouter une cible : modifiez <code className="text-[#5a6a7a] bg-[#111] px-1">TARGETS_REGISTRY</code> dans
          <code className="text-[#5a6a7a] bg-[#111] px-1">dashboard-service/main.py</code>
        </p>
      </div>
    </div>
  );
}
