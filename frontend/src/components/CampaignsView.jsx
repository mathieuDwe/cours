import React, { useEffect, useState, useRef } from 'react';
import {
  Play, Terminal, FileText, AlertTriangle, ShieldAlert,
  CheckCircle2, Server, Target, Search, Key, Droplets,
  Bot, Skull, Zap, Radio, Activity, Bug,
} from 'lucide-react';
import { apiUrl, parsePortsInput, parseTargets } from '../shared.js';
import LabFillButton from './LabFillButton.jsx';

export default function CampaignsView() {
  const [scopes, setScopes] = useState([]);
  const [selectedScopeId, setSelectedScopeId] = useState('');
  const [target, setTarget] = useState('lab-target');
  const [portsInput, setPortsInput] = useState('22, 80, 443, 8080');
  const [bfUsernames, setBfUsernames] = useState('admin, root, user');
  const [bfPasswords, setBfPasswords] = useState('password123, admin, root, 123456');
  const [campaignResults, setCampaignResults] = useState(null);
  const [sqlUrl, setSqlUrl] = useState('http://sqli-lab-web/lab/union.php?id=1');
  const [sqlTechnique, setSqlTechnique] = useState('');
  const [sqlRisk, setSqlRisk] = useState(3);
  const [sqlLevel, setSqlLevel] = useState(3);
  const [sqlData, setSqlData] = useState('');
  const [sqlCookie, setSqlCookie] = useState('');
  const [isRunning, setIsRunning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [logs, setLogs] = useState([]);
  const [results, setResults] = useState(null);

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
    } catch (e) { /* ignore */ }
  };

  const addLog = (msg) => {
    const ts = new Date().toLocaleTimeString();
    setLogs((prev) => [...prev, { text: msg, ts }]);
  };

  // ───── PHASE 1 : Scan réseau (API réelle) ─────
  const phaseScanNetwork = async (scanProgress) => {
    const parsedEntries = parsePortsInput(portsInput, target);
    const allTargets = parsedEntries.length > 0 ? parsedEntries.map(e => e.target) : parseTargets(target);
    const portStr = parsedEntries.length > 0
      ? [...new Set(parsedEntries.flatMap(e => e.ports))].join(',')
      : portsInput.split(',').map(p => p.trim()).filter(Boolean).join(',');

    addLog(`[SCAN] Cible: ${allTargets.join(', ')} — Ports: ${portStr || 'défaut'}`);
    addLog('[SCAN] Connexion au scanner réseau...');

    const scanRes = await fetch(`${apiUrl}/api/scan/network`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: allTargets[0], ports: portStr || '22,80,443', timeout: 120 }),
    });
    if (!scanRes.ok) throw new Error(`API scan: ${scanRes.status}`);
    const scanData = await scanRes.json();
    setProgress(scanProgress + 10);
    addLog(`[OK] Scan terminé en ${(scanData.duration_seconds || 0).toFixed(1)}s`);
    addLog(`[OK] ${scanData.total_hosts} hôte(s), ${scanData.total_open_ports} port(s) ouvert(s)`);

    const allDetails = [];
    for (const host of scanData.hosts || []) {
      addLog(`  → ${host.ip} (${host.hostname || '?'}) — ${host.status}`);
      for (const port of host.ports || []) {
        const svc = port.service || '?';
        const banner = port.version ? `${port.product || ''} ${port.version}`.trim() : '';
        allDetails.push({
          target: host.ip, port: port.port, protocol: (port.protocol || 'tcp').toUpperCase(),
          service: svc.toUpperCase(), banner: banner || '—',
          hostname: host.hostname, os: host.os?.name || '',
        });
        addLog(`    Port ${port.port}/${port.protocol}: ${svc} ${banner ? `— ${banner}` : ''}`);
      }
    }

    // Enrichissement CVE
    setProgress(scanProgress + 20);
    addLog('[VULN] Enrichissement CVE/MITRE...');
    try {
      const enrichRes = await fetch(`${apiUrl}/api/vulns/scan-enrich`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hosts: scanData.hosts || [] }),
      });
      if (enrichRes.ok) {
        const enrichData = await enrichRes.json();
        for (const eHost of enrichData.hosts || []) {
          for (const ePort of eHost.ports || []) {
            const detail = allDetails.find(d => d.target === eHost.ip && d.port === ePort.port);
            if (detail && ePort.cves?.length) {
              detail.cves = ePort.cves.map(c => c.id);
              detail.severity = ePort.max_severity || detail.severity;
              for (const cve of ePort.cves) {
                addLog(`    [CVE] ${cve.id} (${cve.severity}) — ${(cve.description || '').substring(0, 80)}`);
              }
            }
          }
        }
        addLog(`[VULN] ${enrichData.total_vulnerabilities || 0} vulnérabilité(s) identifiée(s).`);
      }
    } catch (e) {
      addLog(`[VULN] Enrichissement non disponible: ${e.message}`);
    }
    setProgress(scanProgress + 25);
    return { allDetails, scanData };
  };

  // ───── PHASE 2 : Brute-force ALL (API réelle) ─────
  const phaseBruteforceAll = async (bfProgress) => {
    const allTargets = parseTargets(target);
    const users = bfUsernames.split(',').map(u => u.trim()).filter(Boolean);
    const passes = bfPasswords.split(',').map(p => p.trim()).filter(Boolean);
    addLog(`[BRUTE] Test de ${users.length} utilisateurs × ${passes.length} mots de passe sur ${allTargets[0]}`);
    addLog('[BRUTE] Services: SSH:22 + FTP:21 + HTTP:80 + HTTPS:443');

    const bfRes = await fetch(`${apiUrl}/api/bruteforce/start`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        host: allTargets[0], service: 'ALL',
        usernames: users, passwords: passes,
        delay_ms: 200, max_attempts: users.length * passes.length,
      }),
    });
    if (!bfRes.ok) {
      const err = await bfRes.json().catch(() => ({}));
      throw new Error(typeof err.detail === 'string' ? err.detail : `API bruteforce: ${bfRes.status}`);
    }
    const bfData = await bfRes.json();
    setProgress(bfProgress + 10);

    for (const svc of bfData.services || []) {
      const ok = svc.success ? '✅' : '❌';
      const creds = svc.credentials ? ` (${svc.credentials.user}:${svc.credentials.pass})` : '';
      addLog(`  ${ok} ${svc.service}:${svc.port} — ${svc.attempts} tentatives${creds}`);
    }
    if (bfData.success) {
      addLog(`[ALERTE] Accès valide trouvé !`);
    } else {
      addLog('[INFO] Aucun accès valide trouvé sur les 4 services.');
    }
    addLog(`[OK] Brute-force terminé en ${(bfData.duration_seconds || 0).toFixed(1)}s`);
    setProgress(bfProgress + 15);
    return bfData;
  };

  // ───── PHASE 3 : SQL Injection (API réelle) ─────
  const phaseSqlmap = async (sqlProgress) => {
    addLog(`[SQLMAP] Scan de ${sqlUrl}...`);

    // L'API sqlmap-service attend les paramètres en query string, pas dans le body
    const params = new URLSearchParams();
    params.set('url', sqlUrl);
    if (sqlTechnique) params.set('technique', sqlTechnique);
    params.set('risk', String(sqlRisk));
    params.set('level', String(sqlLevel));
    if (sqlData) params.set('data', sqlData);
    if (sqlCookie) params.set('cookie', sqlCookie);

    const res = await fetch(`${apiUrl}/api/sqlmap/scan?${params.toString()}`, {
      method: 'POST',
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(typeof err.detail === 'string' ? err.detail : `API sqlmap: ${res.status}`);
    }
    const data = await res.json();
    setProgress(sqlProgress + 10);

    for (const logEntry of data.progress_logs || []) {
      addLog(`[SQLMAP] ${logEntry.message || JSON.stringify(logEntry)}`);
    }

    if (data.is_vulnerable) {
      addLog(`[VULN] ${data.vulnerabilities.length} injection(s) SQL !`);
      for (const vuln of data.vulnerabilities) {
        addLog(`  → ${(vuln.technique || '').replace(/_/g, ' ')} sur ${vuln.parameter} (confiance: ${Math.round((vuln.confidence || 0) * 100)}%)`);
      }
    } else {
      addLog('[INFO] Aucune injection SQL détectée.');
    }
    if (data.db_info) {
      addLog(`[DB] ${data.db_info.db_type || '?'} ${data.db_info.db_version || ''}`);
    }
    addLog(`[OK] SQL terminé en ${(data.duration_seconds || 0).toFixed(1)}s`);
    setProgress(sqlProgress + 15);
    return data;
  };

  // ───── PHASE 4 : Vuln scan (API réelle) ─────
  const phaseVulnScan = async (details, vulnProgress) => {
    addLog('[VULN] Scan des vulnérabilités des services détectés...');
    const services = (details || []).map(d => ({
      product: d.service, version: d.banner !== '—' ? d.banner : '',
      port: d.port, state: 'open',
    }));
    if (services.length === 0) {
      addLog('[INFO] Aucun service à analyser.');
      return null;
    }

    const res = await fetch(`${apiUrl}/api/vulns/lookup`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ services }),
    });
    if (!res.ok) throw new Error(`API vulns: ${res.status}`);
    const data = await res.json();
    setProgress(vulnProgress + 10);

    for (const r of data.results || []) {
      if (r.cves?.length) {
        addLog(`  [CVE] Port ${r.port} (${r.product}) — ${r.cves.length} CVE(s)`);
        for (const cve of r.cves.slice(0, 3)) {
          addLog(`    ${cve.id} (${cve.severity}) — ${(cve.description || '').substring(0, 60)}`);
        }
      }
    }
    addLog(`[OK] Vuln scan terminé — ${data.total || 0} services analysés`);
    setProgress(vulnProgress + 15);
    return data;
  };

  // ───── PHASE 5 : Metasploit (API réelle) ─────
  const phaseMetasploit = async (msfProgress) => {
    addLog('[MSF] Scan de vulnérabilités avec Metasploit Framework...');
    addLog('[MSF] Module: scanner/portscan/tcp — Cible: ' + target);

    try {
      const res = await fetch(`${apiUrl}/api/msf/scan`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target,
          module_type: 'scanner',
          module: 'scanner/portscan/tcp',
          timeout: 30,
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(typeof err.detail === 'string' ? err.detail : `API msf: ${res.status}`);
      }
      const data = await res.json();
      setProgress(msfProgress + 10);
      addLog(`[MSF] Scan terminé — ${data.open_ports?.length || 0} port(s) ouvert(s) détecté(s)`);
      for (const p of data.open_ports || []) {
        addLog(`  Port ${p.port}/${p.protocol} — ${p.service || '?'}`);
      }
      addLog(`[OK] Metasploit terminé en ${(data.duration_seconds || 0).toFixed(1)}s`);
      setProgress(msfProgress + 15);
      return data;
    } catch (e) {
      addLog(`[MSF] Scan non disponible: ${e.message}. Passage à la suite...`);
      setProgress(msfProgress + 10);
      return null;
    }
  };

  // ───── Orchestrateur : Campagne Complète ─────
  const runFullAudit = async () => {
    let scanDetails, scanResult, bfResult, sqlResult, vulnResult, msfResult;

    addLog('═══════════════════════════════════════════════════');
    addLog('  CAMPAGNE COMPLÈTE — TOUS LES MODULES');
    addLog('═══════════════════════════════════════════════════');

    try {
      // ── Phase 1/5 : Scan réseau ──
      addLog(`\n─── Phase 1/5 : Scan & Découverte (cible: ${target}) ───`);
      const r1 = await phaseScanNetwork(10);
      scanDetails = r1.allDetails;
      scanResult = r1.scanData;
      setCampaignResults(prev => ({ ...prev, scan: scanResult, details: scanDetails }));

      // ── Phase 2/5 : Brute-force ALL ──
      addLog(`\n─── Phase 2/5 : Brute-force Multi-Services ───`);
      bfResult = await phaseBruteforceAll(35);
      setCampaignResults(prev => ({ ...prev, bruteforce: bfResult }));

      // ── Phase 3/5 : SQL Injection ──
      addLog(`\n─── Phase 3/5 : SQL Injection ───`);
      sqlResult = await phaseSqlmap(55);
      setCampaignResults(prev => ({ ...prev, sqlmap: sqlResult }));

      // ── Phase 4/5 : Vuln scan ──
      addLog(`\n─── Phase 4/5 : Scan de Vulnérabilités ───`);
      vulnResult = await phaseVulnScan(scanDetails, 75);
      setCampaignResults(prev => ({ ...prev, vulns: vulnResult }));

      // ── Phase 5/5 : Metasploit ──
      addLog(`\n─── Phase 5/5 : Metasploit Framework ───`);
      msfResult = await phaseMetasploit(90);
      setCampaignResults(prev => ({ ...prev, msf: msfResult }));

      addLog('\n═══════════════════════════════════════════════════');
      addLog('  ✅ CAMPAGNE COMPLÈTE TERMINÉE AVEC SUCCÈS');
      addLog('═══════════════════════════════════════════════════');
      const total = (scanResult?.duration_seconds || 0)
        + (bfResult?.duration_seconds || 0)
        + (sqlResult?.duration_seconds || 0);
      addLog(`Durée totale: ~${total.toFixed(1)}s`);
      setResults({ type: 'campagne', target, success: true });
    } catch (e) {
      const msg = e?.message ? e.message : typeof e === 'string' ? e : JSON.stringify(e);
      addLog(`\n[ERREUR] Campagne interrompue: ${msg}`);
      setResults({ type: 'campagne', target, error: msg, success: false });
    }
    setIsRunning(false);
    setProgress(100);
  };

  const handleLaunch = async () => {
    if (isRunning) return;
    setIsRunning(true); setProgress(0); setLogs([]); setResults(null);
    await runFullAudit();
  };

  const generateReport = () => {
    if (!results) return;
    const now = new Date().toLocaleString('fr-FR');
    let text = '╔══════════════════════════════════════════════════╗\n';
    text += '║   RAPPORT DE CAMPAGNE — NETWORK LAB ANALYZER   ║\n';
    text += '╚══════════════════════════════════════════════════╝\n\n';
    text += `Généré le : ${now}\n`;
    text += `Cible      : ${results.target || results.url || '—'}\n`;
    text += `Statut     : ${results.success ? '✅ SUCCÈS' : '❌ ÉCHEC'}\n`;
    text += results.error ? `Erreur     : ${results.error}\n` : '';
    text += '\n';

    const cr = campaignResults || {};
    if (cr.scan) {
      text += '═══════════════════════════════════════════\n';
      text += '1. SCAN RÉSEAU\n';
      text += '═══════════════════════════════════════════\n';
      text += `  Durée    : ${(cr.scan.duration_seconds || 0).toFixed(1)}s\n`;
      text += `  Hôtes    : ${cr.scan.total_hosts || 0}\n`;
      text += `  Ports    : ${cr.scan.total_open_ports || 0}\n`;
      for (const host of cr.scan.hosts || []) {
        text += `  ${host.ip} (${host.hostname || '?'}) — ${host.status}\n`;
        for (const port of host.ports || []) {
          text += `    ${port.port}/${port.protocol} ${port.service} ${port.state}\n`;
        }
      }
      text += '\n';
    }

    if (cr.bruteforce) {
      text += '═══════════════════════════════════════════\n';
      text += '2. BRUTE-FORCE MULTI-SERVICES\n';
      text += '═══════════════════════════════════════════\n';
      const bf = cr.bruteforce;
      text += `  Durée    : ${(bf.duration_seconds || 0).toFixed(1)}s\n`;
      for (const svc of bf.services || []) {
        const ok = svc.success ? '✅' : '❌';
        const creds = svc.credentials ? ` (${svc.credentials.user}:${svc.credentials.pass})` : '';
        text += `  ${ok} ${svc.service}:${svc.port} — ${svc.attempts} tentatives${creds}\n`;
      }
      text += '\n';
    }

    if (cr.sqlmap) {
      text += '═══════════════════════════════════════════\n';
      text += '3. SQL INJECTION\n';
      text += '═══════════════════════════════════════════\n';
      const sql = cr.sqlmap;
      text += `  URL      : ${sql.url || sqlUrl}\n`;
      text += `  Durée    : ${(sql.duration_seconds || 0).toFixed(1)}s\n`;
      text += `  Vulnérable : ${sql.is_vulnerable ? '✅ OUI' : '❌ NON'}\n`;
      for (const v of sql.vulnerabilities || []) {
        text += `    → ${v.technique} sur ${v.parameter} (${Math.round((v.confidence || 0) * 100)}%)\n`;
      }
      text += '\n';
    }

    if (cr.vulns) {
      text += '═══════════════════════════════════════════\n';
      text += '4. SCAN DE VULNÉRABILITÉS\n';
      text += '═══════════════════════════════════════════\n';
      text += `  Services analysés : ${cr.vulns.total || 0}\n`;
      for (const r of cr.vulns.results || []) {
        if (r.cves?.length) {
          text += `  Port ${r.port} (${r.product}): ${r.cves.length} CVE(s)\n`;
          for (const cve of r.cves) {
            text += `    ${cve.id} (${cve.severity}) — ${(cve.description || '').substring(0, 80)}\n`;
          }
        }
      }
      text += '\n';
    }

    if (cr.msf) {
      text += '═══════════════════════════════════════════\n';
      text += '5. METASPLOIT\n';
      text += '═══════════════════════════════════════════\n';
      text += `  Ports ouverts : ${(cr.msf.open_ports || []).length}\n`;
      for (const p of cr.msf.open_ports || []) {
        text += `    ${p.port}/${p.protocol} — ${p.service || '?'}\n`;
      }
      text += '\n';
    }

    text += '═══════════════════════════════════════════\n';
    text += '           FIN DU RAPPORT DE CAMPAGNE          \n';
    text += '═══════════════════════════════════════════\n';
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rapport_campagne_${(results.target || 'audit').replace(/[^a-z0-9]/gi, '_')}.txt`;
    a.click(); a.remove();
  };

  const logClass = (text) => {
    if (text.includes('[OK]')) return 'text-[#00ff41]';
    if (text.includes('[ALERTE') || text.includes('[VULNÉRABILITÉ]')) return 'text-[#ff0040] font-bold';
    if (text.includes('[DÉTECTION')) return 'text-[#ff3366] font-semibold';
    if (text.includes('[FIN]')) return 'text-[#00ffff] font-semibold';
    if (text.includes('[ERREUR]')) return 'text-[#ff0040] font-bold';
    if (text.includes('[INFO]')) return 'text-[#606060]';
    if (text.includes('[CVE]')) return 'text-[#ff6600]';
    if (text.includes('[SCAN]')) return 'text-[#00ff41]';
    if (text.includes('[BRUTE]')) return 'text-[#0040ff]';
    if (text.includes('[SQLMAP]')) return 'text-[#ff6600]';
    if (text.includes('[VULN]')) return 'text-[#ff0040]';
    if (text.includes('[MSF]')) return 'text-[#ff00ff]';
    if (text.includes('[DB]')) return 'text-[#00ffff]';
    return 'text-[#c0c0c0]';
  };

  return (
    <div className="space-y-6 animate-fadeInUp">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-[#c0c0c0] mb-1 uppercase tracking-wider">Campagnes d'attaque</h1>
        <p className="text-sm text-[#606060]">Campagne complete en 5 phases : Scan → Brute-force ALL → SQLi → Vuln Scan → Metasploit</p>
      </div>

      {/* Main Grid */}
      <div className="grid gap-8 lg:grid-cols-12">
        {/* LEFT - Configuration */}
        <section className="lg:col-span-5 flex flex-col gap-6">
          <div className="cyber-card overflow-hidden">
            <div className="bg-[#0a0a0a] border-b border-[rgba(255,0,64,0.3)] px-6 py-4 text-center">
                <h2 className="text-lg font-bold text-[#c0c0c0] uppercase tracking-wider">Campagne Complete 5-en-1</h2>
                  <p className="text-sm text-[#a0a0a0] mt-0.5">Scan → Brute-force ALL → SQLi → Vuln Scan → Metasploit</p>
            </div>
            <div className="p-6">
              <div className="space-y-1">
                <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Perimetre autorise (Scope)</label>
                <div className="flex gap-2">
                  <select value={selectedScopeId} onChange={(e) => setSelectedScopeId(e.target.value)} className="cyber-input flex-1">
                    <option value="">Selectionnez...</option>
                    {scopes.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
                  </select>
                  <button type="button" onClick={handleCreateDefaultScope} className="cyber-btn text-xs shrink-0">+ Creer</button>
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-xs font-semibold uppercase tracking-wider text-[#606060] flex items-center gap-2">
                  Hote(s) / IP(s) cible
                  <LabFillButton multiple onFill={(v) => setTarget(v)} />
                </label>
                <input type="text" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="192.168.1.50" className="cyber-input" />
              </div>

              <div className="space-y-1">
                <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Ports a scanner</label>
                <input type="text" value={portsInput} onChange={(e) => setPortsInput(e.target.value)} placeholder="22, 80, 443, 8080" className="cyber-input" />
              </div>

              <div className="info-box">
                <h3 className="text-sm font-bold uppercase tracking-wider">Audit complet en 5 phases</h3>
                <p className="text-sm text-[#c0c0c0]">
                  <span className="text-[#00ff41]">1. Scan réseau</span> →{' '}
                  <span className="text-[#0040ff]">2. Brute-force ALL</span> →{' '}
                  <span className="text-[#ff6600]">3. SQL Injection</span> →{' '}
                  <span className="text-[#ff0040]">4. Vuln scan</span> →{' '}
                  <span className="text-[#ff00ff]">5. Metasploit</span>
                </p>
              </div>

              <div className="space-y-3 mt-4">
                <h3 className="text-xs font-bold text-[#0040ff] uppercase tracking-wider">Bruteforce Multi-Services</h3>
                <div className="flex flex-wrap gap-2 mb-3">
                  <span className="px-2.5 py-1 text-[10px] font-mono font-bold rounded border bg-[rgba(0,64,255,0.1)] border-[#0040ff]/30 text-[#0040ff]">SSH:22</span>
                  <span className="px-2.5 py-1 text-[10px] font-mono font-bold rounded border bg-[rgba(0,64,255,0.1)] border-[#0040ff]/30 text-[#0040ff]">FTP:21</span>
                  <span className="px-2.5 py-1 text-[10px] font-mono font-bold rounded border bg-[rgba(0,64,255,0.1)] border-[#0040ff]/30 text-[#0040ff]">HTTP:80</span>
                  <span className="px-2.5 py-1 text-[10px] font-mono font-bold rounded border bg-[rgba(0,64,255,0.1)] border-[#0040ff]/30 text-[#0040ff]">HTTPS:443</span>
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Utilisateurs</label>
                  <input type="text" value={bfUsernames} onChange={(e) => setBfUsernames(e.target.value)} placeholder="admin, root, user" className="cyber-input" />
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Mots de passe</label>
                  <input type="text" value={bfPasswords} onChange={(e) => setBfPasswords(e.target.value)} placeholder="password123, admin, 123456" className="cyber-input" />
                </div>
              </div>

              <div className="space-y-3 mt-4">
                <h3 className="text-xs font-bold text-[#ff0040] uppercase tracking-wider">SQL Injection</h3>
                <div className="space-y-1">
                  <label className="text-xs font-semibold uppercase tracking-wider text-[#606060] flex items-center gap-2">
                    URL cible
                    <LabFillButton feature="sqli" onFill={(v) => setSqlUrl(v)} />
                  </label>
                  <input type="text" value={sqlUrl} onChange={(e) => setSqlUrl(e.target.value)} placeholder="http://example.com/page.php?id=1" className="cyber-input" />
                </div>
                <div className="grid grid-cols-3 gap-3">
                  <div className="space-y-1">
                    <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Technique</label>
                    <select value={sqlTechnique} onChange={(e) => setSqlTechnique(e.target.value)} className="cyber-input">
                      <option value="">Toutes</option>
                      <option value="boolean_blind">Boolean</option>
                      <option value="time_blind">Time</option>
                      <option value="error_based">Error</option>
                      <option value="union_query">Union</option>
                    </select>
                  </div>
                  <div className="space-y-1">
                    <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Risk</label>
                    <select value={sqlRisk} onChange={(e) => setSqlRisk(Number(e.target.value))} className="cyber-input">
                      {[1,2,3].map(l => <option key={l} value={l}>{l}</option>)}
                    </select>
                  </div>
                  <div className="space-y-1">
                    <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Level</label>
                    <select value={sqlLevel} onChange={(e) => setSqlLevel(Number(e.target.value))} className="cyber-input">
                      {[1,2,3,4,5].map(l => <option key={l} value={l}>{l}</option>)}
                    </select>
                  </div>
                </div>
              </div>

              <button type="button" onClick={handleLaunch} disabled={isRunning}
                className={`cyber-btn cyber-btn-blue w-full justify-center mt-4 !py-3 !text-base font-bold ${isRunning ? 'opacity-60 cursor-not-allowed' : ''}`}>
                {isRunning ? (
                  <><div className="cyber-spinner !w-4 !h-4 !border-2 !border-t-white" /> CAMPAGNE EN COURS...</>
                ) : (
                  <><Play className="h-4 w-4" /> LANCER LA CAMPAGNE COMPLETE</>
                )}
              </button>
            </div>
          </div>
        </section>

        {/* RIGHT - Console & Results */}
        <section className="lg:col-span-7 flex flex-col gap-6">
          {/* Terminal */}
          <div className="rounded-lg border border-[rgba(255,0,64,0.15)] bg-[#0a0a0a] overflow-hidden flex flex-col h-[340px] shadow-sm">
            <div className="border-b border-white/[0.06] bg-[#0a0a0a] px-5 py-3 flex justify-between items-center shrink-0">
              <span className="text-[11px] font-mono font-semibold text-[#606060] flex items-center gap-2">
                <Terminal className="h-3.5 w-3.5 text-[#0040ff]" /> CONSOLE CAMPAGNE
                {isRunning && <span className="w-1.5 h-1.5 rounded-full bg-[#0040ff] ml-1" />}
              </span>
              <div className="flex gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-rose-500/30 border border-rose-500/40" />
                <span className="h-2.5 w-2.5 rounded-full bg-amber-500/30 border border-amber-500/40" />
                <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/30 border border-emerald-500/40" />
              </div>
            </div>
            <div className="p-3 flex-1 overflow-y-auto bg-[#0a0a0a] font-mono text-xs space-y-1.5">
              {logs.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center text-[#404040] gap-3">
                  <svg className="h-8 w-8 opacity-[0.15]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                    <polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" />
                  </svg>
                  <div className="text-center">
                    <p className="text-xs text-[#404040] mb-0.5">Console en attente</p>
                    <p className="text-[10px] text-[#303030]">Configurez et lancez une campagne</p>
                  </div>
                </div>
              ) : logs.map((log, idx) => (
                <div key={idx} className={`terminal-line ${logClass(log.text)} text-[11px] leading-relaxed`}>
                  <span className="text-[#404040] mr-2 select-none">[{log.ts}]</span><span>{log.text}</span>
                </div>
              ))}
              <div ref={logsEndRef} />
            </div>
            {isRunning && (
              <div className="px-3 pb-3 shrink-0">
                <div className="cyber-progress"><div className="cyber-progress-fill" style={{width:`${progress}%`}}/></div>
              </div>
            )}
          </div>

          {/* Results */}
          {results && (
            <div className="cyber-card p-6 animate-fadeInUp">
              <div className="flex justify-between items-start border-b border-[rgba(255,0,64,0.15)] pb-4 mb-4">
                <div>
                  <h2 className="text-lg font-bold flex items-center gap-2 text-[#ff0040] uppercase tracking-wider">
                    <Zap className="h-5 w-5 text-[#0040ff]" /> Resultat de Campagne
                  </h2>
                  <p className="text-xs text-[#606060] mt-0.5">{results.target || results.url}</p>
                </div>
                <button type="button" onClick={generateReport}
                  className="flex items-center gap-2 bg-[rgba(0,255,65,0.08)] text-[#00ff41] rounded-lg px-4 py-2 text-xs border border-[rgba(0,255,65,0.2)] hover:bg-[rgba(0,255,65,0.2)] transition-colors">
                  <FileText className="h-3.5 w-3.5" /> Rapport
                </button>
              </div>

              {/* Campaign Summary Banner */}
              {results.type === 'campagne' && (
                <div className={`rounded border p-5 mt-2 ${results.success ? 'border-[rgba(0,255,65,0.3)] bg-[rgba(0,255,65,0.06)]' : 'border-[rgba(255,0,64,0.3)] bg-[rgba(255,0,64,0.08)]'}`}>
                  <div className="flex items-center gap-3 mb-3">
                    {results.success ? <CheckCircle2 className="h-6 w-6 text-[#00ff41]" /> : <AlertTriangle className="h-6 w-6 text-[#ff0040]" />}
                    <div>
                      <h3 className={`font-bold text-sm ${results.success ? 'text-[#00ff41]' : 'text-[#ff0040]'}`}>
                        {results.success ? 'CAMPAGNE TERMINÉE' : 'CAMPAGNE INTERROMPUE'}
                      </h3>
                      <p className="text-xs text-[#606060]">{results.target}</p>
                    </div>
                  </div>
                  {results.success && (
                    <div className="grid grid-cols-5 gap-2 text-center">
                      <div className="bg-[#0a0a0a] rounded p-2 border border-[rgba(0,255,65,0.15)]">
                        <div className="text-[#00ff41] text-lg font-bold">{campaignResults?.scan?.total_hosts || '—'}</div>
                        <div className="text-[10px] text-[#606060]">Hôtes</div>
                      </div>
                      <div className="bg-[#0a0a0a] rounded p-2 border border-[rgba(0,255,65,0.15)]">
                        <div className="text-[#00ff41] text-lg font-bold">{campaignResults?.scan?.total_open_ports || '—'}</div>
                        <div className="text-[10px] text-[#606060]">Ports ouverts</div>
                      </div>
                      <div className="bg-[#0a0a0a] rounded p-2 border border-[rgba(0,255,65,0.15)]">
                        <div className="text-lg font-bold text-[#0040ff]">
                          {campaignResults?.bruteforce?.services?.filter(s => s.success).length || 0}
                        </div>
                        <div className="text-[10px] text-[#606060]">Accès trouvés</div>
                      </div>
                      <div className="bg-[#0a0a0a] rounded p-2 border border-[rgba(0,255,65,0.15)]">
                        <div className="text-lg font-bold text-[#ff6600]">
                          {campaignResults?.sqlmap?.is_vulnerable ? '✓' : '—'}
                        </div>
                        <div className="text-[10px] text-[#606060]">SQLi</div>
                      </div>
                      <div className="bg-[#0a0a0a] rounded p-2 border border-[rgba(0,255,65,0.15)]">
                        <div className="text-lg font-bold text-[#ff00ff]">
                          {campaignResults?.msf?.open_ports?.length || '—'}
                        </div>
                        <div className="text-[10px] text-[#606060]">MSF</div>
                      </div>
                    </div>
                  )}
                  {results.error && (
                    <p className="text-xs text-[#ff0040] mt-2">Erreur: {results.error}</p>
                  )}
                </div>
              )}

              {/* Scan Results */}
              {results.details && (
                <div className="grid gap-3 sm:grid-cols-2">
                  {results.details.map((p, idx) => {
                    const sevClass = p.severity === 'Critique' ? 'cyber-badge-red' :
                      p.severity === 'Élevée' ? 'cyber-badge-blue' :
                      p.severity === 'Faible' ? 'cyber-badge-green' : 'cyber-badge';
                    return (
                      <div key={idx} className="rounded border border-[rgba(255,0,64,0.15)] bg-[rgba(10,10,10,0.6)] p-4 hover:bg-[rgba(10,10,10,0.8)] transition-all duration-200">
                        <div className="flex justify-between items-center mb-3">
                          <span className="font-mono text-sm font-bold text-[#0040ff] bg-[rgba(0,64,255,0.08)] border border-[#0040ff]/20 px-2.5 py-1 rounded flex items-center gap-2">
                            <span className="w-1.5 h-1.5 rounded-full bg-[#0040ff]" />
                            Port {p.port}/{p.protocol}
                          </span>
                          <span className={sevClass || 'cyber-badge'}>{p.severity}</span>
                        </div>
                        <div className="space-y-1.5 text-xs">
                          <div className="flex items-center gap-2">
                            <span className="text-[#606060] text-[10px] uppercase tracking-wider">Service</span>
                            <span className="text-[#c0c0c0] font-semibold">{p.service}</span>
                          </div>
                          <p className="font-mono text-[11px] text-[#606060] bg-[rgba(10,10,10,0.8)] rounded px-2.5 py-1.5 border border-[rgba(255,0,64,0.15)]">{p.banner || '—'}</p>
                          {p.cves?.length > 0 && (
                            <div className="flex items-center gap-1.5 mt-2">
                              <ShieldAlert className="h-3 w-3 text-[#ff0040] shrink-0" />
                              <span className="text-[#ff0040] text-[10px] font-semibold">{p.cves.join(', ')}</span>
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Bruteforce Results */}
              {results.type === 'bruteforce' && (
                <div className={`rounded border p-5 mt-4 ${results.success ? 'border-[rgba(255,0,64,0.3)] bg-[rgba(255,0,64,0.08)]' : 'border-[rgba(0,255,65,0.3)] bg-[rgba(0,255,65,0.08)]'}`}>
                  <div className="flex items-center gap-3">
                    {results.success ? <ShieldAlert className="h-6 w-6 text-[#ff0040]" /> : <CheckCircle2 className="h-6 w-6 text-[#00ff41]" />}
                    <div>
                      <h3 className={`font-bold text-sm ${results.success ? 'text-[#ff0040]' : 'text-[#00ff41]'}`}>
                        {results.success ? 'VULNÉRABLE' : 'RÉSISTANT'}
                      </h3>
                      <p className="text-xs text-[#606060]">{results.attemptsCount} tentatives sur {results.service}</p>
                    </div>
                  </div>
                  {results.success && (
                    <div className="mt-4 bg-[#0a0a0a] border border-[rgba(255,0,64,0.3)] p-3 rounded-lg font-mono text-xs">
                      <p className="text-[#ff0040] font-bold mb-1">Identifiants:</p>
                      <p className="text-[#c0c0c0]">{results.credentials?.user} / {results.credentials?.pass}</p>
                    </div>
                  )}
                </div>
              )}

              {/* SQLi Results */}
              {results.vulnerabilities && (
                <div className="mt-4 space-y-3">
                  {(results.vulnerabilities || []).map((vuln, idx) => (
                    <div key={idx} className="rounded border border-[rgba(255,0,64,0.15)] bg-[rgba(10,10,10,0.6)] p-4 hover:border-[#0040ff]/20 transition">
                      <div className="flex items-start justify-between">
                        <div className="flex items-center gap-2">
                          <Bug className="h-4 w-4 text-[#f5576c]" />
                          <span className="font-mono text-sm font-bold text-[#ff0040]">
                            {vuln.technique?.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())}
                          </span>
                        </div>
                        <div className="flex gap-1.5 text-[10px]">
                          <span className="bg-[rgba(10,10,10,0.8)] border border-[rgba(255,0,64,0.15)] px-2 py-0.5 rounded text-[#606060]">{vuln.parameter}</span>
                          <span className="bg-[rgba(10,10,10,0.8)] border border-[rgba(255,0,64,0.15)] px-2 py-0.5 rounded text-[#606060]">{vuln.method}</span>
                        </div>
                      </div>
                      <p className="text-xs text-[#606060] mt-2">{vuln.description}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
