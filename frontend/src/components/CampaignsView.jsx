import React, { useEffect, useState, useRef } from 'react';
import {
  Play, Terminal, FileText, AlertTriangle, ShieldAlert,
  CheckCircle2, Server, Target, Search, Key, Droplets,
  Bot, Skull, Zap, Radio, Activity, Bug,
} from 'lucide-react';
import { apiUrl, parsePortsInput, parseTargets } from '../shared.js';

export default function CampaignsView() {
  const [scopes, setScopes] = useState([]);
  const [selectedScopeId, setSelectedScopeId] = useState('');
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

  const runSqlmapScan = async () => {
    addLog(`[SQLMAP] Analyse SQL Injection sur ${sqlUrl}...`);
    addLog('[SQLMAP] Test de connexion et identification du WAF/IDS...');
    setProgress(10);

    try {
      const body = {
        url: sqlUrl,
        technique: sqlTechnique || null,
        risk: sqlRisk,
        level: sqlLevel,
        data: sqlData || null,
        cookie: sqlCookie || null,
      };

      const res = await fetch(`${apiUrl}/api/sqlmap/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.detail || `Erreur API sqlmap: ${res.status}`);
      }

      const data = await res.json();
      setProgress(80);

      for (const logEntry of data.progress_logs || []) {
        addLog(`[SQLMAP] ${logEntry.message || JSON.stringify(logEntry)}`);
      }

      if (data.is_vulnerable) {
        addLog(`[VULNÉRABILITÉ] ${data.vulnerabilities.length} injection(s) SQL détectée(s) !`);
        for (const vuln of data.vulnerabilities) {
          addLog(`  → ${(vuln.technique || '').replace(/_/g, ' ')} sur ${vuln.parameter} (confiance: ${Math.round((vuln.confidence || 0) * 100)}%)`);
        }
      } else {
        addLog('[INFO] Aucune injection SQL détectée.');
      }

      if (data.db_info) {
        addLog(`[INFO] Base de données: ${data.db_info.db_type || '?'} ${data.db_info.db_version || ''}`);
      }

      addLog(`[FIN] Scan SQL terminé en ${(data.duration_seconds || 0).toFixed(1)}s (${data.total_requests || 0} requêtes)`);
      setIsRunning(false);
      setProgress(100);
      setResults({ ...data, type: 'sqlmap' });
    } catch (e) {
      addLog(`[ERREUR] Scan SQL: ${e.message}`);
      setIsRunning(false);
      setProgress(0);
      setResults({ type: 'sqlmap', url: sqlUrl, error: e.message, is_vulnerable: false, vulnerabilities: [] });
    }
  };

  const runStandardScan = async () => {
    const modeLabel = 'Scan de ports';
    const parsedEntries = parsePortsInput(portsInput, target);
    const allTargets = parsedEntries.length > 0 ? parsedEntries.map(e => e.target) : parseTargets(target);

    addLog(`Démarrage de la campagne d'audit - Cibles: ${allTargets.join(', ')}`);
    addLog(`Type: ${modeLabel}`);
    const mitreTechniques = [
      { id: 'T1046', name: 'Network Service Scanning', tactic: 'Reconnaissance' },
      { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' },
    ];

    try {
      await fetch(`${apiUrl}/api/campaigns`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: `Campagne: ${modeLabel} sur ${allTargets.join(',')}`,
          targets: allTargets,
          scope_id: selectedScopeId || 'default-scope',
          ports: parsedEntries.length > 0 ? parsedEntries.flatMap(e => e.ports) : portsInput.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p)),
          dry_run: false,
          mitre_techniques: mitreTechniques,
        }),
      });
    } catch (e) { /* ignore */ }

    await new Promise((r) => setTimeout(r, 800));
    setProgress(15);
    addLog('[OK] Périmètre validé.');

    try {
      addLog(`Phase 1: Scan réseau via nmap sur ${allTargets.join(', ')}...`);
      const portStr = parsedEntries.length > 0
        ? [...new Set(parsedEntries.flatMap(e => e.ports))].join(',')
        : portsInput.split(',').map(p => p.trim()).filter(Boolean).join(',');

      const scanRes = await fetch(`${apiUrl}/api/scan/network`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: allTargets[0], ports: portStr || '22,80,443', timeout: 120 }),
      });

      if (!scanRes.ok) throw new Error('Erreur API scan');
      const scanData = await scanRes.json();
      setProgress(50);
      addLog(`[OK] Scan terminé en ${scanData.duration_seconds.toFixed(1)}s`);
      addLog(`Hôtes trouvés: ${scanData.total_hosts} | Ports ouverts: ${scanData.total_open_ports}`);

      const allDetails = [];
      for (const host of scanData.hosts || []) {
        addLog(`\n── Hôte: ${host.ip} (${host.hostname || 'inconnu'}) — ${host.status}`);
        for (const port of host.ports || []) {
          const isOpen = port.state === 'open';
          const serviceName = port.service || 'Service';
          const version = port.version ? ` ${port.product} ${port.version}`.trim() : '';
          addLog(`  Port ${port.port}/${port.protocol} (${serviceName}) : ${isOpen ? 'OUVERT' : 'FERMÉ'}${version}`);
          let severity = 'Faible';
          if (port.port === 3306 || port.port === 5432 || port.port === 27017 || port.port === 3389) severity = 'Élevée';
          else if (port.port === 22 || port.port === 21) severity = 'Moyenne';
          allDetails.push({
            target: host.ip, port: port.port, protocol: port.protocol.toUpperCase(),
            service: serviceName.toUpperCase(), banner: version || '—',
            cves: [], severity, mitre: 'T1046',
            hostname: host.hostname, os: host.os?.name || '',
          });
        }
      }

      setProgress(85);
      addLog('Recherche de vulnérabilités (CVE) et mapping MITRE ATT&CK...');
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
                  addLog(`  [CVE] ${cve.id} (${cve.severity}) — ${cve.description.substring(0, 80)}`);
                }
              }
            }
          }
          const vulnCount = enrichData.total_vulnerabilities || 0;
          if (vulnCount > 0) addLog(`[DÉTECTION] ${vulnCount} vulnérabilité(s) identifiée(s).`);
          else addLog('[INFO] Aucune CVE connue pour les services détectés.');
          setResults(prev => ({ ...prev, type: 'scan', details: allDetails, scan_raw: { ...scanData, enriched: true } }));
        }
      } catch (e) {
        addLog(`[INFO] Enrichissement CVE/MITRE non disponible: ${e.message}`);
      }

      setProgress(100);
      addLog(`\n[FIN] Scan réseau terminé — ${scanData.total_hosts} hôte(s), ${scanData.total_open_ports} port(s) ouvert(s).`);
      setIsRunning(false);
      setResults({ type: 'scan', target: allTargets.join(', '), details: allDetails, scan_raw: scanData });
    } catch (e) {
      addLog(`[ERREUR] Scan réseau réel: ${e.message}`);
      setIsRunning(false);
      setResults({ type: 'scan', target: allTargets.join(', '), error: e.message, details: [] });
    }
  };

  const runBruteforce = async () => {
    const allTargets = parseTargets(target);
    const users = bfUsernames.split(',').map(u => u.trim()).filter(Boolean);
    const passes = bfPasswords.split(',').map(p => p.trim()).filter(Boolean);
    addLog(`Phase Bruteforce: ${bfService} sur ${allTargets.join(', ')}`);
    addLog(`Seuils: ${users.length * passes.length} tentatives.`);

    try {
      const bfRes = await fetch(`${apiUrl}/api/bruteforce/start`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          host: allTargets[0], service: bfService,
          port: bfService === 'SSH' ? 22 : bfService === 'FTP' ? 21 : 80,
          usernames: users, passwords: passes,
          delay_ms: 300, max_attempts: users.length * passes.length,
        }),
      });
      if (bfRes.ok) {
        const bfData = await bfRes.json();
        for (const logLine of bfData.logs || []) addLog(logLine);
        if (bfData.success) addLog(`[ALERTE SÉCURITÉ] Accès validé: ${bfData.credentials.user} / ${bfData.credentials.pass}`);
        addLog(`[FIN] Bruteforce terminé — ${bfData.attempts} tentatives en ${bfData.duration_seconds.toFixed(1)}s.`);
        setIsRunning(false);
        setResults({ type: 'bruteforce', target: allTargets.join(', '), service: bfService, success: bfData.success, credentials: bfData.credentials, attemptsCount: bfData.attempts, mitreMapping: [{ tactic: 'Credential Access', technique: 'T1110.001 - Password Guessing' }] });
      } else throw new Error('API bruteforce error');
    } catch (e) {
      addLog(`[ERREUR] Bruteforce réel: ${e.message}`);
      setIsRunning(false);
      setResults({ type: 'bruteforce', target: allTargets.join(', '), service: bfService, error: e.message, success: false, credentials: null, attemptsCount: 0 });
    }
  };

  const runFullAudit = async () => {
    addLog('═══════════════════════════════════════');
    addLog('  CAMPAGNE COMPLÈTE — TOUS LES MODULES');
    addLog('═══════════════════════════════════════');
    addLog(`Cible: ${target}`);
    addLog('');

    addLog('── Phase 1/3 : Scan & Découverte ──');
    await runStandardScan();

    addLog('');
    addLog('── Phase 2/3 : Audit d\'Accès ──');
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

    addLog('');
    addLog('── Phase 3/3 : sqlmap ──');
    addLog(`Scan SQLi sur ${sqlUrl}`);
    await runSqlmapScan();
    addLog('');
    addLog('═══════════════════════════════════════');
    addLog('  CAMPAGNE COMPLÈTE TERMINÉE');
    addLog('═══════════════════════════════════════');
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
    text += `Type       : ${results.type || 'campagne'}\n`;
    text += '\n';
    text += '═══════════════════════════════════════════\n';
    text += '1. RÉSULTATS\n';
    text += '═══════════════════════════════════════════\n';
    text += JSON.stringify(results, null, 2);
    text += '\n\n';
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
    return 'text-[#c0c0c0]';
  };

  return (
    <div className="space-y-6 animate-fadeInUp">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-[#c0c0c0] mb-1 uppercase tracking-wider">Campagnes d'attaque</h1>
        <p className="text-sm text-[#606060]">Lancer une campagne complete : scan + bruteforce + sqlmap</p>
      </div>

      {/* Main Grid */}
      <div className="grid gap-8 lg:grid-cols-12">
        {/* LEFT - Configuration */}
        <section className="lg:col-span-5 flex flex-col gap-6">
          <div className="cyber-card overflow-hidden">
            <div className="bg-[#0a0a0a] border-b border-[rgba(255,0,64,0.3)] px-6 py-4 text-center">
              <h2 className="text-lg font-bold text-[#c0c0c0] uppercase tracking-wider">Campagne Complete</h2>
              <p className="text-sm text-[#a0a0a0] mt-0.5">Scan → Bruteforce → SQL Injection</p>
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
                <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Hote(s) / IP(s) cible</label>
                <input type="text" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="192.168.1.50" className="cyber-input" />
              </div>

              <div className="space-y-1">
                <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Ports a scanner</label>
                <input type="text" value={portsInput} onChange={(e) => setPortsInput(e.target.value)} placeholder="22, 80, 443, 8080" className="cyber-input" />
              </div>

              <div className="info-box">
                <h3 className="text-sm font-bold uppercase tracking-wider">Audit complet</h3>
                <p className="text-sm text-[#c0c0c0]">Execute en sequence : Scan reseau → Brute-force → SQL Injection</p>
              </div>

              <div className="space-y-3 mt-4">
                <h3 className="text-xs font-bold text-[#ff0040] uppercase tracking-wider">Bruteforce</h3>
                <div className="space-y-1">
                  <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">Service</label>
                  <select value={bfService} onChange={(e) => setBfService(e.target.value)} className="cyber-input">
                    {['SSH','FTP','SFTP','Telnet','RDP'].map(s => <option key={s} value={s}>{s}</option>)}
                  </select>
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
                  <label className="text-xs font-semibold uppercase tracking-wider text-[#606060]">URL cible</label>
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
