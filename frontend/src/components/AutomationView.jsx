import React, { useEffect, useState, useRef } from 'react';
import {
  ShieldCheck, Server, Activity, FileText, Terminal, Play, CheckCircle2,
  AlertTriangle, ShieldAlert, Cpu, Database, Zap, Globe, Lock,
  ArrowRight, ChevronRight, Layers, Target, BarChart3, Bug,
  Network, Search, Droplets, Eye, Key, Radio, Sliders,
  LayoutDashboard, Wrench, Clock, TrendingUp, List, AlertOctagon,
  PieChart, Activity as ActivityIcon, Users, Shield
} from 'lucide-react';
import { apiUrl, parsePortsInput, parseTargets } from '../shared.js';
import LabFillButton from './LabFillButton.jsx';

export default function AutomationView() {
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
  const [scanPhaseResult, setScanPhaseResult] = useState(null);
  const [vulnPhaseResult, setVulnPhaseResult] = useState(null);
  const [bfPhaseResult, setBfPhaseResult] = useState(null);
  const [sqlPhaseResult, setSqlPhaseResult] = useState(null);
  const logsEndRef = useRef(null);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  const addLog = (msg) => {
    const ts = new Date().toLocaleTimeString();
    setLogs((prev) => [...prev, { text: msg, ts }]);
  };

  const steps = [
    { id: 'discovery', label: 'Decouverte Reseau', icon: Network, enabled: enableDiscovery },
    { id: 'port_scan', label: 'Scan des Ports', icon: Search, enabled: enableDiscovery },
    { id: 'banner', label: 'Banner Grabbing', icon: Eye, enabled: enableDiscovery },
    { id: 'vuln', label: 'Analyse des Vulnerabilites', icon: Bug, enabled: enableVulnScan },
    { id: 'mitre', label: 'Mapping MITRE ATT&CK', icon: Target, enabled: enableVulnScan },
    { id: 'bruteforce', label: "Tests d'Acces", icon: Key, enabled: enableBruteforce },
    { id: 'sqlmap', label: 'sqlmap', icon: Droplets, enabled: enableSqlmap },
    { id: 'report', label: 'Generation du Rapport', icon: FileText, enabled: enableReport },
  ];

  /* ── Helper: fetch with timeout ── */
  const apiPost = async (endpoint, body, timeoutMs = 60000) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(`${apiUrl}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(err.detail || `HTTP ${res.status}`);
      }
      return await res.json();
    } finally {
      clearTimeout(timer);
    }
  };

  const runAutomation = async () => {
    if (isRunning) return;
    setIsRunning(true);
    setProgress(0);
    setLogs([]);
    setResults(null);
    setScanPhaseResult(null);
    setVulnPhaseResult(null);
    setBfPhaseResult(null);
    setSqlPhaseResult(null);
    setCurrentStep('Initialisation...');

    const parsedEntries = parsePortsInput(ports, targetsInput);
    const allTargets = parsedEntries.length > 0
      ? [...new Set(parsedEntries.map(e => e.target))]
      : parseTargets(targetsInput);

    addLog('═══════════════════════════════════════');
    addLog("  CHAINE D'AUDIT AUTOMATISEE DEMARREE");
    addLog('═══════════════════════════════════════');
    addLog(`Cible(s): ${allTargets.join(', ')}`);
    if (parsedEntries.length > 0) {
      parsedEntries.forEach(e => addLog(`  → ${e.target}: ports ${e.ports.join(', ')}`));
    } else {
      addLog(`Ports: ${ports}`);
    }
    addLog(`Phases activees: ${steps.filter(s => s.enabled).map(s => s.label).join(', ')}`);
    addLog('');

    const enabledSteps = steps.filter(s => s.enabled);
    const totalSteps = enabledSteps.length;
    let completedSteps = 0;
    let scanData = null;
    let vulnData = null;
    let bfData = null;
    let sqlData = null;

    const stepDone = () => {
      completedSteps++;
      setProgress(Math.round((completedSteps / totalSteps) * 100));
    };

    // ── Phase 1: Scan r�seau ──
    if (enableDiscovery) {
      setCurrentStep('Decouverte Reseau');
      addLog('▶ Decouverte Reseau (scan nmap)...');
      const primaryTarget = allTargets[0] || '127.0.0.1';
      let portStr = '';
      if (parsedEntries.length > 0) {
        portStr = [...new Set(parsedEntries.flatMap(e => e.ports))].join(',');
      } else {
        portStr = ports.split(',').map(p => p.trim()).filter(Boolean).join(',');
      }
      try {
        scanData = await apiPost('/api/scan/network', {
          target: primaryTarget,
          ports: portStr || '22,80,443',
          timeout: 120,
        });
        addLog(`  ✓ Scan termine: ${scanData.total_hosts} hote(s), ${scanData.total_open_ports} port(s) ouvert`);
        const hosts = scanData.hosts || [];
        for (const h of hosts.slice(0, 5)) {
          const openPorts = (h.ports || []).filter(p => p.state === 'open');
          if (openPorts.length > 0) {
            addLog(`  → ${h.ip}: ${openPorts.map(p => `${p.port}/${p.service || '?'}`).join(', ')}`);
          }
        }
        setScanPhaseResult(scanData);
      } catch (e) {
        addLog(`  ⚠ Scan reel indisponible: ${e.message}`);
        scanData = { hosts: [], total_hosts: 0, total_open_ports: 0, status: 'degraded', scan_id: 'auto' };
      }
      stepDone();

      // Banner grabbing / IP recon sur les hotes decouverts
      if (scanData?.hosts?.length > 0) {
        setCurrentStep('Banner Grabbing');
        addLog('▶ Banner Grabbing + Reconnaissance IP...');
        const hosts = scanData.hosts.slice(0, 3);
        for (const h of hosts) {
          if (h.ip) {
            try {
              const recon = await apiPost('/api/ip/recon', { target: h.ip, timeout: 15 });
              if (recon?.rDNS) addLog(`  → ${h.ip} DNS: ${recon.rDNS}`);
              if (recon?.geo?.country) addLog(`  → ${h.ip} Geo: ${recon.geo.city}, ${recon.geo.country}`);
            } catch (e) {
              addLog(`  → ${h.ip}: recon IP non disponible`);
            }
          }
        }
        addLog('  ✓ Banner grabbing termine');
      }
      stepDone();
    }

    // ── Phase 2: Vulnerabilites + MITRE ──
    if (enableVulnScan && scanData?.hosts?.length > 0) {
      setCurrentStep('Analyse des Vulnerabilites');
      addLog('▶ Analyse des vulnerabilites (CVE)...');
      try {
        vulnData = await apiPost('/api/vulns/scan-enrich', { hosts: scanData.hosts }, 90000);
        const vulnCount = vulnData?.total_vulnerabilities || 0;
        if (vulnCount > 0) {
          addLog(`  ✓ ${vulnCount} vulnerabilite(s) identifiee(s)`);
          for (const h of vulnData.hosts || []) {
            for (const p of h.ports || []) {
              for (const cve of p.cves || []) {
                addLog(`  → ${cve.id} (${cve.severity}) — ${(cve.description || '').slice(0, 80)}`);
              }
            }
          }
        } else {
          addLog('  ✓ Aucune CVE connue pour les services detectes');
        }
        setVulnPhaseResult(vulnData);
      } catch (e) {
        addLog(`  ⚠ Enrichissement CVE indisponible: ${e.message}`);
      }
      stepDone();

      // MITRE mapping
      setCurrentStep('Mapping MITRE ATT&CK');
      addLog('▶ Mapping MITRE ATT&CK...');
      if (vulnData?.mitre_summary?.length > 0) {
        for (const m of vulnData.mitre_summary) {
          addLog(`  → ${m.id} - ${m.name} (${m.tactic})`);
        }
      } else {
        addLog('  → Aucune technique MITRE mappee');
      }
      stepDone();
    } else if (enableVulnScan) {
      addLog('⚠ Analyse des vulnerabilites ignoree: aucun hote a analyser');
    }

    // ── Phase 3: Brute-force ──
    if (enableBruteforce && scanData?.hosts?.length > 0) {
      setCurrentStep("Tests d'Acces");
      addLog("▶ Tests d'acces (Brute-force)...");
      const bfTargets = scanData.hosts.filter(h => {
        const ports = (h.ports || []).map(p => p.port);
        return ports.includes(22) || ports.includes(21) || ports.includes(3389);
      });
      if (bfTargets.length > 0) {
        for (const h of bfTargets.slice(0, 2)) {
          const hasSSH = (h.ports || []).some(p => p.port === 22);
          const hasFTP = (h.ports || []).some(p => p.port === 21);
          for (const svc of [hasSSH ? 'SSH' : null, hasFTP ? 'FTP' : null].filter(Boolean)) {
            try {
              const result = await apiPost('/api/bruteforce/start', {
                host: h.ip,
                service: svc,
                port: svc === 'SSH' ? 22 : 21,
                usernames: ['admin', 'root', 'user'],
                passwords: ['admin', 'password123', 'root', '123456'],
                delay_ms: 200,
                max_attempts: 12,
              }, 120000);
              if (result.success) {
                addLog(`  ⚠ ${svc}://${h.ip} — Acces: ${result.credentials?.user}/${result.credentials?.pass}`);
              } else {
                addLog(`  → ${svc}://${h.ip} — Aucun acces (${result.attempts} tentatives)`);
              }
              bfData = bfData || [];
              bfData.push(result);
            } catch (e) {
              addLog(`  → ${svc}://${h.ip}: indisponible (${e.message})`);
            }
          }
        }
        setBfPhaseResult(bfData);
      } else {
        addLog('  → Aucun service cible (SSH/FTP) detecte');
      }
      stepDone();
    } else if (enableBruteforce) {
      addLog('⚠ Brute-force ignore: aucun hote a tester');
    }

      // ── Phase 4: SQLMap ──
    if (enableSqlmap) {
      setCurrentStep('sqlmap');
      addLog('▶ sqlmap...');
      try {
        const sqlUrl = 'http://sqli-lab-web:80/search.php?q=test';
        const params = new URLSearchParams();
        params.set('url', sqlUrl);
        params.set('risk', '1');
        params.set('level', '1');
        const sqlRes = await fetch(`${apiUrl}/api/sqlmap/scan?${params.toString()}`, {
          method: 'POST',
          signal: AbortSignal.timeout(120000),
        });
        if (!sqlRes.ok) {
          const err = await sqlRes.json().catch(() => ({ detail: `HTTP ${sqlRes.status}` }));
          const detail = typeof err.detail === 'string' ? err.detail : Array.isArray(err.detail) ? err.detail.map(e => e.msg).join('; ') : `Erreur HTTP ${sqlRes.status}`;
          throw new Error(detail);
        }
        sqlData = await sqlRes.json();
        if (sqlData.is_vulnerable) {
          addLog(`  ⚠ ${sqlData.vulnerabilities.length} injection(s) SQL detectee(s) !`);
          for (const v of sqlData.vulnerabilities) {
            addLog(`  → ${v.technique} sur ${v.parameter} (${v.db_type} ${v.db_version})`);
          }
        } else {
          addLog('  ✓ Aucune injection SQL detectee');
        }
        addLog(`  → ${sqlData.total_requests} requetes en ${sqlData.duration_seconds}s`);
        setSqlPhaseResult(sqlData);
      } catch (e) {
        addLog(`  ⚠ sqlmap indisponible: ${e.message}`);
      }
      stepDone();
    }

    // ── Phase 5: Rapport ──
    if (enableReport) {
      setCurrentStep('Generation du Rapport');
      addLog('▶ Generation du rapport...');
      await new Promise(r => setTimeout(r, 300));
      addLog('  ✓ Rapport genere avec succes');
      stepDone();
    }

    setProgress(100);
    setCurrentStep('Termine');
    addLog('');
    addLog('═══════════════════════════════════════');
    addLog("  CHAINE D'AUDIT AUTOMATISEE TERMINEE");
    addLog('═══════════════════════════════════════');

    const runResult = {
      id: Date.now().toString(),
      timestamp: new Date().toISOString(),
      targets: allTargets.join(', '),
      stepsCompleted: completedSteps,
      totalSteps,
      logs: logs,
      status: 'completed',
      scanData,
      vulnData,
      bfData,
      sqlData,
    };
    setResults(runResult);
    setHistory(prev => [runResult, ...prev.slice(0, 9)]);
    setIsRunning(false);
  };

  /* ── Helper to extract CVE list from vulnData ── */
  function extractCVEs(vulnData) {
    const cves = [];
    for (const h of vulnData?.hosts || []) {
      for (const p of h.ports || []) {
        for (const c of p.cves || []) {
          cves.push({ ...c, target: `${h.ip}:${p.port}`, service: p.service });
        }
      }
    }
    return cves;
  }

  const generateAutomationReport = () => {
    if (!results) return;
    const now = new Date().toLocaleString('fr-FR');
    const reportLogs = results.logs || logs;
    const logTexts = reportLogs.map(l => l.text);
    const sData = results.scanData;
    const vData = results.vulnData;
    const bData = results.bfData;
    const qData = results.sqlData;

    const hosts = sData?.hosts || [];
    const openPortCount = hosts.reduce((a, h) => a + (h.ports || []).filter(p => p.state === 'open').length, 0);
    const cves = extractCVEs(vData);

    const blocked = logTexts.filter(t => t.includes('BLOQUÉ') || t.includes('blocked') || t.includes('ERR')).length;
    const succeeded = logTexts.filter(t => t.includes('✓') || t.includes('[OK]')).length;
    const alerts = logTexts.filter(t => t.includes('⚠') || t.includes('VULNÉRABLE')).length;

    let text = '╔══════════════════════════════════════════════════╗\n';
    text += '║   RAPPORT D\'AUDIT AUTOMATISÉ — CYBEROS           ║\n';
    text += '╚══════════════════════════════════════════════════╝\n\n';
    text += `Généré le : ${now}\n`;
    text += `Cible(s)   : ${results.targets || targetsInput}\n`;
    text += `Phases     : ${steps.filter(s => s.enabled).map(s => s.label).join(', ')}\n`;
    text += `Statut     : ✓ Terminé (${results.stepsCompleted}/${results.totalSteps} étapes)\n`;
    text += `ID session : ${results.id}\n\n`;

    // ─── SYNTHÈSE ───
    text += '═══════════════════════════════════════════\n';
    text += "    SYNTHESE DE L'AUDIT AUTOMATISE\n";
    text += '═══════════════════════════════════════════\n';
    text += `  Opérations totales       : ${reportLogs.length}\n`;
    text += `  Étapes réussies          : ${results.stepsCompleted}/${results.totalSteps}\n`;
    text += `  Hôtes détectés           : ${hosts.length}\n`;
    text += `  Ports ouverts            : ${openPortCount}\n`;
    text += `  CVEs détectées           : ${cves.length}\n`;
    text += `  Alertes/Détections       : ${alerts}\n`;
    text += `  Actions réussies         : ${succeeded}\n`;
    text += `  Bloquées/Erreurs         : ${blocked}\n`;
    if (vData?.mitre_summary) text += `  Techniques MITRE         : ${vData.mitre_summary.length}\n`;
    if (bData?.length) text += `  Accès compromis          : ${bData.filter(b => b.success).length}\n`;
    if (qData) text += `  Injections SQL           : ${qData.is_vulnerable ? qData.vulnerabilities.length : 0}\n`;
    text += '\n';

    // 1. HÔTES ET PORTS
    text += '═══════════════════════════════════════════\n';
    text += '1. HOTES DECOUVERTS\n';
    text += '═══════════════════════════════════════════\n';
    if (hosts.length === 0) {
      text += '\n  Aucun hôte découvert.\n';
    } else {
      for (const h of hosts) {
        const openPorts = (h.ports || []).filter(p => p.state === 'open');
        text += `\n  ${h.ip} (${h.hostname || 'inconnu'}) — ${h.status}\n`;
        if (h.os?.name) text += `    OS       : ${h.os.name}\n`;
        if (h.mac) text += `    MAC      : ${h.mac}\n`;
        if (openPorts.length > 0) {
          text += `    Ports ouverts:\n`;
          for (const p of openPorts) {
            const ver = [p.product, p.version].filter(Boolean).join(' ');
            text += `      - ${p.port}/${p.protocol || 'tcp'}  ${p.service || '?'}`;
            if (ver) text += `  (${ver})`;
            text += '\n';
          }
        }
      }
    }
    text += '\n';

    // 2. VULNÉRABILITÉS CVE
    if (cves.length > 0) {
      text += '═══════════════════════════════════════════\n';
      text += '2. VULNERABILITES (CVE)\n';
      text += '═══════════════════════════════════════════\n';
      for (const c of cves) {
        text += `\n  ${c.id} [${c.severity}]\n`;
        text += `    Cible     : ${c.target}\n`;
        text += `    Service   : ${c.service}\n`;
        if (c.description) text += `    Desc.     : ${c.description}\n`;
        if (c.score) text += `    CVSS      : ${c.score}\n`;
      }
      text += '\n';
    }

    // 3. MITRE ATT&CK
    if (vData?.mitre_summary?.length > 0) {
      text += '═══════════════════════════════════════════\n';
      text += '3. MAPPING MITRE ATT&CK\n';
      text += '═══════════════════════════════════════════\n';
      for (const m of vData.mitre_summary) {
        text += `\n  ${m.id} - ${m.name}\n`;
        text += `    Tactique : ${m.tactic}\n`;
      }
      text += '\n';
    }

    // 4. BRUTE-FORCE
    if (bData?.length > 0) {
      text += '═══════════════════════════════════════════\n';
      text += "4. TESTS D'ACCES (BRUTEFORCE)\n";
      text += '═══════════════════════════════════════════\n';
      for (const b of bData) {
        const icon = b.success ? '✓ COMPROMIS' : '✗ RESISTANT';
        text += `\n  [${icon}] ${b.service || '?'}://${b.host}:${b.port}\n`;
        text += `    Tentatives : ${b.attempts}\n`;
        if (b.success && b.credentials) {
          text += `    Identifiants : ${b.credentials.user} / ${b.credentials.pass}\n`;
        }
        if (b.error) text += `    Erreur    : ${b.error}\n`;
      }
      text += '\n';
    }

    // 5. SQL INJECTION
    if (qData) {
      text += '═══════════════════════════════════════════\n';
      text += '5. INJECTIONS SQL\n';
      text += '═══════════════════════════════════════════\n';
      text += `\n  URL cible    : ${qData.url || 'N/A'}\n`;
      text += `  Statut       : ${qData.is_vulnerable ? '⚠ VULNERABLE' : '✓ SECURISE'}\n`;
      if (qData.is_vulnerable && qData.vulnerabilities?.length > 0) {
        for (const v of qData.vulnerabilities) {
          text += `\n  Technique    : ${(v.technique || '').replace(/_/g, ' ')}\n`;
          text += `  Paramètre    : ${v.parameter}\n`;
          text += `  Base de données : ${v.db_type} ${v.db_version || ''}\n`;
          text += `  Confiance    : ${((v.confidence || 0) * 100).toFixed(0)}%\n`;
        }
      }
      text += `\n  Requêtes     : ${qData.total_requests || 0}\n`;
      text += `  Durée        : ${(qData.duration_seconds || 0).toFixed(1)}s\n`;
      text += '\n';
    }

    // 6. LOGS
    text += '═══════════════════════════════════════════\n';
    text += "6. LOGS D'EXECUTION\n";
    text += '═══════════════════════════════════════════\n';
    if (reportLogs.length > 0) {
      for (const log of reportLogs) {
        text += `[${log.ts}] ${log.text}\n`;
      }
    } else {
      text += '(Aucun log)\n';
    }
    text += '\n';

    text += '═══════════════════════════════════════════\n';
    text += '       FIN DU RAPPORT — CYBEROS          \n';
    text += '═══════════════════════════════════════════\n';
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `CYBEROS_audit_${Date.now()}.txt`;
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
        <div className="lg:col-span-3 cyber-card p-6">
          <h2 className="text-base font-bold flex items-center gap-2 text-[#ff0040] mb-1 uppercase tracking-wider">
            <Zap className="h-4 w-4 text-[#0040ff]" /> Automatisation du Workflow
          </h2>
          <p className="text-xs text-[#606060] mb-5">Configurez les phases a executer automatiquement</p>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="text-[10px] font-semibold text-[#ff0040] uppercase tracking-[0.15em] flex items-center gap-2">
                Cible(s) / Reseau(x)
                <LabFillButton multiple onFill={(v) => setTargetsInput(v)} />
              </label>
              <input type="text" value={targetsInput} onChange={(e) => setTargetsInput(e.target.value)} placeholder="192.168.1.0/24, 10.0.0.5"
                className="cyber-input mt-1.5 w-full" />
            </div>
            <div>
              <label className="text-[10px] font-semibold text-[#ff0040] uppercase tracking-[0.15em]">Ports / Cibles avancees</label>
              <input type="text" value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="22,80,443  ou  192.168.1.50:22,80; 10.0.0.5:443"
                className="cyber-input mt-1.5 w-full" />
            </div>
          </div>

          <div className="mt-6">
            <label className="text-[10px] font-semibold text-[#ff0040] uppercase tracking-[0.15em] mb-3 block">Phases activees</label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {steps.map((step) => {
                const StepIcon = step.icon;
                const enabled = step.enabled;
                return (
                  <label key={step.id} className={`relative flex items-center gap-3 p-3 rounded border cursor-pointer transition-all ${
                    enabled ? 'border-[rgba(0,64,255,0.3)] bg-[rgba(0,64,255,0.08)]' : 'border-[rgba(255,0,64,0.15)] bg-[rgba(10,10,10,0.6)] opacity-70'
                  }`}>
                    <input type="checkbox" checked={enabled} readOnly
                      onChange={() => {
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
                    <div className={`p-1.5 rounded-lg ${enabled ? 'bg-[rgba(0,64,255,0.1)] text-[#0040ff]' : 'text-[#606060]'}`}>
                      <StepIcon className="h-3.5 w-3.5" />
                    </div>
                    <span className={`text-[11px] font-semibold ${enabled ? 'text-[#c0c0c0]' : 'text-[#606060]'}`}>{step.label}</span>
                    {enabled && <span className="ml-auto w-2 h-2 rounded-full bg-[#00ff41]" />}
                  </label>
                );
              })}
            </div>
          </div>

          <button type="button" onClick={runAutomation} disabled={isRunning}
            className={`mt-6 w-full flex items-center justify-center gap-2.5 rounded py-3.5 text-sm font-bold tracking-wider transition-all duration-300 ${
              isRunning
                ? 'bg-[rgba(10,10,10,0.6)] text-[#606060] cursor-not-allowed'
                : 'bg-[#0a0a0a] border-b border-[rgba(255,0,64,0.3)] text-[#c0c0c0] hover:shadow-lg'
            }`}>
            {isRunning ? (
              <><svg className="animate-spin h-4 w-4" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none"/><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"/></svg> EXECUTION...</>
            ) : (
              <><Zap className="h-4 w-4" /> LANCER L'AUTOMATISATION</>
            )}
          </button>
        </div>

        <div className="lg:col-span-2 cyber-card p-6">
          <h3 className="text-xs font-bold text-[#606060] uppercase tracking-wider mb-4 flex items-center gap-2">
            <Clock className="h-3.5 w-3.5 text-[#ff00ff]" /> Historique
          </h3>
          {history.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-8 text-[#606060]">
              <Clock className="h-8 w-8 mb-2 opacity-30" />
              <p className="text-xs">Aucune execution</p>
            </div>
          ) : (
            <div className="space-y-2 max-h-[300px] overflow-y-auto pr-1">
              {history.map((h) => (
                <div key={h.id} className="flex items-center justify-between bg-[rgba(10,10,10,0.6)] rounded-lg px-3 py-2 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#00ff41]" />
                    <span className="text-[#606060]">{new Date(h.timestamp).toLocaleString('fr-FR')}</span>
                  </div>
                  <span className="text-[#606060]">{h.stepsCompleted}/{h.totalSteps} etapes</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Pipeline Visual + Console */}
      <div className="grid gap-6 lg:grid-cols-5">
        {/* Pipeline Steps */}
        <div className="lg:col-span-2 cyber-card p-5">
          <h3 className="text-xs font-bold text-[#606060] uppercase tracking-wider mb-4 flex items-center gap-2">
            <Layers className="h-3.5 w-3.5 text-[#0040ff]" /> Pipeline d'Execution
          </h3>
          <div className="space-y-1">
            {steps.filter(s => s.enabled).map((step, idx) => {
              const StepIcon = step.icon;
              const isCurrent = currentStep === step.label;
              return (
                <div key={step.id} className={`flex items-center gap-3 px-3 py-2.5 rounded-lg transition-all ${
                  isCurrent ? 'bg-[rgba(0,64,255,0.08)] border border-[rgba(0,64,255,0.2)]' : 'bg-[rgba(10,10,10,0.6)] border border-transparent'
                }`}>
                  <div className={`p-1.5 rounded-lg ${
                    isCurrent ? 'bg-[rgba(0,64,255,0.1)] text-[#0040ff]' : 'text-[#606060]'
                  }`}>
                    <StepIcon className="h-3.5 w-3.5" />
                  </div>
                  <div className="flex-1">
                    <p className={`text-xs font-semibold ${isCurrent ? 'text-[#0040ff]' : 'text-[#606060]'}`}>
                      {step.label}
                    </p>
                  </div>
                  <div className="shrink-0">
                    {isCurrent ? (
                      <svg className="animate-spin h-3.5 w-3.5 text-[#0040ff]" viewBox="0 0 24 24">
                        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
                        <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                      </svg>
                    ) : currentStep && !isCurrent && steps.filter(s => s.enabled).findIndex(s => s.id === step.id) < steps.filter(s => s.enabled).findIndex(s => s.label === currentStep) ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-[#00ff41]" />
                    ) : (
                      <span className="text-[10px] text-[#606060]">0{idx + 1}</span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          {isRunning && (
            <div className="mt-4">
              <div className="flex justify-between text-[10px] text-[#606060] mb-1">
                <span>{currentStep}</span>
                <span>{progress}%</span>
              </div>
              <div className="cyber-progress"><div className="cyber-progress-fill" style={{ width: `${progress}%` }} /></div>
            </div>
          )}
        </div>

        {/* Console */}
        <div className="lg:col-span-3 rounded-lg border border-[rgba(255,0,64,0.15)] bg-[#0a0a0a] overflow-hidden flex flex-col h-[360px]">
          <div className="border-b border-white/[0.06] bg-[#0a0a0a]/90 px-5 py-3 flex justify-between items-center">
            <span className="text-xs font-mono font-semibold text-[#606060] flex items-center gap-2">
              <Terminal className="h-3.5 w-3.5 text-[#0040ff]" /> CONSOLE D'AUTOMATISATION
            </span>
            <div className="flex gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-rose-500/30 border border-rose-500/40" />
              <span className="h-2.5 w-2.5 rounded-full bg-amber-500/30 border border-amber-500/40" />
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/30 border border-emerald-500/40" />
            </div>
          </div>
          <div className="p-4 flex-1 overflow-y-auto bg-[#0a0a0a] font-mono text-xs space-y-1.5">
            {logs.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-[#404040] gap-2">
                <Zap className="h-8 w-8 opacity-30" />
                <p className="text-sm">Lancez une automatisation</p>
              </div>
            ) : logs.map((log, idx) => (
              <div key={idx} className={`terminal-line text-[11px] ${
                log.text.includes('✓') ? 'text-[#00ff41]' :
                log.text.includes('▶') ? 'text-[#0040ff]' :
                log.text.includes('═') ? 'text-[#505050]' :
                log.text.includes('→') ? 'text-[#00cccc]' :
                'text-[#c0c0c0]'
              }`}>
                <span className="text-[#404040] mr-2">[{log.ts}]</span>{log.text}
              </div>
            ))}
            <div ref={logsEndRef} />
          </div>
        </div>
      </div>

      {/* Results & Download Report */}
      {results && !isRunning && (
        <div className="flex items-center justify-between bg-[rgba(0,255,65,0.08)] border border-[rgba(0,255,65,0.2)] rounded p-5 animate-fadeInUp">
          <div className="flex items-center gap-4">
            <CheckCircle2 className="h-6 w-6 text-[#00ff41]" />
            <div>
              <h3 className="text-sm font-bold text-[#00ff41] uppercase tracking-wider">Audit termine</h3>
              <p className="text-xs text-[#606060] mt-0.5">
                {results.stepsCompleted}/{results.totalSteps} etapes — {results.targets || targetsInput}
              </p>
            </div>
          </div>
          <button type="button" onClick={generateAutomationReport}
            className="flex items-center gap-2.5 bg-[#00ff41] hover:bg-[#00cc34] text-[#c0c0c0] rounded px-5 py-3 text-sm font-bold transition-all hover:shadow-md">
            <FileText className="h-4 w-4" /> TELECHARGER LE RAPPORT
          </button>
        </div>
      )}
    </div>
  );
}
