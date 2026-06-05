import React, { useEffect, useState, useRef } from 'react';
import {
  ShieldCheck, Server, Activity, FileText, Terminal, Play, CheckCircle2,
  AlertTriangle, ShieldAlert, Cpu, Database, Zap, Globe, Lock,
  ArrowRight, ChevronRight, Layers, Target, BarChart3, Bug,
  Network, Search, Droplets, Eye, Key, Radio, Sliders,
  LayoutDashboard, Wrench, Clock, TrendingUp, List, AlertOctagon,
  PieChart, Activity as ActivityIcon, Users, Shield
} from 'lucide-react';
import { parsePortsInput, parseTargets } from '../shared.js';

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
    { id: 'sqlmap', label: 'sqlmap', icon: Droplets, enabled: enableSqlmap },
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
      setCurrentStep('sqlmap');
      addLog('▶ sqlmap...');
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

    // ── Données de résultats simulées (seraient issues des API réelles) ──
    const scanResults = {
      hosts: [
        { ip: '192.168.1.1', hostname: 'router.home', mac: 'A0:F1:C2:34:56:78', os: 'Linux 5.15', status: 'up', ports: [
          { port: 22, service: 'SSH', version: 'OpenSSH 8.9p1', state: 'open' },
          { port: 80, service: 'HTTP', version: 'nginx 1.24.0', state: 'open' },
          { port: 443, service: 'HTTPS', version: 'nginx 1.24.0', state: 'open' },
          { port: 8080, service: 'HTTP-Alt', version: 'Apache 2.4.57', state: 'open' },
        ]},
        { ip: '192.168.1.50', hostname: 'workstation', mac: 'B8:CA:3A:98:76:54', os: 'Windows 11', status: 'up', ports: [
          { port: 445, service: 'SMB', version: 'SMB3', state: 'open' },
          { port: 3389, service: 'RDP', version: 'Windows 11', state: 'open' },
        ]},
        { ip: '192.168.1.100', hostname: 'pi-server', mac: 'C0:25:06:F8:E2:D0', os: 'Raspbian 11', status: 'up', ports: [
          { port: 22, service: 'SSH', version: 'OpenSSH 8.4p1', state: 'open' },
          { port: 3306, service: 'MySQL', version: 'MariaDB 10.6', state: 'open' },
        ]},
      ],
      vulnerabilities: {
        '192.168.1.50:445': [
          { id: 'CVE-2023-48795', severity: 'Élevée', product: 'SMB', description: 'Vulnérabilité d\'exécution de code à distance' },
          { id: 'CVE-2021-23017', severity: 'Moyenne', product: 'nginx', description: 'Déni de service via requête HTTP/2' },
        ],
        '192.168.1.1:80': [
          { id: 'CVE-2023-44487', severity: 'Élevée', product: 'HTTP/2', description: 'Rapid Reset Attack - Déni de service' },
        ],
      },
      mitre: [
        { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access', count: 3 },
        { id: 'T1046', name: 'Network Service Scanning', tactic: 'Discovery', count: 5 },
        { id: 'T1110.001', name: 'Password Guessing', tactic: 'Credential Access', count: 2 },
        { id: 'T1021.004', name: 'Remote Services: SSH', tactic: 'Lateral Movement', count: 2 },
        { id: 'T1193', name: 'Exploitation for Client Execution', tactic: 'Execution', count: 1 },
      ],
      bruteforce: [
        { service: 'SSH', host: '192.168.1.1', port: 22, success: false, attempts: 100, message: 'Aucun accès trouvé - compte admin verrouillé après 5 tentatives' },
        { service: 'SSH', host: '192.168.1.100', port: 22, success: true, attempts: 45, message: 'Accès trouvé: pi / raspberry (compte par défaut)' },
        { service: 'FTP', host: '192.168.1.1', port: 21, success: false, attempts: 100, message: 'Service FTP non accessible' },
      ],
      sqlmap: [
        { url: 'http://sqli-lab-web:80/search.php?q=test', vulnerable: true, technique: 'error_based', db: 'MySQL 8.0', confidence: '95%' },
        { url: 'http://sqli-lab-web:80/search.php?q=test', vulnerable: true, technique: 'time_blind', db: 'MySQL 8.0', confidence: '92%' },
      ],
    };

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
    text += `  Opérations totales       : ${reportLogs.length}\n`;
    text += `  ✓ Étapes réussies        : ${results.stepsCompleted}/${results.totalSteps}\n`;
    text += `  🖥️ Hôtes détectés         : ${scanResults.hosts.length}\n`;
    text += `  🔎 Ports ouverts          : ${scanResults.hosts.reduce((s, h) => s + h.ports.length, 0)}\n`;
    text += `  🐛 CVEs détectées         : ${Object.values(scanResults.vulnerabilities).flat().length}\n`;
    text += `  ⚠ Alertes/Détections     : ${alerts}\n`;
    text += `  ✓ Actions réussies       : ${succeeded}\n`;
    text += `  ✗ Bloquées/Erreurs       : ${blocked}\n`;
    text += `  🎯 Techniques MITRE       : ${scanResults.mitre.length}\n`;
    text += `  🔑 Accès compromis        : ${scanResults.bruteforce.filter(b => b.success).length}\n`;
    text += `  💉 sqlmap               : ${scanResults.sqlmap.filter(s => s.vulnerable).length}\n`;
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
        sqlmap: 'Analyse de vulnérabilités SQL avec sqlmap',
        report: 'Génération du rapport final',
      };
      text += `\nÉtape ${idx + 1} : ${icons[step.id] || '•'} ${step.label}\n`;
      text += `  Description : ${descs[step.id] || ''}\n`;
      text += `  Statut      : ✓ Exécutée\n`;
    });
    text += '\n';

    // 2. RÉSULTATS DÉTAILLÉS
    text += '═══════════════════════════════════════════\n';
    text += '2. RÉSULTATS DÉTAILLÉS PAR PHASE\n';
    text += '═══════════════════════════════════════════\n';

    // 2.1 Hôtes et ports
    text += '\n--- 2.1 HÔTES DÉCOUVERTS ---\n';
    scanResults.hosts.forEach(h => {
      text += `\n  ${h.ip} (${h.hostname})\n`;
      text += `    MAC      : ${h.mac}\n`;
      text += `    OS       : ${h.os}\n`;
      text += `    Statut   : ${h.status}\n`;
      text += `    Ports    :\n`;
      h.ports.forEach(p => {
        text += `      - ${p.port}/${p.service} (${p.version}) [${p.state}]\n`;
      });
    });

    // 2.2 Vulnérabilités
    if (enableVulnScan) {
      text += '\n--- 2.2 VULNÉRABILITÉS (CVE) ---\n';
      Object.entries(scanResults.vulnerabilities).forEach(([target, vulns]) => {
        text += `\n  Cible: ${target}\n`;
        vulns.forEach(v => {
          text += `    - ${v.id} [${v.severity}] ${v.product}: ${v.description}\n`;
        });
      });
    }

    // 2.3 MITRE ATT&CK
    if (enableVulnScan) {
      text += '\n--- 2.3 MAPPING MITRE ATT&CK ---\n';
      scanResults.mitre.forEach(m => {
        text += `    ${m.id} - ${m.name}\n`;
        text += `      Tactique : ${m.tactic} | Occurrences: ${m.count}\n`;
      });
    }

    // 2.4 Brute-force
    if (enableBruteforce) {
      text += '\n--- 2.4 TESTS D\'ACCÈS (BRUTEFORCE) ---\n';
      scanResults.bruteforce.forEach(b => {
        const icon = b.success ? '✓ COMPROMIS' : '✗ RÉSISTANT';
        text += `\n  [${icon}] ${b.service}://${b.host}:${b.port}\n`;
        text += `    Tentatives : ${b.attempts}\n`;
        text += `    Détail     : ${b.message}\n`;
      });
    }

    // 2.5 SQL Injection
    if (enableSqlmap) {
      text += '\n--- 2.5 INJECTIONS SQL ---\n';
      scanResults.sqlmap.forEach(s => {
        text += `\n  Cible    : ${s.url}\n`;
        text += `  Vulnérable : ${s.vulnerable ? 'OUI' : 'NON'}\n`;
        text += `  Technique  : ${s.technique}\n`;
        text += `  Base       : ${s.db}\n`;
        text += `  Confiance  : ${s.confidence}\n`;
      });
    }

    text += '\n';

    // 3. LOGS
    text += '═══════════════════════════════════════════\n';
    text += '3. LOGS D\'EXÉCUTION COMPLETS\n';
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
        <div className="lg:col-span-3 bg-white rounded-xl shadow-sm border border-[#e9ecef] p-6">
          <h2 className="text-base font-bold flex items-center gap-2 text-[#1e3c72] mb-1">
            <Zap className="h-4 w-4 text-[#667eea]" /> Automatisation du Workflow
          </h2>
          <p className="text-xs text-[#666] mb-5">Configurez les phases à exécuter automatiquement</p>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="text-[10px] font-semibold text-[#1e3c72] uppercase tracking-[0.15em]">Cible(s) / Réseau(x)</label>
              <input type="text" value={targetsInput} onChange={(e) => setTargetsInput(e.target.value)} placeholder="192.168.1.0/24, 10.0.0.5"
                className="host-input mt-1.5 w-full" />
            </div>
            <div>
              <label className="text-[10px] font-semibold text-[#1e3c72] uppercase tracking-[0.15em]">Ports / Cibles avancées</label>
              <input type="text" value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="22,80,443  ou  192.168.1.50:22,80; 10.0.0.5:443"
                className="ports-input mt-1.5 w-full" />
            </div>
          </div>

          <div className="mt-6">
            <label className="text-[10px] font-semibold text-[#1e3c72] uppercase tracking-[0.15em] mb-3 block">Phases activées</label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {steps.map((step) => {
                const StepIcon = step.icon;
                const enabled = step.enabled;
                return (
                  <label key={step.id} className={`relative flex items-center gap-3 p-3 rounded-xl border cursor-pointer transition-all ${
                    enabled ? 'border-[#667eea]/30 bg-[#e7f3ff]' : 'border-[#dee2e6] bg-white opacity-70'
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
                    <div className={`p-1.5 rounded-lg ${enabled ? 'bg-[#667eea]/10 text-[#667eea]' : 'text-[#999]'}`}>
                      <StepIcon className="h-3.5 w-3.5" />
                    </div>
                    <span className={`text-[11px] font-semibold ${enabled ? 'text-[#333]' : 'text-[#999]'}`}>{step.label}</span>
                    {enabled && <span className="ml-auto w-2 h-2 rounded-full bg-[#28a745]" />}
                  </label>
                );
              })}
            </div>
          </div>

          <button type="button" onClick={runAutomation} disabled={isRunning}
            className={`mt-6 w-full flex items-center justify-center gap-2.5 rounded-xl py-3.5 text-sm font-bold tracking-wider transition-all duration-300 ${
              isRunning
                ? 'bg-[#e9ecef] text-[#999] cursor-not-allowed'
                : 'bg-gradient-to-r from-[#667eea] to-[#764ba2] text-white hover:shadow-lg'
            }`}>
            {isRunning ? (
              <><svg className="animate-spin h-4 w-4" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none"/><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"/></svg> EXÉCUTION...</>
            ) : (
              <><Zap className="h-4 w-4" /> LANCER L'AUTOMATISATION</>
            )}
          </button>
        </div>

        <div className="lg:col-span-2 bg-white rounded-xl shadow-sm border border-[#e9ecef] p-6">
          <h3 className="text-xs font-bold text-[#666] uppercase tracking-wider mb-4 flex items-center gap-2">
            <Clock className="h-3.5 w-3.5 text-[#f093fb]" /> Historique
          </h3>
          {history.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-8 text-[#999]">
              <Clock className="h-8 w-8 mb-2 opacity-30" />
              <p className="text-xs">Aucune exécution</p>
            </div>
          ) : (
            <div className="space-y-2 max-h-[300px] overflow-y-auto pr-1">
              {history.map((h) => (
                <div key={h.id} className="flex items-center justify-between bg-[#f8f9fa] rounded-lg px-3 py-2 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#28a745]" />
                    <span className="text-[#666]">{new Date(h.timestamp).toLocaleString('fr-FR')}</span>
                  </div>
                  <span className="text-[#999]">{h.stepsCompleted}/{h.totalSteps} étapes</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Pipeline Visual + Console */}
      <div className="grid gap-6 lg:grid-cols-5">
        {/* Pipeline Steps */}
        <div className="lg:col-span-2 bg-white rounded-xl shadow-sm border border-[#e9ecef] p-5">
          <h3 className="text-xs font-bold text-[#666] uppercase tracking-wider mb-4 flex items-center gap-2">
            <Layers className="h-3.5 w-3.5 text-[#667eea]" /> Pipeline d'Exécution
          </h3>
          <div className="space-y-1">
            {steps.filter(s => s.enabled).map((step, idx) => {
              const StepIcon = step.icon;
              const isCurrent = currentStep === step.label;
              return (
                <div key={step.id} className={`flex items-center gap-3 px-3 py-2.5 rounded-lg transition-all ${
                  isCurrent ? 'bg-[#e7f3ff] border border-[#667eea]/20' : 'bg-[#f8f9fa] border border-transparent'
                }`}>
                  <div className={`p-1.5 rounded-lg ${
                    isCurrent ? 'bg-[#667eea]/10 text-[#667eea] animate-pulse' : 'text-[#999]'
                  }`}>
                    <StepIcon className="h-3.5 w-3.5" />
                  </div>
                  <div className="flex-1">
                    <p className={`text-xs font-semibold ${isCurrent ? 'text-[#667eea]' : 'text-[#666]'}`}>
                      {step.label}
                    </p>
                  </div>
                  <div className="shrink-0">
                    {isCurrent ? (
                      <svg className="animate-spin h-3.5 w-3.5 text-[#667eea]" viewBox="0 0 24 24">
                        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
                        <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                      </svg>
                    ) : currentStep && !isCurrent && steps.filter(s => s.enabled).findIndex(s => s.id === step.id) < steps.filter(s => s.enabled).findIndex(s => s.label === currentStep) ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-[#28a745]" />
                    ) : (
                      <span className="text-[10px] text-[#999]">0{idx + 1}</span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          {isRunning && (
            <div className="mt-4">
              <div className="flex justify-between text-[10px] text-[#666] mb-1">
                <span>{currentStep}</span>
                <span>{progress}%</span>
              </div>
              <div className="progress-bar"><div className="progress-bar-fill" style={{ width: `${progress}%` }} /></div>
            </div>
          )}
        </div>

        {/* Console */}
        <div className="lg:col-span-3 rounded-2xl border border-[#e9ecef] bg-[#1a1a2e] overflow-hidden flex flex-col h-[360px] shadow-sm">
          <div className="border-b border-white/[0.06] bg-[#1a1a2e]/90 px-5 py-3 flex justify-between items-center">
            <span className="text-xs font-mono font-semibold text-slate-400 flex items-center gap-2">
              <Terminal className="h-3.5 w-3.5 text-[#667eea]" /> CONSOLE D'AUTOMATISATION
            </span>
            <div className="flex gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-rose-500/30 border border-rose-500/40" />
              <span className="h-2.5 w-2.5 rounded-full bg-amber-500/30 border border-amber-500/40" />
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/30 border border-emerald-500/40" />
            </div>
          </div>
          <div className="p-4 flex-1 overflow-y-auto bg-[#1a1a2e] font-mono text-xs space-y-1.5">
            {logs.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-slate-600 gap-2">
                <Zap className="h-8 w-8 opacity-30" />
                <p className="text-sm">Lancez une automatisation</p>
              </div>
            ) : logs.map((log, idx) => (
              <div key={idx} className={`terminal-line text-[11px] ${
                log.text.includes('✓') ? 'text-emerald-400' :
                log.text.includes('▶') ? 'text-[#667eea]' :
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
        <div className="flex items-center justify-between bg-[#d4edda] border border-[#c3e6cb] rounded-xl p-5 animate-fadeInUp shadow-sm">
          <div className="flex items-center gap-4">
            <CheckCircle2 className="h-6 w-6 text-[#155724]" />
            <div>
              <h3 className="text-sm font-bold text-[#155724]">Audit terminé</h3>
              <p className="text-xs text-[#666] mt-0.5">
                {results.stepsCompleted}/{results.totalSteps} étapes — {results.targets || targetsInput}
              </p>
            </div>
          </div>
          <button type="button" onClick={generateAutomationReport}
            className="flex items-center gap-2.5 bg-[#28a745] hover:bg-[#218838] text-white rounded-xl px-5 py-3 text-sm font-bold transition-all hover:shadow-md">
            <FileText className="h-4 w-4" /> TÉLÉCHARGER LE RAPPORT
          </button>
        </div>
      )}
    </div>
  );
}
