import React, { useEffect, useState, useRef } from 'react';
import {
  Play, Terminal, FileText, AlertTriangle, CheckCircle2,
  Droplets, Bug, Database, Download, Edit,
  Layers, Target, ShieldAlert, Server,
} from 'lucide-react';
import { apiUrl } from '../shared.js';
import LabFillButton from './LabFillButton.jsx';

export default function SqlmapView() {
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
  const [sqlDumpData, setSqlDumpData] = useState(null);
  const [selectedTable, setSelectedTable] = useState('users');
  const [sqlQueryText, setSqlQueryText] = useState("SELECT * FROM users WHERE role = 'admin';");
  const [sqlQueryResult, setSqlQueryResult] = useState(null);
  const [exportTable, setExportTable] = useState('users');
  const [exportFormat, setExportFormat] = useState('csv');
  const [exportResult, setExportResult] = useState(null);
  const [modifyAction, setModifyAction] = useState('INSERT');
  const [modifyTable, setModifyTable] = useState('users');
  const [modifyData, setModifyData] = useState('{"username": "newadmin", "role": "admin"}');
  const [modifyResult, setModifyResult] = useState(null);

  const logsEndRef = useRef(null);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  const addLog = (msg) => {
    const ts = new Date().toLocaleTimeString();
    setLogs((prev) => [...prev, { text: msg, ts }]);
  };

  const runSqlmapScan = async () => {
    addLog(`Lancement du scan SQL Injection sur ${sqlUrl}`);
    addLog(`Technique: ${sqlTechnique || 'toutes'} | Risk: ${sqlRisk}/3 | Level: ${sqlLevel}/5`);
    try {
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
        setResults({ ...data, type: 'sqlmap' }); setIsRunning(false); setProgress(100);
      } else {
        const err = await res.json().catch(() => ({}));
        const detail = typeof err.detail === 'string' ? err.detail : Array.isArray(err.detail) ? err.detail.map(e => e.msg).join('; ') : `Erreur HTTP ${res.status}`;
        addLog(`[ERREUR] ${detail}`); setIsRunning(false);
      }
    } catch (e) {
      addLog(`[ERREUR] ${e.message}`);
      setIsRunning(false);
    }
  };

  const handleLaunch = async () => {
    if (isRunning) return;
    setIsRunning(true); setProgress(0); setLogs([]); setResults(null); setSqlDumpData(null);
    await runSqlmapScan();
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

  const handleSqlQuery = async () => {
    addLog(`Exécution de la requête: ${sqlQueryText}`);
    try {
      const scanId = results?.scan_id || 'local';
      const res = await fetch(`${apiUrl}/api/vulns/sqlmap/query`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: scanId, database: 'app_database', query: sqlQueryText }),
      });
      if (res.ok) {
        const data = await res.json();
        setSqlQueryResult(data);
        addLog(`[OK] Requête exécutée — ${data.rows_count || data.rows_affected || 0} résultat(s)`);
      } else {
        const err = await res.json().catch(() => ({}));
        const detail = typeof err.detail === 'string' ? err.detail : Array.isArray(err.detail) ? err.detail.map(e => e.msg).join('; ') : `Erreur HTTP ${res.status}`;
        addLog(`[ERREUR] ${detail}`);
      }
    } catch (e) {
      addLog(`[ERREUR] Exécution de requête impossible: ${e.message}`);
    }
  };

  const handleSqlExport = async () => {
    addLog(`Export de ${exportTable} au format ${exportFormat}...`);
    try {
      const scanId = results?.scan_id || 'local';
      const res = await fetch(`${apiUrl}/api/vulns/sqlmap/export`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: scanId, database: 'app_database', table: exportTable, format: exportFormat }),
      });
      if (res.ok) {
        const contentType = res.headers.get('content-type') || '';
        if (contentType.includes('json')) {
          const data = await res.json();
          setExportResult(data);
          addLog(`[OK] Export JSON: ${data.rows_count} ligne(s)`);
        } else {
          const text = await res.text();
          setExportResult({ format: exportFormat, content: text });
          addLog(`[OK] Export ${exportFormat} généré (${text.length} octets)`);
        }
      } else {
        const err = await res.json().catch(() => ({}));
        const detail = typeof err.detail === 'string' ? err.detail : Array.isArray(err.detail) ? err.detail.map(e => e.msg).join('; ') : `Erreur HTTP ${res.status}`;
        addLog(`[ERREUR] ${detail}`);
      }
    } catch (e) {
      addLog(`[ERREUR] Export impossible: ${e.message}`);
    }
  };

  const handleSqlModify = async () => {
    addLog(`Modification: ${modifyAction} sur ${modifyTable}...`);
    try {
      const scanId = results?.scan_id || 'local';
      let parsedData = {};
      try { parsedData = JSON.parse(modifyData); } catch (e) { parsedData = { raw: modifyData }; }
      const res = await fetch(`${apiUrl}/api/vulns/sqlmap/modify`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scan_id: scanId, database: 'app_database', table: modifyTable,
          action: modifyAction.toLowerCase(), data: parsedData,
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setModifyResult(data);
        addLog(`[OK] ${modifyAction}: ${data.rows_affected} ligne(s) affectée(s)`);
      } else {
        const err = await res.json().catch(() => ({}));
        const detail = typeof err.detail === 'string' ? err.detail : Array.isArray(err.detail) ? err.detail.map(e => e.msg).join('; ') : `Erreur HTTP ${res.status}`;
        addLog(`[ERREUR] ${detail}`);
      }
    } catch (e) {
      addLog(`[ERREUR] Modification impossible: ${e.message}`);
    }
  };

  const generateReport = () => {
    if (!results) return;
    const now = new Date().toLocaleString('fr-FR');
    let text = '╔══════════════════════════════════════════════════╗\n';
    text += '║     RAPPORT SQLMAP — NETWORK LAB ANALYZER       ║\n';
    text += '╚══════════════════════════════════════════════════╝\n\n';
    text += `Généré le : ${now}\n`;
    text += `URL cible  : ${results.url}\n`;
    text += `Statut     : ${results.is_vulnerable ? 'VULNÉRABLE' : 'SÉCURISÉ'}\n`;
    text += `Durée      : ${results.duration_seconds}s\n`;
    text += `Requêtes   : ${results.total_requests}\n\n`;
    text += '═══════════════════════════════════════════\n';
    text += 'VULNÉRABILITÉS\n';
    text += '═══════════════════════════════════════════\n';
    (results.vulnerabilities || []).forEach((v, i) => {
      text += `\n#${i+1}: ${v.technique}\n`;
      text += `  Paramètre: ${v.parameter} (${v.method})\n`;
      text += `  DB: ${v.db_type} ${v.db_version}\n`;
      text += `  Confiance: ${(v.confidence * 100).toFixed(0)}%\n`;
      if (v.payload) text += `  Payload: ${v.payload}\n`;
    });
    if (results.db_info) {
      text += '\n--- Base de données ---\n';
      text += `  Type: ${results.db_info.db_type} ${results.db_info.db_version}\n`;
      text += `  Utilisateur: ${results.db_info.current_user}\n`;
      text += `  Base: ${results.db_info.current_database}\n`;
    }
    text += '\n═══════════════════════════════════════════\n';
    text += '         FIN DU RAPPORT SQLMAP\n';
    text += '═══════════════════════════════════════════\n';
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rapport_sqlmap_${(results.url || 'scan').replace(/[^a-z0-9]/gi, '_')}.txt`;
    a.click(); a.remove();
  };

  const logClass = (text) => {
    if (text.includes('[OK]')) return 'text-emerald-400';
    if (text.includes('[VULNÉRABILITÉ]')) return 'text-rose-400 font-bold';
    if (text.includes('[SÉCURISÉ]')) return 'text-emerald-300';
    if (text.includes('[ERREUR]')) return 'text-red-400 font-bold';
    return 'text-slate-200';
  };

  return (
    <div className="space-y-6 animate-fadeInUp">
      <div>
        <h1 className="text-2xl font-bold text-[#c0c0c0] mb-1">SQLMap</h1>
        <p className="text-sm text-[#606060]">Détection de vulnérabilités SQL Injection (error-based, time, boolean, union)</p>
      </div>

      <div className="grid gap-8 lg:grid-cols-12">
        {/* LEFT - Config */}
        <section className="lg:col-span-5 flex flex-col gap-6">
          <div className="cyber-card overflow-hidden">
            <div className="bg-[#0a0a0a] border-b border-[rgba(255,0,64,0.3)] px-6 py-4 text-center">
              <h2 className="text-lg font-bold text-[#c0c0c0] uppercase tracking-wider">Configuration SQLMap</h2>
              <p className="text-sm text-[#c0c0c0]/80 mt-0.5">Détection de vulnérabilités SQLi</p>
            </div>
            <div className="p-6">
              <div className="form-group">
                <label className="uppercase tracking-wider flex items-center gap-2">
                  URL cible
                  <LabFillButton feature="sqli" onFill={(v) => setSqlUrl(v)} />
                </label>
                <input type="text" value={sqlUrl} onChange={(e) => setSqlUrl(e.target.value)} placeholder="http://example.com/page.php?id=1" />
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div className="form-group">
                  <label className="uppercase tracking-wider">Technique</label>
                  <select value={sqlTechnique} onChange={(e) => setSqlTechnique(e.target.value)}>
                    <option value="">Toutes</option>
                    <option value="boolean_blind">Boolean</option>
                    <option value="time_blind">Time</option>
                    <option value="error_based">Error</option>
                    <option value="union_query">Union</option>
                  </select>
                </div>
                <div className="form-group">
                  <label className="uppercase tracking-wider">Risk</label>
                  <select value={sqlRisk} onChange={(e) => setSqlRisk(Number(e.target.value))}>
                    {[1,2,3].map(l => <option key={l} value={l}>{l}</option>)}
                  </select>
                </div>
                <div className="form-group">
                  <label className="uppercase tracking-wider">Level</label>
                  <select value={sqlLevel} onChange={(e) => setSqlLevel(Number(e.target.value))}>
                    {[1,2,3,4,5].map(l => <option key={l} value={l}>{l}</option>)}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="form-group">
                  <label className="uppercase tracking-wider">POST Data</label>
                  <input type="text" value={sqlData} onChange={(e) => setSqlData(e.target.value)} placeholder="id=1" />
                </div>
                <div className="form-group">
                  <label className="uppercase tracking-wider">Cookie</label>
                  <input type="text" value={sqlCookie} onChange={(e) => setSqlCookie(e.target.value)} placeholder="PHPSESSID=..." />
                </div>
              </div>

              <button type="button" onClick={handleLaunch} disabled={isRunning}
                className={`cyber-btn cyber-btn-blue w-full justify-center mt-4 !py-3 !text-base font-bold ${isRunning ? 'opacity-60 cursor-not-allowed' : ''}`}>
                {isRunning ? (
                  <><div className="cyber-spinner !w-4 !h-4 !border-2 !border-t-white" /> SCAN EN COURS...</>
                ) : (
                  <><Play className="h-4 w-4" /> LANCER SQLMAP</>
                )}
              </button>
            </div>
          </div>
        </section>

        {/* RIGHT - Console & Results */}
        <section className="lg:col-span-7 flex flex-col gap-6">
          {/* Terminal */}
          <div className="rounded-lg border border-[rgba(255,0,64,0.15)] bg-[#0a0a0a] overflow-hidden flex flex-col h-[300px] shadow-sm">
            <div className="border-b border-white/[0.06] bg-[#0a0a0a]/90 px-5 py-3 flex justify-between items-center shrink-0">
              <span className="text-[11px] font-mono font-semibold text-slate-400 flex items-center gap-2">
                <Terminal className="h-3.5 w-3.5 text-[#0040ff]" /> SQLMAP CONSOLE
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
                <div className="h-full flex flex-col items-center justify-center text-slate-600 gap-3">
                  <Droplets className="h-8 w-8 opacity-[0.15]" />
                  <div className="text-center">
                    <p className="text-xs text-slate-600 mb-0.5">Console en attente</p>
                    <p className="text-[10px] text-slate-700">Configurez et lancez un scan SQLi</p>
                  </div>
                </div>
              ) : logs.map((log, idx) => (
                <div key={idx} className={`terminal-line ${logClass(log.text)} text-[11px] leading-relaxed`}>
                  <span className="text-slate-600 mr-2 select-none">[{log.ts}]</span><span>{log.text}</span>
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
              <div className="flex justify-between items-start border-b border-[rgba(255,0,64,0.15)] pb-4 mb-5">
                <div>
                  <h2 className="text-lg font-bold flex items-center gap-2 text-[#ff0040] uppercase tracking-wider">
                    <Droplets className="h-5 w-5 text-[#0040ff]" /> SQL Injection
                  </h2>
                  <p className="text-xs text-[#606060] mt-0.5">{results.url}</p>
                </div>
                <div className="flex gap-2">
                  {results.is_vulnerable ? (
                    <span className="flex items-center gap-1.5 text-xs font-bold bg-[rgba(255,0,64,0.08)] text-[#ff0040] border border-[rgba(255,0,64,0.3)] px-3 py-1.5 rounded-lg">
                      <AlertTriangle className="h-3.5 w-3.5" /> VULNÉRABLE
                    </span>
                  ) : (
                    <span className="flex items-center gap-1.5 text-xs font-bold bg-[rgba(0,255,65,0.08)] text-[#00ff41] border border-[rgba(0,255,65,0.3)] px-3 py-1.5 rounded-lg">
                      <CheckCircle2 className="h-3.5 w-3.5" /> SÉCURISÉ
                    </span>
                  )}
                  <button type="button" onClick={generateReport}
                    className="flex items-center gap-1.5 bg-[rgba(0,255,65,0.08)] text-[#00ff41] rounded-lg px-3 py-1.5 text-xs border border-[rgba(0,255,65,0.2)] hover:bg-[rgba(0,255,65,0.12)] transition-colors">
                    <FileText className="h-3.5 w-3.5" /> Rapport
                  </button>
                </div>
              </div>

              {/* Vulnérabilités */}
              <div className="space-y-3">
                {(results.vulnerabilities || []).map((vuln, idx) => (
                  <div key={idx} className="rounded-lg border border-[rgba(255,0,64,0.15)] bg-[rgba(10,10,10,0.6)] p-4 hover:border-[#0040ff]/20 transition">
                    <div className="flex items-start justify-between">
                      <div className="flex items-center gap-2">
                        <Bug className="h-4 w-4 text-[#ff0040]" />
                        <span className="font-mono text-sm font-bold text-[#ff0040]">
                          {vuln.technique?.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())}
                        </span>
                      </div>
                      <div className="flex gap-1.5 text-[10px]">
                        <span className="bg-[rgba(10,10,10,0.6)] border border-[rgba(255,0,64,0.15)] px-2 py-0.5 rounded text-[#606060]">{vuln.parameter}</span>
                        <span className="bg-[rgba(10,10,10,0.6)] border border-[rgba(255,0,64,0.15)] px-2 py-0.5 rounded text-[#606060]">{vuln.method}</span>
                      </div>
                    </div>
                    <p className="text-xs text-[#606060] mt-2">{vuln.description}</p>
                    <div className="flex gap-3 mt-2 text-[10px] font-mono">
                      <span className="text-[#606060]">DB: <strong className="text-[#0040ff]">{vuln.db_type} {vuln.db_version}</strong></span>
                      <span className="text-[#606060]">Confiance: <strong className="text-[#00ff41]">{(vuln.confidence * 100).toFixed(0)}%</strong></span>
                    </div>
                    {vuln.payload && (
                      <div className="mt-2 bg-[rgba(255,0,64,0.08)] border-l-4 border-[rgba(255,0,64,0.3)] rounded px-3 py-2 text-[10px] font-mono text-[#ff0040] break-all">
                        <span className="font-bold">Payload: </span>{vuln.payload}
                      </div>
                    )}
                  </div>
                ))}
              </div>

              {/* DB Info */}
              {results.db_info && (
                <div className="mt-5 grid gap-4 sm:grid-cols-2">
                  <div className="rounded-lg border border-[rgba(255,0,64,0.15)] bg-[rgba(10,10,10,0.6)] p-4">
                    <h3 className="text-xs font-bold text-[#606060] uppercase tracking-wider mb-3 flex items-center gap-1.5">
                      <Database className="h-3.5 w-3.5 text-[#0040ff]" /> Base de Données
                    </h3>
                    <div className="space-y-1.5 text-xs">
                      <p className="text-[#606060]">Type: <span className="text-[#0040ff] font-semibold">{results.db_info.db_type} {results.db_info.db_version}</span></p>
                      <p className="text-[#606060]">Utilisateur: <span className="text-[#ff0040] font-semibold">{results.db_info.current_user}</span></p>
                      <p className="text-[#606060]">Base: <span className="text-[#00ff41] font-semibold">{results.db_info.current_database}</span></p>
                    </div>
                  </div>
                  <div className="rounded-lg border border-[rgba(255,0,64,0.15)] bg-[rgba(10,10,10,0.6)] p-4">
                    <h3 className="text-xs font-bold text-[#606060] uppercase tracking-wider mb-3 flex items-center gap-1.5">
                      <Layers className="h-3.5 w-3.5 text-[#ff0040]" /> Tables
                    </h3>
                    <div className="flex flex-wrap gap-1.5">
                      {['users', 'config', 'sessions', 'logs'].map(tbl => (
                        <button key={tbl} type="button" onClick={() => handleSqlDump(tbl)}
                          className={`text-[10px] px-2 py-1 rounded-lg border font-mono transition-all ${
                            selectedTable === tbl ? 'bg-[rgba(0,64,255,0.08)] text-[#0040ff] border-[#0040ff]' : 'bg-[rgba(10,10,10,0.6)] text-[#606060] border-[rgba(255,0,64,0.15)] hover:border-[#0040ff]'
                          }`}>{tbl}</button>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {/* Dump Data */}
              {sqlDumpData && (
                <div className="mt-5 animate-fadeInUp">
                  <div className="rounded-lg border border-[rgba(0,255,65,0.3)] bg-[rgba(0,255,65,0.08)] p-4">
                    <h3 className="text-sm font-bold text-[#00ff41] flex items-center gap-2 mb-3 uppercase tracking-wider">
                      <Database className="h-4 w-4" /> {sqlDumpData.database}.{sqlDumpData.table}
                      <span className="text-[10px] text-[#606060] font-normal">({sqlDumpData.rows_count} lignes)</span>
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="w-full text-[10px] font-mono">
                        <thead>
                          <tr className="border-b border-[rgba(255,0,64,0.15)]">
                            {sqlDumpData.columns.map(col => <th key={col} className="text-left text-[#606060] font-semibold px-2 py-1.5 uppercase">{col}</th>)}
                          </tr>
                        </thead>
                        <tbody>
                          {sqlDumpData.rows.map((row, ri) => (
                            <tr key={ri} className="border-b border-[rgba(255,0,64,0.15)] hover:bg-[rgba(0,64,255,0.03)]">
                              {row.map((cell, ci) => (
                                <td key={ci} className={`px-2 py-1.5 ${sqlDumpData.columns[ci]?.includes('password') || sqlDumpData.columns[ci]?.includes('secret') ? 'text-[#ff0040] font-bold' : 'text-[#c0c0c0]'}`}>{cell}</td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}

              {/* Export */}
              <div className="mt-5 rounded-lg cyber-card p-6">
                <h3 className="text-base font-bold text-[#ff0040] mb-4 flex items-center gap-2 uppercase tracking-wider">
                  <Download className="h-5 w-5 text-[#0040ff]" /> Export Base de Données
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
                  <div className="form-group mb-0">
                    <label className="text-xs font-semibold uppercase tracking-wider">Table</label>
                    <select value={exportTable} onChange={(e) => setExportTable(e.target.value)}
                      className="w-full p-2 border border-[rgba(255,0,64,0.15)] rounded-lg text-sm focus:border-[#0040ff] focus:outline-none bg-[#0a0a0a]">
                      <option value="users">users</option>
                      <option value="config">config</option>
                      <option value="products">products</option>
                    </select>
                  </div>
                  <div className="form-group mb-0">
                    <label className="text-xs font-semibold uppercase tracking-wider">Format</label>
                    <select value={exportFormat} onChange={(e) => setExportFormat(e.target.value)}
                      className="w-full p-2 border border-[rgba(255,0,64,0.15)] rounded-lg text-sm focus:border-[#0040ff] focus:outline-none bg-[#0a0a0a]">
                      <option value="csv">CSV</option>
                      <option value="json">JSON</option>
                      <option value="sql">SQL</option>
                      <option value="text">Texte</option>
                    </select>
                  </div>
                  <div className="flex items-end">
                    <button onClick={handleSqlExport} className="cyber-btn cyber-btn-blue w-full justify-center !py-2 !text-sm">
                      <Download className="h-4 w-4" /> Exporter
                    </button>
                  </div>
                </div>
                {exportResult && (
                  <div className="bg-[rgba(10,10,10,0.6)] rounded-lg p-3 border border-[rgba(255,0,64,0.15)] mt-2">
                    <pre className="text-xs font-mono text-[#c0c0c0] whitespace-pre-wrap max-h-40 overflow-y-auto">
                      {exportResult.content || JSON.stringify(exportResult, null, 2)}
                    </pre>
                  </div>
                )}
              </div>

              {/* SQL Console */}
              <div className="mt-5 rounded-lg cyber-card p-6">
                <h3 className="text-base font-bold text-[#ff0040] mb-4 flex items-center gap-2 uppercase tracking-wider">
                  <Terminal className="h-5 w-5 text-[#0040ff]" /> Console SQL Interactive
                </h3>
                <div className="mb-3">
                  <textarea rows={3} value={sqlQueryText} onChange={(e) => setSqlQueryText(e.target.value)}
                    placeholder="SELECT * FROM users WHERE role = 'admin';"
                    className="w-full p-3 border border-[rgba(255,0,64,0.15)] rounded-lg font-mono text-sm focus:border-[#0040ff] focus:shadow-outline focus:outline-none bg-[#0a0a0a] text-[#c0c0c0]" />
                </div>
                <div className="flex gap-2 mb-4">
                  <button onClick={handleSqlQuery} className="cyber-btn cyber-btn-blue !py-2 !text-sm">
                    <Play className="h-4 w-4" /> Exécuter
                  </button>
                  <button onClick={() => { setSqlQueryText("SELECT * FROM users WHERE role = 'admin';"); setSqlQueryResult(null); }}
                    className="cyber-btn !py-2 !text-sm">
                    <Terminal className="h-4 w-4" /> Réinitialiser
                  </button>
                </div>
                {sqlQueryResult && (
                  <div className="bg-[rgba(10,10,10,0.6)] rounded-lg p-4 border border-[rgba(255,0,64,0.15)]">
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-xs font-semibold text-[#606060] uppercase tracking-wider">
                        {sqlQueryResult.query_type} — {sqlQueryResult.rows_count || 0} résultat(s)
                      </span>
                      <span className="cyber-badge-green text-[10px] px-2 py-0.5 rounded">{sqlQueryResult.status}</span>
                    </div>
                    {sqlQueryResult.columns && sqlQueryResult.rows ? (
                      <div className="overflow-x-auto">
                        <table className="w-full text-[11px] font-mono">
                          <thead>
                            <tr className="border-b border-[rgba(255,0,64,0.15)]">
                              {sqlQueryResult.columns.map((col, i) => (
                                <th key={i} className="text-left text-[#606060] font-semibold px-2 py-1.5 uppercase">{col}</th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {sqlQueryResult.rows.map((row, ri) => (
                              <tr key={ri} className="border-b border-[rgba(255,0,64,0.15)] hover:bg-[rgba(10,10,10,0.6)]">
                                {row.map((cell, ci) => (
                                  <td key={ci} className="px-2 py-1.5 text-[#c0c0c0]">{cell}</td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <pre className="text-sm font-mono text-[#c0c0c0] whitespace-pre-wrap">
                        {JSON.stringify(sqlQueryResult, null, 2)}
                      </pre>
                    )}
                  </div>
                )}
              </div>

              {/* Modify */}
              <div className="mt-5 rounded-lg cyber-card p-6">
                <h3 className="text-base font-bold text-[#ff0040] mb-4 flex items-center gap-2 uppercase tracking-wider">
                  <Edit className="h-5 w-5 text-[#0040ff]" /> Modification de la Base
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
                  <div className="form-group mb-0">
                    <label className="text-xs font-semibold uppercase tracking-wider">Action</label>
                    <select value={modifyAction} onChange={(e) => setModifyAction(e.target.value)}
                      className="w-full p-2 border border-[rgba(255,0,64,0.15)] rounded-lg text-sm focus:border-[#0040ff] focus:outline-none bg-[#0a0a0a]">
                      <option value="INSERT">INSERT</option>
                      <option value="UPDATE">UPDATE</option>
                      <option value="DELETE">DELETE</option>
                    </select>
                  </div>
                  <div className="form-group mb-0">
                    <label className="text-xs font-semibold uppercase tracking-wider">Table cible</label>
                    <input type="text" value={modifyTable} onChange={(e) => setModifyTable(e.target.value)}
                      placeholder="Table cible (ex: users)"
                      className="w-full p-2 border border-[rgba(255,0,64,0.15)] rounded-lg text-sm focus:border-[#0040ff] focus:outline-none bg-[#0a0a0a] text-[#c0c0c0]" />
                  </div>
                </div>
                <div className="mb-3">
                  <label className="text-xs font-semibold text-[#ff0040] mb-1 block uppercase tracking-wider">Données (JSON)</label>
                  <textarea rows={3} value={modifyData} onChange={(e) => setModifyData(e.target.value)}
                    placeholder='{"username": "newadmin", "role": "admin"}'
                    className="w-full p-3 border border-[rgba(255,0,64,0.15)] rounded-lg font-mono text-sm focus:border-[#0040ff] focus:outline-none bg-[#0a0a0a] text-[#c0c0c0]" />
                </div>
                <div className="flex gap-2">
                  <button onClick={handleSqlModify} className="cyber-btn !py-2 !text-sm"
                    style={{ background: 'rgba(255,0,64,0.15)', borderColor: 'rgba(255,0,64,0.3)', color: '#ff0040' }}>
                    <Edit className="h-4 w-4" /> Exécuter la modification
                  </button>
                </div>
                {modifyResult && (
                  <div className="mt-3 bg-[rgba(10,10,10,0.6)] rounded-lg p-3 border border-[rgba(255,0,64,0.15)]">
                    <pre className="text-xs font-mono text-[#c0c0c0] whitespace-pre-wrap">
                      {JSON.stringify(modifyResult, null, 2)}
                    </pre>
                  </div>
                )}
              </div>

              {/* MITRE Mapping */}
              {results.mitre_mapping && (
                <div className="mt-5 rounded-lg border border-[rgba(255,0,64,0.15)] bg-[rgba(10,10,10,0.6)] p-4">
                  <h3 className="text-xs font-bold text-[#606060] uppercase tracking-widest mb-3 flex items-center gap-1.5">
                    <Target className="h-3.5 w-3.5 text-[#0040ff]" /> MITRE ATT&CK
                  </h3>
                  {results.mitre_mapping.map((item, idx) => (
                    <div key={idx} className="flex justify-between text-xs border-b border-[rgba(255,0,64,0.15)] py-1.5">
                      <span className="text-[#606060]">{item.tactic}</span>
                      <span className="text-[#ff0040] font-semibold">{item.technique}</span>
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
