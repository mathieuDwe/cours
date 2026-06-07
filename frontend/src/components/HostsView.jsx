import React, { useEffect, useState } from 'react';
import { Server, Radio, Globe, Cpu, AlertOctagon, Activity } from 'lucide-react';
import { apiUrl } from '../shared.js';

const osColors = {
  'Linux': { bg: 'rgba(0,255,65,0.05)', text: '#00ff41', dot: '#00ff41' },
  'Windows 10': { bg: 'rgba(0,64,255,0.05)', text: '#0040ff', dot: '#0040ff' },
  'Windows 11': { bg: 'rgba(0,64,255,0.05)', text: '#0040ff', dot: '#0040ff' },
  'Raspbian': { bg: 'rgba(255,0,64,0.05)', text: '#ff0040', dot: '#ff0040' },
  'Tizen': { bg: 'rgba(255,255,0,0.05)', text: '#ffaa00', dot: '#ffaa00' },
};

const portService = (port) => {
  const services = {
    22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP',
    110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 3306: 'MySQL',
    3389: 'RDP', 5432: 'PostgreSQL', 27017: 'MongoDB', 8080: 'HTTP-Proxy',
    8443: 'HTTPS-Alt',
  };
  return services[port] || 'Service';
};

/* ───────────────────────────────────────────────────────────
   Normalise un hôte depuis les différents formats API
   en un objet { ip, hostname, mac, os, ports }
   ─────────────────────────────────────────────────────────── */
function normalizeHost(raw) {
  // raw peut provenir d'un scan nmap (hosts[]) ou d'une IP recon
  const ip = raw.ip || raw.target || '';
  const hostname = raw.hostname || raw.rDNS || '';
  const mac = raw.mac || 'N/A';

  // OS peut être une chaîne ou un objet { name, accuracy }
  let os = 'Inconnu';
  if (typeof raw.os === 'string' && raw.os) {
    os = raw.os;
  } else if (raw.os && typeof raw.os === 'object' && raw.os.name) {
    os = raw.os.name;
  }

  // Ports peut être un tableau de nombres ou d'objets { port, ... }
  const rawPorts = raw.ports || raw.open_ports || [];
  const ports = rawPorts
    .map((p) => (typeof p === 'object' && p !== null ? p.port : p))
    .filter((p) => typeof p === 'number' && p > 0);

  return { ip, hostname, mac, os, ports };
}

/* ───────────────────────────────────────────────────────────
   Loading skeleton
   ─────────────────────────────────────────────────────────── */
function HostsSkeleton() {
  return (
    <div className="space-y-6 animate-fadeInUp">
      <div>
        <h1 className="text-2xl font-bold text-[#ff0040] mb-1 uppercase tracking-wider">
          Hôtes découverts
        </h1>
        <p className="text-sm text-[#606060]">Chargement…</p>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        {[1, 2, 3, 4].map((i) => (
          <div key={i} className="cyber-card overflow-hidden">
            <div className="flex items-center justify-between p-5 border-b border-[rgba(255,0,64,0.15)]">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-lg bg-[rgba(255,0,64,0.1)] border border-[rgba(255,0,64,0.2)]" />
                <div className="space-y-2">
                  <div className="h-4 w-32 rounded bg-[rgba(255,255,255,0.05)]" />
                  <div className="h-3 w-24 rounded bg-[rgba(255,255,255,0.03)]" />
                </div>
              </div>
              <div className="h-2 w-2 rounded-full bg-[rgba(0,255,65,0.3)]" />
            </div>
            <div className="p-5 space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <div className="cyber-card p-3">
                  <div className="h-3 w-16 rounded bg-[rgba(255,255,255,0.05)] mb-2" />
                  <div className="h-3 w-28 rounded bg-[rgba(255,255,255,0.03)]" />
                </div>
                <div className="p-3 rounded-lg bg-[rgba(10,10,10,0.6)]">
                  <div className="h-3 w-12 rounded bg-[rgba(255,255,255,0.05)] mb-2" />
                  <div className="h-3 w-16 rounded bg-[rgba(255,255,255,0.03)]" />
                </div>
              </div>
              <div>
                <div className="h-3 w-28 rounded bg-[rgba(255,255,255,0.05)] mb-2" />
                <div className="flex gap-1.5">
                  {[1, 2, 3].map((j) => (
                    <div key={j} className="h-5 w-16 rounded bg-[rgba(0,255,65,0.1)]" />
                  ))}
                </div>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────
   Error state
   ─────────────────────────────────────────────────────────── */
function HostsError({ error, onRetry }) {
  return (
    <div className="flex items-center justify-center min-h-[60vh]">
      <div className="text-center max-w-md">
        <div className="mx-auto w-16 h-16 border border-[#ff0040] flex items-center justify-center mb-4 rounded-sm bg-[rgba(255,0,64,0.05)]">
          <AlertOctagon className="h-8 w-8 text-[#ff0040]" />
        </div>
        <p className="text-sm font-bold text-[#ff0040] tracking-wider uppercase mb-1">
          API NON DISPONIBLE
        </p>
        <p className="text-xs text-[#606060] mb-2 font-mono">
          {error || 'Le serveur backend est inaccessible'}
        </p>
        <div className="border-t border-[rgba(255,0,64,0.15)] my-4" />
        <p className="text-[10px] text-[#404040] mb-6">
          Impossible de récupérer la liste des hôtes. Vérifiez que le backend est en cours d'exécution.
        </p>
        <button
          onClick={onRetry}
          className="px-4 py-2 text-xs font-bold uppercase tracking-wider border border-[#ff0040] text-[#ff0040] bg-[rgba(255,0,64,0.05)] hover:bg-[rgba(255,0,64,0.15)] transition-colors rounded-sm inline-flex items-center gap-2"
        >
          <Activity className="h-3.5 w-3.5" />
          RÉESSAYER
        </button>
      </div>
    </div>
  );
}

/* ───────────────────────────────────────────────────────────
   Empty state
   ─────────────────────────────────────────────────────────── */
function HostsEmpty() {
  return (
    <div className="flex items-center justify-center min-h-[40vh]">
      <div className="text-center max-w-md">
        <div className="mx-auto w-16 h-16 border border-[rgba(0,64,255,0.3)] flex items-center justify-center mb-4 rounded-sm bg-[rgba(0,64,255,0.05)]">
          <Server className="h-8 w-8 text-[#0040ff]" />
        </div>
        <p className="text-sm font-bold text-[#0040ff] tracking-wider uppercase mb-1">
          Aucun hôte découvert
        </p>
        <p className="text-xs text-[#606060]">
          Lancez un scan réseau pour découvrir des hôtes.
        </p>
      </div>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════
   MAIN HOSTS VIEW COMPONENT
   ═══════════════════════════════════════════════════════════ */
export default function HostsView() {
  const [hosts, setHosts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchHosts = () => {
    let cancelled = false;
    setLoading(true);
    setError(null);

    (async () => {
      try {
        // ─── 1. Fetch scan history list ───
        const scanListResp = await fetch(`${apiUrl}/api/scan/history/list`);
        if (!scanListResp.ok) {
          throw new Error(`HTTP ${scanListResp.status}: ${scanListResp.statusText}`);
        }
        const scanList = await scanListResp.json();

        // ─── 2. Fetch full scan details for completed scans ───
        const completedScans = (Array.isArray(scanList) ? scanList : [])
          .filter((s) => s.status === 'completed' && s.scan_id);

        const fullScanResults = await Promise.all(
          completedScans.map((s) =>
            fetch(`${apiUrl}/api/scan/${s.scan_id}`)
              .then((r) => (r.ok ? r.json() : null))
              .catch(() => null),
          ),
        );

        // ─── 3. Extract hosts from network scans ───
        const scanHosts = [];
        for (const scan of fullScanResults) {
          if (scan && Array.isArray(scan.hosts)) {
            for (const raw of scan.hosts) {
              if (raw.ip) {
                scanHosts.push(normalizeHost(raw));
              }
            }
          }
        }

        // ─── 4. Fetch IP recon history (optional, secondary) ───
        let ipHosts = [];
        try {
          const ipResp = await fetch(`${apiUrl}/api/ip/history/list`);
          if (ipResp.ok) {
            const ipList = await ipResp.json();
            if (Array.isArray(ipList)) {
              ipHosts = ipList
                .filter((entry) => entry.status === 'completed' || entry.status === 'degraded')
                .map((entry) => normalizeHost(entry))
                .filter((h) => h.ip);
            }
          }
        } catch {
          // IP recon API non disponible → ignoré silencieusement
        }

        // ─── 5. Combiner et dédupliquer par IP (les scans réseau prioritaire) ───
        const seenIps = new Set();
        const combined = [];
        for (const h of [...scanHosts, ...ipHosts]) {
          if (!seenIps.has(h.ip)) {
            seenIps.add(h.ip);
            combined.push(h);
          }
        }

        if (!cancelled) {
          setHosts(combined);
          setLoading(false);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || 'Erreur inconnue');
          setLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  };

  useEffect(fetchHosts, []);

  // ─── Loading state ───
  if (loading) {
    return <HostsSkeleton />;
  }

  // ─── Error state ───
  if (error) {
    return (
      <HostsError
        error={error}
        onRetry={() => {
          setLoading(true);
          setError(null);

          (async () => {
            try {
              const scanListResp = await fetch(`${apiUrl}/api/scan/history/list`);
              if (!scanListResp.ok) throw new Error(`HTTP ${scanListResp.status}`);
              const scanList = await scanListResp.json();
              const completedScans = (Array.isArray(scanList) ? scanList : [])
                .filter((s) => s.status === 'completed' && s.scan_id);
              const fullScanResults = await Promise.all(
                completedScans.map((s) =>
                  fetch(`${apiUrl}/api/scan/${s.scan_id}`)
                    .then((r) => (r.ok ? r.json() : null))
                    .catch(() => null),
                ),
              );
              const scanHosts = [];
              for (const scan of fullScanResults) {
                if (scan && Array.isArray(scan.hosts)) {
                  for (const raw of scan.hosts) {
                    if (raw.ip) scanHosts.push(normalizeHost(raw));
                  }
                }
              }
              let ipHosts = [];
              try {
                const ipResp = await fetch(`${apiUrl}/api/ip/history/list`);
                if (ipResp.ok) {
                  const ipList = await ipResp.json();
                  if (Array.isArray(ipList)) {
                    ipHosts = ipList
                      .filter((entry) => entry.status === 'completed' || entry.status === 'degraded')
                      .map((entry) => normalizeHost(entry))
                      .filter((h) => h.ip);
                  }
                }
              } catch {}
              const seenIps = new Set();
              const combined = [];
              for (const h of [...scanHosts, ...ipHosts]) {
                if (!seenIps.has(h.ip)) {
                  seenIps.add(h.ip);
                  combined.push(h);
                }
              }
              setHosts(combined);
              setLoading(false);
            } catch (e) {
              setError(e.message || 'Erreur inconnue');
              setLoading(false);
            }
          })();
        }}
      />
    );
  }

  // ─── Empty state ───
  if (hosts.length === 0) {
    return (
      <div className="space-y-6 animate-fadeInUp">
        <div>
          <h1 className="text-2xl font-bold text-[#ff0040] mb-1 uppercase tracking-wider">
            Hôtes découverts
          </h1>
          <p className="text-sm text-[#606060]">0 hôte(s) sur le réseau</p>
        </div>
        <HostsEmpty />
      </div>
    );
  }

  // ─── Render hosts ───
  return (
    <div className="space-y-6 animate-fadeInUp">
      <div>
        <h1 className="text-2xl font-bold text-[#ff0040] mb-1 uppercase tracking-wider">
          Hôtes découverts
        </h1>
        <p className="text-sm text-[#606060]">{hosts.length} hôte(s) sur le réseau</p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        {hosts.map((host) => {
          const osStyle = osColors[host.os] || { bg: 'rgba(10,10,10,0.6)', text: '#606060', dot: '#606060' };
          return (
            <div key={host.ip} className="cyber-card overflow-hidden">
              <div className="flex items-center justify-between p-5 border-b border-[rgba(255,0,64,0.15)]">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-[rgba(255,0,64,0.1)] border border-[rgba(255,0,64,0.2)] flex items-center justify-center">
                    <Server className="h-5 w-5 text-[#ff0040]" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-[#ff0040]">{host.hostname || host.ip}</h3>
                    <p className="text-xs font-mono text-[#0040ff] font-semibold">{host.ip}</p>
                  </div>
                </div>
                <span className="relative flex h-2 w-2">
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-[#00ff41]" title="En ligne" />
                </span>
              </div>

              <div className="p-5 space-y-4">
                <div className="grid grid-cols-2 gap-3">
                  <div className="cyber-card p-3">
                    <span className="text-[10px] font-bold text-[#606060] uppercase tracking-wider flex items-center gap-1.5">
                      <Radio className="h-3 w-3 text-[#0040ff]" /> MAC
                    </span>
                    <p className="text-xs font-mono text-[#c0c0c0] font-semibold mt-1 break-all">{host.mac}</p>
                  </div>
                  <div
                    className="p-3 border rounded-lg"
                    style={{ background: osStyle.bg, borderColor: osStyle.dot + '40' }}
                  >
                    <span
                      className="text-[10px] font-bold uppercase tracking-wider flex items-center gap-1.5"
                      style={{ color: osStyle.text }}
                    >
                      <Cpu className="h-3 w-3" /> OS
                    </span>
                    <p className="text-xs font-bold mt-1 flex items-center gap-1.5" style={{ color: osStyle.text }}>
                      <span className="w-1.5 h-1.5 rounded-full" style={{ background: osStyle.dot }} />
                      {host.os}
                    </p>
                  </div>
                </div>

                <div>
                  <span className="text-[10px] font-bold text-[#606060] uppercase tracking-wider flex items-center gap-1.5 mb-2">
                    <Globe className="h-3 w-3 text-[#0040ff]" /> Ports ouverts ({host.ports.length})
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {host.ports.map((port) => (
                      <span key={port} className="cyber-badge-green inline-flex items-center gap-1 text-[10px] font-mono">
                        <span className="w-1 h-1 rounded-full bg-[#00ff41]" />
                        {port}/{portService(port)}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
