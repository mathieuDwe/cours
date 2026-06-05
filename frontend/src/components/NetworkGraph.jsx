/**
 * NetworkGraph — Visualisation SVG du réseau scanné.
 * Affiche les hôtes découverts sous forme de badges avec leurs ports ouverts.
 * Robuste : accepte les formats "hosts nmap" ET "details flatten" du scan.
 */
import React, { useState } from 'react';

function normalizeHosts(raw) {
  if (!raw || !Array.isArray(raw)) return [];
  // Format nmap : { ip, hostname, status, ports: [{port, state, service}] }
  if (raw.length > 0 && raw[0].ip) return raw;
  // Format details flatten : { target, port, service, ... } → on regroupe par target
  const map = {};
  for (const d of raw) {
    if (!d.target) continue;
    if (!map[d.target]) map[d.target] = { ip: d.target, hostname: d.hostname || '', status: 'up', ports: [] };
    map[d.target].ports.push({ port: d.port, state: 'open', service: d.service || '?' });
  }
  return Object.values(map);
}

function getHostColor(host) {
  const openPorts = (host.ports || []).filter(p => p.state === 'open').length;
  if (openPorts === 0) return '#6c757d';
  if (openPorts <= 3) return '#28a745';
  if (openPorts <= 10) return '#ffc107';
  return '#dc3545';
}

export default function NetworkGraph({ hosts = [], compact = false }) {
  const [selectedHost, setSelectedHost] = useState(null);
  const normHosts = normalizeHosts(hosts);

  if (normHosts.length === 0) {
    return (
      <div className="bg-white rounded-xl shadow-sm border border-[#e9ecef] p-5">
        <h3 className="text-xs font-bold text-[#667eea] mb-2 flex items-center gap-2">
          <svg className="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="12" cy="12" r="3"/><path d="M12 2v4m0 12v4m10-10h-4M6 12H2"/>
          </svg>
          Topologie Réseau
        </h3>
        <p className="text-center py-6 text-[#999] text-xs">Aucun hôte à afficher</p>
      </div>
    );
  }

  const openTotal = normHosts.reduce((a, h) => a + (h.ports || []).filter(p => p.state === 'open').length, 0);
  const maxPorts = Math.max(...normHosts.map(h => (h.ports || []).length), 1);

  return (
    <div className="bg-white rounded-xl shadow-sm border border-[#e9ecef] p-5">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-xs font-bold text-[#667eea] flex items-center gap-2">
          <svg className="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="12" cy="12" r="3"/><path d="M12 2v4m0 12v4m10-10h-4M6 12H2"/>
          </svg>
          Topologie Réseau
        </h3>
        <span className="text-[10px] text-[#999]">
          {normHosts.length} hôte{normHosts.length > 1 ? 's' : ''} · {openTotal} port{openTotal > 1 ? 's' : ''} ouvert{openTotal > 1 ? 's' : ''}
        </span>
      </div>

      {/* Grille d'hôtes */}
      <div className="grid gap-3 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4">
        {normHosts.slice(0, 12).map((host, idx) => {
          const openPorts = (host.ports || []).filter(p => p.state === 'open');
          const color = getHostColor(host);
          const isSelected = selectedHost === host.ip;

          return (
            <div key={host.ip || idx}
              onClick={() => setSelectedHost(isSelected ? null : host.ip)}
              className={`relative group cursor-pointer rounded-xl border transition-all duration-200 p-3 ${
                isSelected
                  ? 'border-[#667eea] bg-[#e7f3ff] shadow-sm'
                  : 'border-[#e9ecef] bg-[#f8f9fa] hover:border-[#667eea]/30 hover:bg-white'
              }`}
            >
              {/* En-tête hôte */}
              <div className="flex items-center gap-2 mb-2">
                <span className={`w-2 h-2 rounded-full shrink-0 ${host.status === 'up' ? 'bg-[#28a745] shadow-[0_0_6px_rgba(40,167,69,0.5)]' : 'bg-[#6c757d]'}`} />
                <span className="text-[11px] font-mono font-bold text-[#333] truncate">{host.ip}</span>
                {host.hostname && host.hostname !== host.ip && (
                  <span className="text-[9px] text-[#999] truncate hidden sm:inline">{host.hostname}</span>
                )}
              </div>

              {/* Ports ouverts en badges */}
              <div className="flex flex-wrap gap-1">
                {openPorts.slice(0, 6).map((p, pi) => (
                  <span key={pi}
                    className="text-[9px] px-1.5 py-0.5 rounded-md bg-[#d4edda] text-[#155724] border border-[#c3e6cb] font-mono"
                    title={`${p.service || '?'} (${p.product || ''} ${p.version || ''})`}
                  >
                    {p.port}/{p.protocol?.toLowerCase() || 'tcp'}
                  </span>
                ))}
                {openPorts.length > 6 && (
                  <span className="text-[9px] px-1.5 py-0.5 rounded-md bg-[#e9ecef] text-[#666] border border-[#dee2e6] font-mono">
                    +{openPorts.length - 6}
                  </span>
                )}
              </div>

              {/* Barre de remplissage proportionnelle */}
              <div className="mt-2 h-1 bg-[#e9ecef] rounded-full overflow-hidden">
                <div className="h-full rounded-full transition-all duration-500" style={{
                  width: `${((host.ports || []).length / maxPorts) * 100}%`,
                  background: `linear-gradient(90deg, ${color}66, ${color})`
                }} />
              </div>

              {/* OS si détecté */}
              {host.os?.name && (
                <div className="mt-1.5 text-[8px] text-[#999] font-mono truncate">{host.os.name}</div>
              )}
            </div>
          );
        })}
      </div>

      {/* Panneau de détails si hôte sélectionné */}
      {selectedHost && (
        <div className="mt-4 p-4 rounded-xl bg-[#e7f3ff] border border-[#667eea]/20 animate-fadeInUp">
          {(() => {
            const host = normHosts.find(h => h.ip === selectedHost);
            if (!host) return null;
            const openPorts = (host.ports || []).filter(p => p.state === 'open');
            return (
              <>
                <div className="flex items-center justify-between mb-3">
                  <h4 className="text-sm font-bold text-[#1e3c72]">
                    Détails — {host.ip}
                    {host.hostname && <span className="text-[#666] font-normal ml-2">({host.hostname})</span>}
                  </h4>
                  <button onClick={() => setSelectedHost(null)} className="text-[10px] text-[#999] hover:text-[#333] transition-colors">
                    ✕ Fermer
                  </button>
                </div>
                {openPorts.length === 0 ? (
                  <p className="text-xs text-[#666]">Aucun port ouvert détecté</p>
                ) : (
                  <div className="grid gap-2 sm:grid-cols-2 md:grid-cols-3">
                    {openPorts.map((p, pi) => (
                      <div key={pi} className="rounded-lg border border-[#dee2e6] bg-white p-2.5 text-[10px]">
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-[#667eea] font-bold">{p.port}/{p.protocol}</span>
                          <span className="text-[#666]">{p.service || '?'}</span>
                        </div>
                        {(p.product || p.version) && (
                          <p className="text-[#333] truncate">{p.product} {p.version}</p>
                        )}
                        {p.extrainfo && <p className="text-[#999] truncate">{p.extrainfo}</p>}
                      </div>
                    ))}
                  </div>
                )}
              </>
            );
          })()}
        </div>
      )}

      {/* Légende */}
      {!compact && normHosts.length > 0 && (
        <div className="flex flex-wrap gap-3 mt-4 pt-3 border-t border-[#e9ecef] text-[9px] text-[#999]">
          <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-[#28a745]" /> 1-3 ports</span>
          <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-[#ffc107]" /> 4-10 ports</span>
          <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-[#dc3545]" /> 10+ ports</span>
          <span className="flex items-center gap-1"><span className="h-2 w-2 rounded-full bg-[#6c757d]" /> Aucun</span>
          <span className="flex items-center gap-1 ml-auto">Cliquez sur un hôte pour plus de détails</span>
        </div>
      )}
    </div>
  );
}
