/**
 * NetworkGraph -- Visualisation SVG du reseau scanné.
 * Affiche les hotes decouverts sous forme de badges avec leurs ports ouverts.
 * Robuste : accepte les formats "hosts nmap" ET "details flatten" du scan.
 */
import React, { useState } from 'react';

function normalizeHosts(raw) {
  if (!raw || !Array.isArray(raw)) return [];
  if (raw.length > 0 && raw[0].ip) return raw;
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
  if (openPorts === 0) return '#606060';
  if (openPorts <= 3) return '#00ff41';
  if (openPorts <= 10) return '#ffaa00';
  return '#ff0040';
}

export default function NetworkGraph({ hosts = [], compact = false }) {
  const [selectedHost, setSelectedHost] = useState(null);
  const normHosts = normalizeHosts(hosts);

  if (normHosts.length === 0) {
    return (
      <div className="cyber-card p-2">
        <h3 className="text-[10px] font-bold text-[#0040ff] mb-1 flex items-center gap-1.5 uppercase tracking-wider">
          <svg className="h-2.5 w-2.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="12" cy="12" r="3"/><path d="M12 2v4m0 12v4m10-10h-4M6 12H2"/>
          </svg>
          Topologie Reseau
        </h3>
        <p className="text-center py-3 text-[#606060] text-[9px]">Aucun hote a afficher</p>
      </div>
    );
  }

  const openTotal = normHosts.reduce((a, h) => a + (h.ports || []).filter(p => p.state === 'open').length, 0);
  const maxPorts = Math.max(...normHosts.map(h => (h.ports || []).length), 1);

  return (
    <div className="cyber-card p-2">
      <div className="flex items-center justify-between mb-2">
        <h3 className="text-[10px] font-bold text-[#0040ff] flex items-center gap-1.5 uppercase tracking-wider">
          <svg className="h-2.5 w-2.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <circle cx="12" cy="12" r="3"/><path d="M12 2v4m0 12v4m10-10h-4M6 12H2"/>
          </svg>
          Topologie Reseau
        </h3>
        <span className="text-[9px] text-[#606060]">
          {normHosts.length} hote{normHosts.length > 1 ? 's' : ''} - {openTotal} port{openTotal > 1 ? 's' : ''} ouvert{openTotal > 1 ? 's' : ''}
        </span>
      </div>

      <div className="grid gap-1.5 grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6">
        {normHosts.slice(0, 12).map((host, idx) => {
          const openPorts = (host.ports || []).filter(p => p.state === 'open');
          const color = getHostColor(host);
          const isSelected = selectedHost === host.ip;

          return (
            <div key={host.ip || idx}
              onClick={() => setSelectedHost(isSelected ? null : host.ip)}
              className={`relative group cursor-pointer cyber-card p-1.5 ${
                isSelected ? 'border-[#0040ff] shadow-[0_0_10px_rgba(0,64,255,0.15)]' : ''
              }`}
            >
              <div className="flex items-center gap-1 mb-1">
                <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${host.status === 'up' ? 'bg-[#00ff41] shadow-[0_0_4px_rgba(0,255,65,0.4)]' : 'bg-[#606060]'}`} />
                <span className="text-[9px] font-mono font-bold text-[#c0c0c0] truncate">{host.ip}</span>
                {host.hostname && host.hostname !== host.ip && (
                  <span className="text-[7px] text-[#606060] truncate hidden sm:inline">{host.hostname}</span>
                )}
              </div>

              <div className="flex flex-wrap gap-0.5">
                {openPorts.slice(0, 6).map((p, pi) => (
                  <span key={pi}
                    className="cyber-badge-green text-[7px] font-mono px-1 py-0"
                    title={`${p.service || '?'} (${p.product || ''} ${p.version || ''})`}
                  >
                    {p.port}/{p.protocol?.toLowerCase() || 'tcp'}
                  </span>
                ))}
                {openPorts.length > 6 && (
                  <span className="cyber-badge text-[7px] font-mono px-1 py-0">+{openPorts.length - 6}</span>
                )}
              </div>

              <div className="mt-1 h-0.5 bg-[rgba(255,255,255,0.05)] rounded-full overflow-hidden">
                <div className="h-full rounded-full transition-all duration-500" style={{
                  width: `${((host.ports || []).length / maxPorts) * 100}%`,
                  background: `linear-gradient(90deg, ${color}66, ${color})`
                }} />
              </div>

              {host.os?.name && (
                <div className="mt-0.5 text-[7px] text-[#606060] font-mono truncate">{host.os.name}</div>
              )}
            </div>
          );
        })}
      </div>

      {selectedHost && (
        <div className="mt-2 p-2 cyber-card border-[#0040ff]">
          {(() => {
            const host = normHosts.find(h => h.ip === selectedHost);
            if (!host) return null;
            const openPorts = (host.ports || []).filter(p => p.state === 'open');
            return (
              <>
                <div className="flex items-center justify-between mb-1.5">
                  <h4 className="text-[11px] font-bold text-[#ff0040] uppercase tracking-wider">
                    Details - {host.ip}
                    {host.hostname && <span className="text-[#606060] font-normal ml-1.5">({host.hostname})</span>}
                  </h4>
                  <button onClick={() => setSelectedHost(null)} className="text-[9px] text-[#606060] hover:text-[#ff0040] transition-colors">
                    X Fermer
                  </button>
                </div>
                {openPorts.length === 0 ? (
                  <p className="text-[10px] text-[#c0c0c0]">Aucun port ouvert detecte</p>
                ) : (
                  <div className="grid gap-1.5 grid-cols-2 sm:grid-cols-3">
                    {openPorts.map((p, pi) => (
                      <div key={pi} className="cyber-card p-1.5 text-[9px]">
                        <div className="flex items-center justify-between mb-0.5">
                          <span className="text-[#0040ff] font-bold">{p.port}/{p.protocol}</span>
                          <span className="text-[#606060]">{p.service || '?'}</span>
                        </div>
                        {(p.product || p.version) && (
                          <p className="text-[#c0c0c0] truncate text-[8px]">{p.product} {p.version}</p>
                        )}
                        {p.extrainfo && <p className="text-[#606060] truncate text-[8px]">{p.extrainfo}</p>}
                      </div>
                    ))}
                  </div>
                )}
              </>
            );
          })()}
        </div>
      )}

      {!compact && normHosts.length > 0 && (
        <div className="flex flex-wrap gap-1.5 mt-2 pt-1.5 border-t border-[rgba(255,255,255,0.05)] text-[8px] text-[#606060]">
          <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-[#00ff41]" /> 1-3 ports</span>
          <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-[#ffaa00]" /> 4-10 ports</span>
          <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-[#ff0040]" /> 10+ ports</span>
          <span className="flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-[#606060]" /> Aucun</span>
          <span className="flex items-center gap-1 ml-auto">Cliquez pour details</span>
        </div>
      )}
    </div>
  );
}
