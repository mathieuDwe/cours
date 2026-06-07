/**
 * VulnChart -- Diagramme des vulnérabilités par criticité avec tooltips et animations.
 * SVG pur, 0 dépendance.
 */
import React, { useState, useEffect } from 'react';

const SEVERITY_ORDER = ['Critique', 'Élevée', 'Moyenne', 'Faible', 'Inconnu'];
const SEVERITY_COLORS = {
  'Critique': { bar: '#ff0040', text: '#ff0040', bg: 'rgba(255,0,64,0.05)' },
  'Élevée': { bar: '#ff6600', text: '#ff6600', bg: 'rgba(255,102,0,0.05)' },
  'Moyenne': { bar: '#ffaa00', text: '#ffaa00', bg: 'rgba(255,170,0,0.05)' },
  'Faible': { bar: '#00ff41', text: '#00ff41', bg: 'rgba(0,255,65,0.05)' },
  'Inconnu': { bar: '#606060', text: '#606060', bg: 'rgba(96,96,96,0.05)' },
};

export default function VulnChart({ cves = [], compact = false }) {
  const [anim, setAnim] = useState(false);
  const [tooltip, setTooltip] = useState(null);

  useEffect(() => {
    const t = setTimeout(() => setAnim(true), 200);
    return () => clearTimeout(t);
  }, []);

  const vulns = (cves || []).map(c => ({
    id: c.id || c.cve_id || '?',
    severity: c.severity || 'Inconnu',
    score: c.score || c.cvss || 0,
    description: c.description || '',
    product: c.product || c.service || '',
  }));

  if (vulns.length === 0) {
    return (
      <div className="cyber-card p-5">
        <h3 className="text-xs font-bold text-[#0040ff] mb-2 flex items-center gap-2 uppercase tracking-wider">
          <svg className="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M12 20V10M18 20V4M6 20v-4"/>
          </svg>
          Vulnerabilites
        </h3>
        <p className="text-center py-6 text-[#606060] text-xs">Aucune vulnerabilite identifiee</p>
      </div>
    );
  }

  const counts = {};
  for (const sev of SEVERITY_ORDER) counts[sev] = 0;
  for (const v of vulns) counts[v.severity] = (counts[v.severity] || 0) + 1;

  const maxCount = Math.max(...Object.values(counts), 1);
  const barHeight = compact ? 60 : 100;

  return (
    <div className="cyber-card p-5">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-xs font-bold text-[#0040ff] flex items-center gap-2 uppercase tracking-wider">
          <svg className="h-3.5 w-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M12 20V10M18 20V4M6 20v-4"/>
          </svg>
          Vulnerabilites par Criticite
        </h3>
        <span className="text-[10px] text-[#606060]">{vulns.length} total</span>
      </div>

      <div className="flex items-end justify-center gap-2 sm:gap-4" style={{ height: barHeight + 30 }}>
        {SEVERITY_ORDER.map((sev) => {
          const count = counts[sev] || 0;
          if (count === 0 && compact) return null;
          const pct = count / maxCount;
          const h = Math.max(count > 0 ? 16 : 0, pct * barHeight);
          const color = SEVERITY_COLORS[sev] || SEVERITY_COLORS['Inconnu'];

          return (
            <div key={sev} className="flex flex-col items-center gap-1.5 relative group"
              onMouseEnter={() => setTooltip(sev)}
              onMouseLeave={() => setTooltip(null)}
            >
              <span className="text-[10px] font-bold transition-all duration-200"
                style={{ color: count > 0 ? color.text : '#606060' }}>
                {count}
              </span>

              <svg width="32" height={barHeight} className="rounded overflow-hidden cursor-pointer">
                <rect
                  x="0" y={anim ? barHeight - h : barHeight}
                  width="32" height={anim ? h : 0}
                  fill={color.bar} rx="4" ry="4" opacity="0.85"
                  style={{ transition: 'all 0.8s cubic-bezier(0.34, 1.56, 0.64, 1)' }}
                />
                {count > 0 && (
                  <rect
                    x="0" y={anim ? barHeight - h : barHeight}
                    width="32" height={Math.min(4, h)}
                    fill={color.bar} rx="2"
                    opacity="0.5"
                    style={{ transition: 'all 0.8s cubic-bezier(0.34, 1.56, 0.64, 1)' }}
                  />
                )}
              </svg>

              <span className={`text-[8px] sm:text-[9px] transition-colors duration-200 ${count > 0 ? 'text-[#c0c0c0]' : 'text-[#606060]'}`}>
                {sev}
              </span>

              {tooltip === sev && count > 0 && (
                <div className="absolute -top-1 left-1/2 -translate-x-1/2 -translate-y-full z-10 bg-[#0a0a0a] border border-[rgba(0,64,255,0.3)] rounded px-3 py-2 shadow-xl min-w-[120px] pointer-events-none">
                  <p className="text-[10px] font-bold text-[#ff0040]">{sev} - {count} vuln{count > 1 ? 's' : ''}</p>
                  {vulns.filter(v => v.severity === sev).slice(0, 3).map((v, i) => (
                    <p key={i} className="text-[8px] text-[#606060] mt-0.5 truncate">{v.id}</p>
                  ))}
                  {count > 3 && <p className="text-[8px] text-[#606060] mt-0.5">+{count - 3} autres</p>}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {!compact && vulns.length > 0 && (
        <div className="mt-4 pt-3 cyber-divider space-y-1 max-h-[120px] overflow-y-auto">
          <span className="text-[9px] text-[#606060] font-semibold uppercase tracking-wider">Detail des vulnerabilites :</span>
          {vulns.slice(0, 8).map((v, idx) => {
            const color = SEVERITY_COLORS[v.severity]?.bar || '#606060';
            return (
              <div key={idx} className="flex items-center gap-2 text-[9px] py-0.5">
                <span className="w-3 text-[#606060] text-right">{idx + 1}.</span>
                <span style={{ color }} className="font-semibold shrink-0">{v.id}</span>
                <span className="text-[#606060] shrink-0 w-10 text-right">CVSS {v.score || '-'}</span>
                <span className="text-[#c0c0c0] truncate">{v.description?.substring(0, 70)}</span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
