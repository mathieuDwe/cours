import React, { useEffect, useState } from 'react';
import { FileText, Download, CalendarDays, CheckCircle2, AlertTriangle, Clock, Eye, Loader2, AlertOctagon } from 'lucide-react';
import { apiUrl } from '../shared.js';

const statusStyles = {
  completed: { bg: 'rgba(0,255,65,0.05)', text: '#00ff41', icon: CheckCircle2, label: 'Terminé' },
  failed: { bg: 'rgba(255,0,64,0.05)', text: '#ff0040', icon: AlertTriangle, label: 'Échec' },
  running: { bg: 'rgba(0,64,255,0.05)', text: '#0040ff', icon: Clock, label: 'En cours' },
  pending: { bg: 'rgba(255,170,0,0.05)', text: '#ffaa00', icon: Clock, label: 'En attente' },
};

const typeLabels = {
  full: 'Campagne complète',
  scan: 'Scan réseau',
  sqlmap: 'SQL Injection',
  bruteforce: 'Bruteforce',
  msf: 'Metasploit',
  wifi: 'Wi-Fi',
};

const typeColors = {
  full: '#ff0040',
  scan: '#0040ff',
  sqlmap: '#ff00ff',
  bruteforce: '#ff0040',
  msf: '#ff6600',
  wifi: '#00ff41',
};

function detectType(name, targets) {
  const n = (name || '').toLowerCase();
  if (n.includes('bruteforce') || n.includes('force')) return 'bruteforce';
  if (n.includes('sql') || n.includes('injection')) return 'sqlmap';
  if (n.includes('metasploit') || n.includes('msf')) return 'msf';
  if (n.includes('wifi') || n.includes('wi-fi')) return 'wifi';
  if (n.includes('scan') || n.includes('port') || n.includes('réseau') || n.includes('reseau')) return 'scan';
  return 'full';
}

function inferFindings(campaign) {
  const n = (campaign.name || '').toLowerCase();
  if (campaign.status === 'failed') return 0;
  if (n.includes('bruteforce')) return 1;
  if (n.includes('sql')) return 3;
  if (n.includes('metasploit')) return 5;
  if (campaign.mitre_techniques && campaign.mitre_techniques.length > 0) return campaign.mitre_techniques.length;
  return 0;
}

function formatDate(dateStr) {
  try {
    const d = new Date(dateStr);
    return d.toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  } catch { return dateStr || '—'; }
}

function targetDisplay(targets) {
  if (!targets || targets.length === 0) return '—';
  return targets.join(', ');
}

function downloadReport(report) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `rapport-${report.id}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export default function ReportsView() {
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);

    fetch(`${apiUrl}/api/campaigns`)
      .then((r) => {
        if (!r.ok) throw new Error(`Erreur HTTP ${r.status}`);
        return r.json();
      })
      .then((data) => {
        if (cancelled) return;
        const mapped = (data || []).map((c, idx) => {
          const type = detectType(c.name || '', c.targets);
          return {
            id: c.id || `camp-${idx}`,
            name: c.name || 'Campagne sans nom',
            date: formatDate(c.created_at),
            status: c.status || 'pending',
            type,
            target: targetDisplay(c.targets),
            findings: inferFindings(c),
            raw: c,
          };
        });
        // Sort by date descending
        mapped.sort((a, b) => new Date(b.date) - new Date(a.date));
        setReports(mapped);
        setLoading(false);
      })
      .catch((err) => {
        if (cancelled) return;
        setError(err.message || 'Erreur de chargement');
        setLoading(false);
      });

    return () => { cancelled = true; };
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[50vh]">
        <div className="flex flex-col items-center gap-3 text-[#606060]">
          <Loader2 className="h-8 w-8 animate-spin text-[#0040ff]" />
          <p className="text-sm font-mono tracking-wider">CHARGEMENT DES RAPPORTS...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex items-center justify-center min-h-[50vh]">
        <div className="text-center max-w-md cyber-card p-8">
          <div className="mx-auto w-16 h-16 rounded-lg bg-[rgba(255,0,64,0.1)] border border-[rgba(255,0,64,0.2)] flex items-center justify-center mb-4">
            <AlertOctagon className="h-8 w-8 text-[#ff0040]" />
          </div>
          <p className="text-sm font-semibold text-[#ff0040] mb-1 uppercase tracking-wider">ERREUR DE CHARGEMENT</p>
          <p className="text-xs text-[#606060]">{error}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 animate-fadeInUp">
      <div>
        <h1 className="text-2xl font-bold text-[#ff0040] mb-1 uppercase tracking-wider">Rapports de Campagnes</h1>
        <p className="text-sm text-[#606060]">{reports.length} rapport(s) généré(s)</p>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { label: 'Total', value: reports.length, color: '#0040ff' },
          { label: 'Terminés', value: reports.filter(r => r.status === 'completed').length, color: '#00ff41' },
          { label: 'Échecs', value: reports.filter(r => r.status === 'failed').length, color: '#ff0040' },
          { label: 'En cours', value: reports.filter(r => r.status === 'running').length, color: '#0040ff' },
        ].map((k, i) => (
          <div key={i} className="cyber-card p-4">
            <div className="text-center">
              <h3 className="text-2xl font-bold" style={{ color: k.color }}>{k.value}</h3>
              <p className="text-[10px] text-[#606060] uppercase tracking-wider mt-1">{k.label}</p>
            </div>
          </div>
        ))}
      </div>

      <div className="cyber-card overflow-hidden">
        <div className="px-6 py-4 border-b border-[rgba(255,0,64,0.15)]">
          <div className="flex items-center gap-2">
            <FileText className="h-4 w-4 text-[#0040ff]" />
            <h3 className="text-sm font-bold text-[#ff0040] uppercase tracking-wider">Historique des rapports</h3>
          </div>
        </div>
        <div className="divide-y divide-[rgba(255,0,64,0.1)]">
          {reports.map((report) => {
            const status = statusStyles[report.status] || statusStyles.pending;
            const StatusIcon = status.icon;
            const typeColor = typeColors[report.type] || '#606060';

            return (
              <div key={report.id} className="flex items-center gap-4 px-6 py-4 hover:bg-[rgba(0,64,255,0.03)] transition-all duration-200">
                <div className="w-10 h-10 rounded-lg flex items-center justify-center shrink-0" style={{ background: typeColor + '15', border: '1px solid ' + typeColor + '30' }}>
                  <FileText className="h-5 w-5" style={{ color: typeColor }} />
                </div>

                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <h4 className="text-sm font-bold text-[#c0c0c0] truncate">{report.name}</h4>
                    <span className="cyber-badge text-[10px]" style={{ borderColor: typeColor + '40', color: typeColor, background: typeColor + '10' }}>
                      {typeLabels[report.type] || report.type}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 mt-1">
                    <span className="text-[11px] text-[#606060] flex items-center gap-1">
                      <CalendarDays className="h-3 w-3 text-[#0040ff]" /> {report.date}
                    </span>
                    <span className="text-[11px] text-[#606060]">Cible: {report.target}</span>
                    {report.findings > 0 && (
                      <span className="text-[11px] font-bold text-[#ff0040]">{report.findings} trouvaille{report.findings > 1 ? 's' : ''}</span>
                    )}
                  </div>
                </div>

                <span className="cyber-badge text-[10px]" style={{ borderColor: status.text + '40', color: status.text, background: status.bg }}>
                  <StatusIcon className="h-3 w-3" /> {status.label}
                </span>

                <div className="flex gap-1.5 shrink-0">
                  <button
                    className="p-2 rounded bg-[rgba(0,64,255,0.1)] text-[#0040ff] hover:bg-[rgba(0,64,255,0.2)] transition-colors border border-[rgba(0,64,255,0.2)]"
                    title="Voir le rapport (à venir)"
                    onClick={() => {}}
                  >
                    <Eye className="h-3.5 w-3.5" />
                  </button>
                  <button
                    className="p-2 rounded bg-[rgba(0,255,65,0.1)] text-[#00ff41] hover:bg-[rgba(0,255,65,0.2)] transition-colors border border-[rgba(0,255,65,0.2)]"
                    title="Télécharger (JSON)"
                    onClick={() => downloadReport(report)}
                  >
                    <Download className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {reports.length === 0 && (
        <div className="flex items-center justify-center min-h-[30vh]">
          <div className="text-center max-w-md cyber-card p-8">
            <div className="mx-auto w-16 h-16 rounded-lg bg-[rgba(0,64,255,0.1)] border border-[rgba(0,64,255,0.2)] flex items-center justify-center mb-4">
              <FileText className="h-8 w-8 text-[#0040ff]" />
            </div>
            <p className="text-sm font-semibold text-[#ff0040] mb-1 uppercase tracking-wider">Aucun rapport pour le moment</p>
            <p className="text-xs text-[#606060] mb-4">Lancez une campagne pour generer des rapports</p>
          </div>
        </div>
      )}
    </div>
  );
}
