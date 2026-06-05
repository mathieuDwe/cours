import React from 'react';
import { FileText, Download, CalendarDays, CheckCircle2, AlertTriangle, Clock, Eye, ArrowRight } from 'lucide-react';

const reports = [
  { id: 1, name: 'Campagne complète - Réseau local', date: '2026-06-05 14:30', status: 'completed', type: 'full', target: '192.168.1.0/24', findings: 12 },
  { id: 2, name: 'Scan réseau DMZ', date: '2026-06-04 09:15', status: 'completed', type: 'scan', target: '10.0.0.0/24', findings: 8 },
  { id: 3, name: 'SQL Injection - App web', date: '2026-06-03 16:45', status: 'completed', type: 'sqlmap', target: 'http://app-web.example.com', findings: 3 },
  { id: 4, name: 'Bruteforce SSH - Serveur DMZ', date: '2026-06-02 11:20', status: 'completed', type: 'bruteforce', target: '10.0.0.50', findings: 1 },
  { id: 5, name: 'Metasploit - Exploit Struts2', date: '2026-06-01 08:00', status: 'completed', type: 'msf', target: '192.168.1.50', findings: 5 },
  { id: 6, name: 'Scan Wi-Fi bureau', date: '2026-05-30 13:10', status: 'failed', type: 'wifi', target: 'Interface wlan0', findings: 0 },
  { id: 7, name: 'Campagne automatisée - Mensuelle', date: '2026-05-28 07:00', status: 'running', type: 'full', target: '192.168.1.0/24, 10.0.0.0/24', findings: 0 },
];

const statusStyles = {
  completed: { bg: '#d4edda', text: '#155724', icon: CheckCircle2, label: 'Terminé' },
  failed: { bg: '#f8d7da', text: '#721c24', icon: AlertTriangle, label: 'Échec' },
  running: { bg: '#d1ecf1', text: '#0c5460', icon: Clock, label: 'En cours' },
  pending: { bg: '#fff3cd', text: '#856404', icon: Clock, label: 'En attente' },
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
  full: '#667eea',
  scan: '#4facfe',
  sqlmap: '#a855f7',
  bruteforce: '#f5576c',
  msf: '#f97316',
  wifi: '#11998e',
};

export default function ReportsView() {
  return (
    <div className="space-y-6 animate-fadeInUp">
      <div>
        <h1 className="text-2xl font-bold text-white mb-1">Rapports de Campagnes</h1>
        <p className="text-sm text-white/60">{reports.length} rapport(s) généré(s)</p>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { label: 'Total', value: reports.length, color: '#667eea' },
          { label: 'Terminés', value: reports.filter(r => r.status === 'completed').length, color: '#28a745' },
          { label: 'Échecs', value: reports.filter(r => r.status === 'failed').length, color: '#dc3545' },
          { label: 'En cours', value: reports.filter(r => r.status === 'running').length, color: '#17a2b8' },
        ].map((k, i) => (
          <div key={i} className="bg-white rounded-xl p-4 shadow-sm card-hover">
            <div className="stat-info text-center">
              <h3 style={{ color: k.color }}>{k.value}</h3>
              <p>{k.label}</p>
            </div>
          </div>
        ))}
      </div>

      {/* Reports List */}
      <div className="bg-white rounded-xl shadow-sm overflow-hidden border border-[#e9ecef]">
        <div className="px-6 py-4 border-b border-[#e9ecef] bg-[#f8f9fa]">
          <div className="flex items-center gap-2">
            <FileText className="h-4 w-4 text-[#667eea]" />
            <h3 className="text-sm font-bold text-[#1e3c72] uppercase tracking-wider">Historique des rapports</h3>
          </div>
        </div>
        <div className="divide-y divide-[#e9ecef]">
          {reports.map((report) => {
            const status = statusStyles[report.status] || statusStyles.pending;
            const StatusIcon = status.icon;
            const typeColor = typeColors[report.type] || '#666';

            return (
              <div key={report.id} className="flex items-center gap-4 px-6 py-4 hover:bg-[#f8f9fa] transition-all duration-200">
                {/* Type indicator */}
                <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" style={{ background: typeColor + '20' }}>
                  <FileText className="h-5 w-5" style={{ color: typeColor }} />
                </div>

                {/* Info */}
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <h4 className="text-sm font-bold text-[#1e3c72] truncate">{report.name}</h4>
                    <span className="text-[10px] font-bold px-1.5 py-0.5 rounded-full" style={{ background: typeColor + '20', color: typeColor }}>
                      {typeLabels[report.type] || report.type}
                    </span>
                  </div>
                  <div className="flex items-center gap-3 mt-1">
                    <span className="text-[11px] text-[#666] flex items-center gap-1">
                      <CalendarDays className="h-3 w-3" /> {report.date}
                    </span>
                    <span className="text-[11px] text-[#666]">Cible: {report.target}</span>
                    {report.findings > 0 && (
                      <span className="text-[11px] font-bold text-[#dc3545]">{report.findings} trouvaille{report.findings > 1 ? 's' : ''}</span>
                    )}
                  </div>
                </div>

                {/* Status */}
                <span className={`inline-flex items-center gap-1 text-[10px] font-bold px-2.5 py-1 rounded-full shrink-0`}
                  style={{ background: status.bg, color: status.text }}>
                  <StatusIcon className="h-3 w-3" /> {status.label}
                </span>

                {/* Actions */}
                <div className="flex gap-1.5 shrink-0">
                  <button className="p-2 rounded-lg bg-[#e7f3ff] text-[#667eea] hover:bg-[#d4e4ff] transition-colors" title="Voir le rapport">
                    <Eye className="h-3.5 w-3.5" />
                  </button>
                  <button className="p-2 rounded-lg bg-[#d4edda] text-[#155724] hover:bg-[#c3e6cb] transition-colors" title="Télécharger">
                    <Download className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Empty state if no reports */}
      {reports.length === 0 && (
        <div className="flex items-center justify-center min-h-[30vh]">
          <div className="text-center max-w-md bg-white rounded-xl shadow-sm p-8">
            <div className="mx-auto w-16 h-16 rounded-xl bg-[#e7f3ff] flex items-center justify-center mb-4">
              <FileText className="h-8 w-8 text-[#667eea]" />
            </div>
            <p className="text-sm font-semibold text-[#1e3c72] mb-1">Aucun rapport pour le moment</p>
            <p className="text-xs text-[#666] mb-4">Lancez une campagne pour générer des rapports</p>
          </div>
        </div>
      )}
    </div>
  );
}
