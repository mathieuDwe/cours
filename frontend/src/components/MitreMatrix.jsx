import React, { useState } from 'react';
import { Target, ChevronDown, ChevronRight, AlertTriangle, Info, ExternalLink } from 'lucide-react';

const mitreData = [
  { tactic: 'Reconnaissance', techniques: [
    { id: 'T1046', name: 'Network Service Scanning', count: 6, campaigns: ['Scan réseau 192.168.1.0/24'] },
    { id: 'T1595', name: 'Active Scanning', count: 4, campaigns: ['Scan réseau 192.168.1.0/24'] },
    { id: 'T1592', name: 'Gather Victim Host Information', count: 2, campaigns: ['Scan réseau 192.168.1.0/24'] },
  ]},
  { tactic: 'Resource Development', techniques: [
    { id: 'T1583.001', name: 'Domains', count: 1, campaigns: ['Reconnaissance IP 8.8.8.8'] },
  ]},
  { tactic: 'Initial Access', techniques: [
    { id: 'T1190', name: 'Exploit Public-Facing Application', count: 3, campaigns: ['SQL Injection - app-web'] },
    { id: 'T1133', name: 'External Remote Services', count: 1, campaigns: ['Audit SSH - serveur DMZ'] },
  ]},
  { tactic: 'Execution', techniques: [
    { id: 'T1059', name: 'Command and Scripting Interpreter', count: 2, campaigns: ['Metasploit - serveur DMZ'] },
    { id: 'T1203', name: 'Exploitation for Client Execution', count: 1, campaigns: ['Metasploit - serveur DMZ'] },
  ]},
  { tactic: 'Persistence', techniques: [
    { id: 'T1098', name: 'Account Manipulation', count: 1, campaigns: ['Metasploit post-exploitation'] },
  ]},
  { tactic: 'Privilege Escalation', techniques: [
    { id: 'T1068', name: 'Exploitation for Privilege Escalation', count: 1, campaigns: ['Metasploit - serveur DMZ'] },
  ]},
  { tactic: 'Defense Evasion', techniques: [
    { id: 'T1070', name: 'Indicator Removal', count: 1, campaigns: ['Metasploit post-exploitation'] },
    { id: 'T1027', name: 'Obfuscated Files or Information', count: 1, campaigns: ['SQL Injection - app-web'] },
  ]},
  { tactic: 'Credential Access', techniques: [
    { id: 'T1110.001', name: 'Password Guessing', count: 2, campaigns: ['Audit SSH - serveur DMZ'] },
    { id: 'T1056.001', name: 'Input Capture', count: 1, campaigns: ['SQL Injection - app-web'] },
    { id: 'T1555', name: 'Credentials from Password Stores', count: 1, campaigns: ['Metasploit post-exploitation'] },
  ]},
  { tactic: 'Discovery', techniques: [
    { id: 'T1046', name: 'Network Service Discovery', count: 3, campaigns: ['Scan réseau 192.168.1.0/24'] },
    { id: 'T1082', name: 'System Information Discovery', count: 2, campaigns: ['Metasploit - serveur DMZ'] },
    { id: 'T1040', name: 'Network Sniffing', count: 1, campaigns: ['Scan Wi-Fi local'] },
  ]},
  { tactic: 'Lateral Movement', techniques: [
    { id: 'T1021.004', name: 'SSH', count: 2, campaigns: ['Audit SSH - serveur DMZ'] },
    { id: 'T1021.001', name: 'Remote Desktop Protocol', count: 1, campaigns: ['Audit RDP - workstations'] },
  ]},
  { tactic: 'Collection', techniques: [
    { id: 'T1005', name: 'Data from Local System', count: 1, campaigns: ['Metasploit post-exploitation'] },
    { id: 'T1213', name: 'Data from Information Repositories', count: 1, campaigns: ['SQL Injection - app-web'] },
  ]},
];

const tacticColors = {
  'Reconnaissance': { bg: '#e3f2fd', text: '#0d47a1', border: '#90caf9' },
  'Resource Development': { bg: '#f3e5f5', text: '#6a1b9a', border: '#ce93d8' },
  'Initial Access': { bg: '#d4edda', text: '#155724', border: '#a3d9b1' },
  'Execution': { bg: '#e7f3ff', text: '#004085', border: '#7abaff' },
  'Persistence': { bg: '#fff3cd', text: '#856404', border: '#ffeeba' },
  'Privilege Escalation': { bg: '#f8d7da', text: '#721c24', border: '#f1aeb5' },
  'Defense Evasion': { bg: '#e2e3e5', text: '#383d41', border: '#c6c8ca' },
  'Credential Access': { bg: '#fce4ec', text: '#c62828', border: '#f48fb1' },
  'Discovery': { bg: '#e8f5e9', text: '#1b5e20', border: '#a5d6a7' },
  'Lateral Movement': { bg: '#fff8e1', text: '#f57f17', border: '#ffecb3' },
  'Collection': { bg: '#f3e5f5', text: '#6a1b9a', border: '#ce93d8' },
  'Exfiltration': { bg: '#ffebee', text: '#b71c1c', border: '#ef9a9a' },
  'Command and Control': { bg: '#e0f2f1', text: '#004d40', border: '#80cbc4' },
};

export default function MitreMatrix() {
  const [expandedTactic, setExpandedTactic] = useState(null);
  const [selectedTechnique, setSelectedTechnique] = useState(null);

  const toggleTactic = (tactic) => {
    setExpandedTactic(expandedTactic === tactic ? null : tactic);
    setSelectedTechnique(null);
  };

  const totalTechniques = mitreData.reduce((acc, t) => acc + t.techniques.length, 0);
  const totalCampaigns = [...new Set(mitreData.flatMap(t => t.techniques.flatMap(tech => tech.campaigns)))].length;

  return (
    <div className="space-y-6 animate-fadeInUp">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-white mb-1">Matrice MITRE ATT&CK</h1>
        <p className="text-sm text-white/60">{totalTechniques} techniques · {totalCampaigns} campagnes · {mitreData.length} tactiques</p>
      </div>

      {/* Stats cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { label: 'Tactiques', value: mitreData.length, color: '#667eea' },
          { label: 'Techniques', value: totalTechniques, color: '#11998e' },
          { label: 'Campagnes', value: totalCampaigns, color: '#f093fb' },
          { label: 'Hautes priorités', value: mitreData.filter(t => t.tactic === 'Initial Access' || t.tactic === 'Credential Access').reduce((a, t) => a + t.techniques.length, 0), color: '#f5576c' },
        ].map((k, i) => (
          <div key={i} className="bg-white rounded-xl p-4 shadow-sm card-hover">
            <div className="stat-info text-center">
              <h3 style={{ color: k.color }}>{k.value}</h3>
              <p>{k.label}</p>
            </div>
          </div>
        ))}
      </div>

      {/* Matrix */}
      <div className="grid gap-4">
        {mitreData.map((tactic) => {
          const colors = tacticColors[tactic.tactic] || { bg: '#f8f9fa', text: '#666', border: '#dee2e6' };
          const isExpanded = expandedTactic === tactic.tactic;
          const techCount = tactic.techniques.length;

          return (
            <div key={tactic.tactic} className="bg-white rounded-xl shadow-sm overflow-hidden border border-[#e9ecef]">
              {/* Tactic Header - Clickable */}
              <button
                type="button"
                onClick={() => toggleTactic(tactic.tactic)}
                className="w-full flex items-center justify-between p-4 hover:opacity-90 transition-all duration-200"
                style={{ background: colors.bg }}
              >
                <div className="flex items-center gap-3">
                  <div className="p-1.5 rounded-lg" style={{ background: colors.border + '60' }}>
                    <Target className="h-4 w-4" style={{ color: colors.text }} />
                  </div>
                  <div className="text-left">
                    <h3 className="text-sm font-bold" style={{ color: colors.text }}>{tactic.tactic}</h3>
                    <p className="text-[10px] font-semibold" style={{ color: colors.text + 'cc' }}>
                      {techCount} technique{techCount > 1 ? 's' : ''}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-xs font-bold px-2 py-0.5 rounded-full" style={{ background: colors.border, color: colors.text }}>
                    {tactic.techniques.reduce((a, t) => a + t.count, 0)} occ.
                  </span>
                  {isExpanded ? <ChevronDown className="h-4 w-4" style={{ color: colors.text }} /> : <ChevronRight className="h-4 w-4" style={{ color: colors.text }} />}
                </div>
              </button>

              {/* Techniques (expandable) */}
              {isExpanded && (
                <div className="p-4 space-y-2 animate-fadeInUp">
                  {tactic.techniques.map((tech) => {
                    const isSelected = selectedTechnique === tech.id;
                    return (
                      <div key={tech.id}
                        className={`rounded-xl border transition-all duration-200 cursor-pointer ${
                          isSelected
                            ? 'border-[#667eea] bg-[#e7f3ff] shadow-sm'
                            : 'border-[#e9ecef] bg-[#f8f9fa] hover:border-[#667eea]/30'
                        }`}
                        onClick={() => setSelectedTechnique(isSelected ? null : tech.id)}
                      >
                        <div className="p-3">
                          <div className="flex items-start justify-between gap-3">
                            <div className="flex items-center gap-2 min-w-0">
                              <span className={`inline-flex items-center justify-center w-7 h-7 rounded-lg text-[10px] font-bold font-mono ${
                                isSelected ? 'bg-[#667eea] text-white' : 'bg-white border border-[#dee2e6] text-[#667eea]'
                              }`}>
                                {tech.id.replace('T', '')}
                              </span>
                              <div className="min-w-0">
                                <p className="text-xs font-bold text-[#1e3c72]">{tech.id} — {tech.name}</p>
                                <p className="text-[10px] text-[#666] mt-0.5">{tech.count} occurrence{tech.count > 1 ? 's' : ''} dans {tech.campaigns.length} campagne{tech.campaigns.length > 1 ? 's' : ''}</p>
                              </div>
                            </div>
                            <span className="inline-flex items-center gap-1 text-[10px] font-bold px-2 py-0.5 rounded-full bg-white border border-[#dee2e6] text-[#666] shrink-0">
                              <AlertTriangle className="h-2.5 w-2.5" />
                              {tech.count}
                            </span>
                          </div>

                          {/* Campaigns (shown when selected) */}
                          {isSelected && (
                            <div className="mt-3 pt-3 border-t border-[#e9ecef] animate-fadeInUp">
                              <p className="text-[10px] font-bold text-[#666] uppercase tracking-wider mb-2">Campagnes associées</p>
                              <div className="flex flex-wrap gap-1.5">
                                {tech.campaigns.map((campaign, idx) => (
                                  <span key={idx} className="text-[10px] px-2 py-0.5 rounded-full bg-white border border-[#dee2e6] text-[#666] font-medium">
                                    {campaign}
                                  </span>
                                ))}
                              </div>
                              <div className="mt-2 flex items-center gap-1.5 text-[10px] text-[#667eea]">
                                <ExternalLink className="h-3 w-3" />
                                <span>https://attack.mitre.org/techniques/{tech.id.replace('.', '/')}/</span>
                              </div>
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
