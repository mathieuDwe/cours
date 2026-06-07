import React, { useState, useEffect } from 'react';
import { Target, ChevronDown, ChevronRight, AlertTriangle, ExternalLink, Loader2 } from 'lucide-react';
import { apiUrl } from '../shared.js';

const tacticColors = {
  'Reconnaissance': { bg: 'rgba(0,64,255,0.08)', text: '#0040ff', border: 'rgba(0,64,255,0.2)' },
  'Resource Development': { bg: 'rgba(255,0,255,0.08)', text: '#ff00ff', border: 'rgba(255,0,255,0.2)' },
  'Initial Access': { bg: 'rgba(0,255,65,0.08)', text: '#00ff41', border: 'rgba(0,255,65,0.2)' },
  'Execution': { bg: 'rgba(0,64,255,0.08)', text: '#0040ff', border: 'rgba(0,64,255,0.2)' },
  'Persistence': { bg: 'rgba(255,170,0,0.08)', text: '#ffaa00', border: 'rgba(255,170,0,0.2)' },
  'Privilege Escalation': { bg: 'rgba(255,0,64,0.08)', text: '#ff0040', border: 'rgba(255,0,64,0.2)' },
  'Defense Evasion': { bg: 'rgba(96,96,96,0.08)', text: '#c0c0c0', border: 'rgba(96,96,96,0.2)' },
  'Credential Access': { bg: 'rgba(255,0,64,0.08)', text: '#ff0040', border: 'rgba(255,0,64,0.2)' },
  'Discovery': { bg: 'rgba(0,255,65,0.08)', text: '#00ff41', border: 'rgba(0,255,65,0.2)' },
  'Lateral Movement': { bg: 'rgba(255,170,0,0.08)', text: '#ffaa00', border: 'rgba(255,170,0,0.2)' },
  'Collection': { bg: 'rgba(255,0,255,0.08)', text: '#ff00ff', border: 'rgba(255,0,255,0.2)' },
  'Exfiltration': { bg: 'rgba(255,0,64,0.08)', text: '#ff0040', border: 'rgba(255,0,64,0.2)' },
  'Command and Control': { bg: 'rgba(0,64,255,0.08)', text: '#0040ff', border: 'rgba(0,64,255,0.2)' },
};

/** Ordre d'affichage des tactiques MITRE ATT&CK */
const TACTIC_ORDER = [
  'Reconnaissance',
  'Resource Development',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
];

/**
 * Fusionne les données des outils MITRE avec les campagnes réelles.
 *
 * @param {Array} toolMapping  – [{ tool, techniques: [{id, name, tactic, description}] }]
 * @param {Array} campaigns    – [{ name, mitre_techniques: [{id, name, tactic}] }]
 * @returns {Array} mitreData  – [{ tactic, techniques: [{id, name, count, campaigns}] }]
 */
function mergeMitreData(toolMapping, campaigns) {
  // Construit une Map technique_id → infos + compteurs
  const techMap = new Map();

  // 1. Tous les techniques connues depuis le mapping outil
  for (const entry of toolMapping) {
    for (const tech of entry.techniques) {
      if (!techMap.has(tech.id)) {
        techMap.set(tech.id, {
          id: tech.id,
          name: tech.name,
          tactic: tech.tactic,
          description: tech.description || '',
          count: 0,
          campaigns: [],
        });
      }
    }
  }

  // 2. Comptage par campagne
  for (const campaign of campaigns) {
    const techs = campaign.mitre_techniques || [];
    for (const tech of techs) {
      const entry = techMap.get(tech.id);
      if (entry) {
        entry.count += 1;
        if (campaign.name && !entry.campaigns.includes(campaign.name)) {
          entry.campaigns.push(campaign.name);
        }
      }
    }
  }

  // 3. Regroupement par tactique dans l'ordre ATT&CK
  const grouped = {};
  for (const tech of techMap.values()) {
    if (!grouped[tech.tactic]) {
      grouped[tech.tactic] = [];
    }
    grouped[tech.tactic].push(tech);
  }

  return TACTIC_ORDER
    .filter((tactic) => grouped[tactic] && grouped[tactic].length > 0)
    .map((tactic) => ({
      tactic,
      techniques: grouped[tactic],
    }));
}

export default function MitreMatrix() {
  const [mitreData, setMitreData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expandedTactic, setExpandedTactic] = useState(null);
  const [selectedTechnique, setSelectedTechnique] = useState(null);

  useEffect(() => {
    let cancelled = false;

    async function fetchData() {
      setLoading(true);
      setError(null);

      try {
        const [toolsRes, campaignsRes] = await Promise.all([
          fetch(apiUrl + '/api/vulns/mitre/tools'),
          fetch(apiUrl + '/api/campaigns'),
        ]);

        if (!toolsRes.ok) {
          throw new Error(`Erreur API outils MITRE : ${toolsRes.status} ${toolsRes.statusText}`);
        }
        if (!campaignsRes.ok) {
          throw new Error(`Erreur API campagnes : ${campaignsRes.status} ${campaignsRes.statusText}`);
        }

        const toolsJson = await toolsRes.json();
        const campaignsJson = await campaignsRes.json();

        if (cancelled) return;

        const mapping = toolsJson.mapping || [];
        const campaigns = Array.isArray(campaignsJson) ? campaignsJson : [];

        const merged = mergeMitreData(mapping, campaigns);
        setMitreData(merged);
      } catch (err) {
        if (!cancelled) {
          setError(err.message || 'Erreur lors du chargement des données MITRE');
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    fetchData();

    return () => {
      cancelled = true;
    };
  }, []);

  const toggleTactic = (tactic) => {
    setExpandedTactic(expandedTactic === tactic ? null : tactic);
    setSelectedTechnique(null);
  };

  // --- États : chargement, erreur, vide ---

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20">
        <div className="text-center space-y-4">
          <Loader2 className="h-10 w-10 animate-spin text-[#0040ff] mx-auto" />
          <p className="text-sm text-[#606060]">Chargement de la matrice MITRE ATT&CK...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-6 animate-fadeInUp">
        <div>
          <h1 className="text-2xl font-bold text-[#ff0040] mb-1 uppercase tracking-wider">Matrice MITRE ATT&CK</h1>
          <p className="text-sm text-[#606060]">Erreur de chargement</p>
        </div>
        <div className="cyber-card p-6 text-center">
          <AlertTriangle className="h-12 w-12 text-[#ff0040] mx-auto mb-3" />
          <p className="text-sm text-[#ff0040] font-bold mb-1">Erreur de connexion</p>
          <p className="text-xs text-[#606060]">{error}</p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="mt-4 px-4 py-2 text-xs font-bold uppercase tracking-wider border border-[#ff0040] text-[#ff0040] rounded hover:bg-[rgba(255,0,64,0.1)] transition-colors"
          >
            Réessayer
          </button>
        </div>
      </div>
    );
  }

  // Vérifie si au moins une technique a des occurrences dans une campagne
  const hasAnyUsage = mitreData.some((t) =>
    t.techniques.some((tech) => tech.count > 0),
  );

  if (!hasAnyUsage) {
    return (
      <div className="space-y-6 animate-fadeInUp">
        <div>
          <h1 className="text-2xl font-bold text-[#ff0040] mb-1 uppercase tracking-wider">Matrice MITRE ATT&CK</h1>
          <p className="text-sm text-[#606060]">Aucune donnée d'analyse</p>
        </div>
        <div className="cyber-card p-8 text-center">
          <Target className="h-14 w-14 text-[#606060] mx-auto mb-4" />
          <p className="text-base font-bold text-[#c0c0c0] mb-2">
            Aucune technique MITRE enregistrée
          </p>
          <p className="text-sm text-[#606060] max-w-md mx-auto">
            Lancez des campagnes pour générer des données.
          </p>
        </div>
      </div>
    );
  }

  // --- Calculs pour les stats ---

  const totalTechniques = mitreData.reduce((acc, t) => acc + t.techniques.length, 0);
  const allCampaignNames = new Set(
    mitreData.flatMap((t) => t.techniques.flatMap((tech) => tech.campaigns)),
  );
  const totalCampaigns = allCampaignNames.size;
  const highPriorityCount = mitreData
    .filter(
      (t) => t.tactic === 'Initial Access' || t.tactic === 'Credential Access',
    )
    .reduce((a, t) => a + t.techniques.length, 0);

  return (
    <div className="space-y-6 animate-fadeInUp">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-[#ff0040] mb-1 uppercase tracking-wider">Matrice MITRE ATT&CK</h1>
        <p className="text-sm text-[#606060]">{totalTechniques} techniques - {totalCampaigns} campagnes - {mitreData.length} tactiques</p>
      </div>

      {/* Stats cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { label: 'Tactiques', value: mitreData.length, color: '#0040ff' },
          { label: 'Techniques', value: totalTechniques, color: '#00ff41' },
          { label: 'Campagnes', value: totalCampaigns, color: '#ff00ff' },
          { label: 'Hautes priorites', value: highPriorityCount, color: '#ff0040' },
        ].map((k, i) => (
          <div key={i} className="cyber-card p-4">
            <div className="text-center">
              <h3 className="text-2xl font-bold" style={{ color: k.color }}>{k.value}</h3>
              <p className="text-[10px] text-[#606060] uppercase tracking-wider mt-1">{k.label}</p>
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
            <div key={tactic.tactic} className="cyber-card overflow-hidden">
              {/* Tactic Header - Clickable */}
              <button
                type="button"
                onClick={() => toggleTactic(tactic.tactic)}
                className="w-full flex items-center justify-between p-4 hover:opacity-90 transition-all duration-200"
                style={{ background: colors.bg }}
              >
                <div className="flex items-center gap-3">
                  <div className="p-1.5 rounded" style={{ background: colors.border }}>
                    <Target className="h-4 w-4" style={{ color: colors.text }} />
                  </div>
                  <div className="text-left">
                    <h3 className="text-sm font-bold uppercase tracking-wider" style={{ color: colors.text }}>{tactic.tactic}</h3>
                    <p className="text-[10px] font-semibold" style={{ color: colors.text + 'cc' }}>
                      {techCount} technique{techCount > 1 ? 's' : ''}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <span className="cyber-badge text-[10px]" style={{ borderColor: colors.border, color: colors.text, background: colors.bg }}>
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
                        className={`cyber-card transition-all duration-200 cursor-pointer ${
                          isSelected
                            ? 'border-[#0040ff] shadow-[0_0_15px_rgba(0,64,255,0.15)]'
                            : 'hover:border-[rgba(0,64,255,0.3)]'
                        }`}
                        onClick={() => setSelectedTechnique(isSelected ? null : tech.id)}
                      >
                        <div className="p-3">
                          <div className="flex items-start justify-between gap-3">
                            <div className="flex items-center gap-2 min-w-0">
                              <span className={`inline-flex items-center justify-center w-7 h-7 rounded text-[10px] font-bold font-mono border ${
                                isSelected ? 'bg-[#0040ff] text-[#0a0a0a] border-[#0040ff]' : 'bg-[#0a0a0a] border-[rgba(255,0,64,0.2)] text-[#0040ff]'
                              }`}>
                                {tech.id.replace('T', '')}
                              </span>
                              <div className="min-w-0">
                                <p className="text-xs font-bold text-[#ff0040]">{tech.id} - {tech.name}</p>
                                <p className="text-[10px] text-[#606060] mt-0.5">{tech.count} occurrence{tech.count > 1 ? 's' : ''} dans {tech.campaigns.length} campagne{tech.campaigns.length > 1 ? 's' : ''}</p>
                              </div>
                            </div>
                            <span className="cyber-badge text-[10px] shrink-0">
                              <AlertTriangle className="h-2.5 w-2.5" />
                              {tech.count}
                            </span>
                          </div>

                          {/* Campaigns (shown when selected) */}
                          {isSelected && (
                            <div className="mt-3 pt-3 cyber-divider animate-fadeInUp">
                              <p className="text-[10px] font-bold text-[#606060] uppercase tracking-wider mb-2">Campagnes associees</p>
                              <div className="flex flex-wrap gap-1.5">
                                {tech.campaigns.length > 0 ? (
                                  tech.campaigns.map((campaign, idx) => (
                                    <span key={idx} className="cyber-badge text-[10px]">
                                      {campaign}
                                    </span>
                                  ))
                                ) : (
                                  <span className="text-[10px] text-[#606060] italic">Aucune campagne</span>
                                )}
                              </div>
                              <div className="mt-2 flex items-center gap-1.5 text-[10px] text-[#0040ff]">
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
