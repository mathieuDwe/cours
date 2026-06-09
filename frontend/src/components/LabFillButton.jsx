import React, { useEffect, useState, useRef } from 'react';
import { FlaskConical, ChevronDown, Server, Globe, Bug, Key, Terminal, ExternalLink } from 'lucide-react';
import { apiUrl } from '../shared.js';

/* ─── Mapping feature → icône ─── */
const FEATURE_ICON = {
  'sqli': Bug, 'xss': Bug, 'lfi': Bug, 'cmd-injection': Terminal,
  'bruteforce-ssh': Key, 'bruteforce-ftp': Key, 'bruteforce-http': Key,
  'network-scan': Globe, 'port-scan': Globe, 'vuln-scan': Bug,
  'metasploit': Terminal, 'file-upload': Server, 'web-auth': Key,
};

/**
 * LabFillButton — Bouton "Lab" à côté d'un champ de saisie.
 *
 * Props :
 *   feature   : string   — filtre les cibles par fonctionnalité (ex: "sqli", "bruteforce-ssh")
 *   onFill    : (value: string) => void  — callback quand une cible est choisie
 *   compact   : boolean  — si true, affiche seulement une pastille "L" (défaut: false)
 *   multiple  : boolean  — si true, affiche toutes les cibles sans filtre (défaut: false)
 *
 * Usage :
 *   <LabFillButton feature="sqli" onFill={(url) => setSqlUrl(url)} />
 */
export default function LabFillButton({ feature, onFill, compact = false, multiple = false }) {
  const [targets, setTargets] = useState([]);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const ref = useRef(null);

  // Fermer le dropdown au clic extérieur
  useEffect(() => {
    const handler = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  // Charger les cibles lab
  useEffect(() => {
    let cancelled = false;
    fetch(`${apiUrl}/api/lab/targets`)
      .then(r => r.json())
      .then(data => { if (!cancelled) setTargets(data); })
      .catch(() => { if (!cancelled) setTargets([]); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, []);

  // Filtrer les cibles selon la feature
  const filteredTargets = React.useMemo(() => {
    if (multiple) return targets;
    if (!feature) return targets;
    return targets.filter(t => t.features?.includes(feature));
  }, [targets, feature, multiple]);

  // Extraire les options (URL/IP) pour chaque cible
  const getOptions = (target) => {
    const opts = [{ label: `${target.name}`, value: target.hostname, icon: Server }];

    // Ajouter les services spécifiques selon la feature
    if (feature === 'sqli') {
      target.services?.forEach(s => {
        if (s.path && s.path.includes('search')) {
          opts.push({ label: `🔎 ${s.name}`, value: `http://${target.hostname}${s.path}test`, icon: Bug });
        }
        if (s.path && s.path.includes('login')) {
          opts.push({ label: `🔑 ${s.name}`, value: `http://${target.hostname}${s.path}`, icon: Bug });
        }
      });
    }
    if (feature === 'bruteforce-ssh') {
      opts.push({ label: '🔐 SSH root/root', value: target.hostname, icon: Key });
    }
    if (feature === 'bruteforce-ftp') {
      opts.push({ label: '📁 FTP anonymous', value: target.hostname, icon: Key });
    }
    if (feature === 'bruteforce-http') {
      opts.push({ label: '🌐 HTTP Basic Auth', value: `http://${target.hostname}/admin/`, icon: Key });
    }
    if (feature === 'network-scan' || feature === 'port-scan') {
      opts.push({ label: '📡 Multi-ports (30+)', value: target.hostname, icon: Globe });
    }
    if (feature === 'metasploit') {
      opts.push({ label: '💻 Samba + SSH', value: target.hostname, icon: Terminal });
    }
    if (feature === 'lfi') {
      const svc = target.services?.find(s => s.name === 'LFI');
      if (svc) opts.push({ label: `📂 ${svc.name}`, value: `http://${target.hostname}${svc.path}../../etc/passwd`, icon: Bug });
    }
    if (feature === 'cmd-injection') {
      const svc = target.services?.find(s => s.name?.includes('Cmd'));
      if (svc) opts.push({ label: `💉 ${svc.name}`, value: `http://${target.hostname}${svc.path}127.0.0.1;id`, icon: Terminal });
    }
    if (feature === 'xss') {
      const svc = target.services?.find(s => s.name?.includes('XSS Réfléchi'));
      if (svc) opts.push({ label: `⚠️ ${svc.name}`, value: `http://${target.hostname}${svc.path}<script>alert(1)</script>`, icon: Bug });
    }

    return opts;
  };

  // Aplatir toutes les options
  const allOptions = React.useMemo(() => {
    const opts = [];
    filteredTargets.forEach(t => {
      getOptions(t).forEach(o => opts.push(o));
    });
    return opts;
  }, [filteredTargets, feature]);

  const handleSelect = (value) => {
    onFill(value);
    setOpen(false);
  };

  if (compact) {
    return (
      <div className="relative inline-flex" ref={ref}>
        <button
          type="button"
          onClick={() => setOpen(!open)}
          disabled={loading}
          className="p-1 rounded text-[10px] font-bold text-[#00ff41]/60 hover:text-[#00ff41]
                     border border-[rgba(0,255,65,0.15)] hover:border-[rgba(0,255,65,0.3)]
                     bg-[rgba(0,255,65,0.04)] hover:bg-[rgba(0,255,65,0.08)]
                     transition-all disabled:opacity-30"
          title="Remplir avec une cible du lab"
        >
          <FlaskConical className="h-3.5 w-3.5" />
        </button>
        {open && renderDropdown(allOptions, handleSelect)}
      </div>
    );
  }

  return (
    <div className="relative inline-flex" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen(!open)}
        disabled={loading}
        className="flex items-center gap-1 text-[10px] font-bold tracking-wider uppercase
                   px-2 py-1.5 rounded
                   text-[#00ff41]/70 hover:text-[#00ff41]
                   border border-[rgba(0,255,65,0.15)] hover:border-[rgba(0,255,65,0.3)]
                   bg-[rgba(0,255,65,0.04)] hover:bg-[rgba(0,255,65,0.08)]
                   transition-all disabled:opacity-30"
      >
        <FlaskConical className="h-3.5 w-3.5" />
        Lab
        <ChevronDown className={`h-3 w-3 transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && renderDropdown(allOptions, handleSelect)}
    </div>
  );
}

/* ─── Dropdown de sélection ─── */
function renderDropdown(options, onSelect) {
  if (options.length === 0) {
    return (
      <div className="absolute top-full left-0 mt-1 z-[70] min-w-[200px] max-h-48 overflow-y-auto
                      bg-[#0d1117] border border-[rgba(0,255,65,0.15)] rounded shadow-2xl
                      backdrop-blur-xl">
        <div className="px-3 py-2 text-[10px] text-[#5a6a7a] font-mono">Aucune cible lab</div>
      </div>
    );
  }

  // Grouper par cible
  const groups = {};
  options.forEach(o => {
    const key = o.label.split(' ')[0];
    if (!groups[key]) groups[key] = [];
    groups[key].push(o);
  });

  return (
    <div className="absolute top-full left-0 mt-1 z-[70] min-w-[220px] max-h-56 overflow-y-auto
                    bg-[#0d1117] border border-[rgba(0,255,65,0.15)] rounded shadow-2xl
                    backdrop-blur-xl py-1"
         style={{ scrollbarWidth: 'thin' }}>
      {options.map((opt, i) => (
        <button
          key={i}
          type="button"
          onClick={() => onSelect(opt.value)}
          className="w-full flex items-center gap-2 px-3 py-2 text-left
                     text-[11px] text-[#c0c8d0] hover:text-[#00ff41]
                     hover:bg-[rgba(0,255,65,0.06)] transition-colors font-mono"
        >
          {opt.icon ? <opt.icon className="h-3 w-3 shrink-0 text-[#5a6a7a]" /> : <ExternalLink className="h-3 w-3 shrink-0 text-[#5a6a7a]" />}
          <span className="truncate">{opt.label}</span>
          <code className="ml-auto text-[9px] text-[#5a6a7a] truncate max-w-[100px]">{opt.value}</code>
        </button>
      ))}
    </div>
  );
}
