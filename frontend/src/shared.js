import { Zap, Search, Key, Droplets, Wifi, Terminal } from 'lucide-react';

export const apiUrl = import.meta.env.VITE_API_URL || 'http://localhost:8000';

// Helper : parse le champ ports qui accepte soit "22,80,443" soit "ip:port1,port2; ip2:port3"
export function parsePortsInput(raw, defaultTarget) {
  const entries = [];
  // Détection du format "ip:port" ou "ip:port1,port2"
  const hasTargetSpec = /[a-zA-Z0-9.-]+:\d/.test(raw);

  if (hasTargetSpec) {
    // Format avancé : "192.168.1.50:22,80; 10.0.0.5:443"
    const parts = raw.split(/[;\n]+/).map(s => s.trim()).filter(Boolean);
    for (const part of parts) {
      const colonIdx = part.indexOf(':');
      if (colonIdx > 0) {
        const host = part.substring(0, colonIdx).trim();
        const portsStr = part.substring(colonIdx + 1).trim();
        const portList = portsStr.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p));
        entries.push({ target: host, ports: portList });
      }
    }
  } else {
    // Format simple : "22,80,443" → appliqué à la cible par défaut
    const portList = raw.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p));
    if (defaultTarget) {
      const targets = defaultTarget.split(/[,\s]+/).filter(Boolean);
      for (const t of targets) {
        entries.push({ target: t, ports: portList });
      }
    }
  }
  return entries;
}

// Helper : parse les cibles (séparées par virgule ou espace)
export function parseTargets(raw) {
  return raw.split(/[,\s]+/).filter(Boolean);
}

export const MODES = {
  full: {
    id: 'full', label: 'Audit Complet', icon: Zap,
    description: 'Chaîne complète : scan ports, brute-force, injection SQL en séquence',
    color: 'emerald', gradient: 'from-emerald-600 to-emerald-400',
  },
  scan: {
    id: 'scan', label: 'Scan & Découverte', icon: Search,
    description: 'Scan de ports, services, vulnérabilités CVE, géolocalisation DNS/WHOIS et mapping MITRE ATT&CK',
    color: 'cyan', gradient: 'from-cyan-600 to-cyan-400',
  },
  bruteforce: {
    id: 'bruteforce', label: 'Audit d\'Accès', icon: Key,
    description: 'Tests d\'authentification par force brute sur services exposés',
    color: 'amber', gradient: 'from-amber-600 to-amber-400',
  },
  sqlmap: {
    id: 'sqlmap', label: 'sqlmap', icon: Droplets,
    description: 'Détection de vulnérabilités SQLi avec sqlmap (techniques error, time, boolean, union)',
    color: 'purple', gradient: 'from-purple-600 to-pink-500',
  },
  wifi: {
    id: 'wifi', label: 'Wi-Fi & Filaire', icon: Wifi,
    description: 'Scan des réseaux Wi-Fi et découverte de périphériques filaires',
    color: 'indigo', gradient: 'from-indigo-600 to-indigo-400',
  },
  msf: {
    id: 'msf', label: 'Metasploit', icon: Terminal,
    description: 'Modules d\'exploitation et post-exploitation',
    color: 'orange', gradient: 'from-orange-600 to-orange-400',
  },
};
