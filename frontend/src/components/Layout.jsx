import React, { useEffect, useState } from 'react';
import {
  Cpu, LayoutDashboard, Zap, Server, Target, Droplets, Terminal, FileText, Wrench,
  ShieldCheck, AlertTriangle,
} from 'lucide-react';
import LabStatus from './LabStatus.jsx';

function SafetyBadge() {
  const [safety, setSafety] = useState(null);
  useEffect(() => {
    fetch(`${import.meta.env.VITE_API_URL || 'http://localhost:8000'}/api/config/safety`)
      .then(r => r.json()).then(setSafety).catch(() => setSafety(null));
  }, []);
  return safety ? (
    <div className="flex items-center gap-2 bg-[#d4edda] border border-[#c3e6cb] px-3.5 py-1.5 rounded-xl shadow-sm">
      <span className="relative flex h-2 w-2">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#28a745] opacity-75" />
        <span className="relative inline-flex rounded-full h-2 w-2 bg-[#28a745]" />
      </span>
      <span className="text-[11px] text-[#155724] font-semibold tracking-wide">Garde-fous Actifs</span>
    </div>
  ) : (
    <div className="flex items-center gap-2 bg-[#fff3cd] border border-[#ffc107] px-3.5 py-1.5 rounded-xl shadow-sm">
      <span className="relative flex h-2 w-2">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#ffc107] opacity-75" />
        <span className="relative inline-flex rounded-full h-2 w-2 bg-[#ffc107]" />
      </span>
      <span className="text-[11px] text-[#856404]">Mode autonome</span>
    </div>
  );
}

const NAV_TABS = [
  { id: 'dashboard', label: 'Tableau de bord', icon: LayoutDashboard, desc: 'Vue d\'ensemble' },
  { id: 'campaigns', label: 'Campagnes', icon: Zap, desc: 'Lancer des campagnes d\'attaque' },
  { id: 'hosts', label: 'Hôtes', icon: Server, desc: 'Hôtes découverts' },
  { id: 'mitre', label: 'MITRE ATT&CK', icon: Target, desc: 'Matrice des techniques' },
  { id: 'sqlmap', label: 'SQLMap', icon: Droplets, desc: 'Injections SQL' },
  { id: 'metasploit', label: 'Metasploit', icon: Terminal, desc: 'Modules d\'exploitation' },
  { id: 'reports', label: 'Rapports', icon: FileText, desc: 'Rapports de campagnes' },
];

export default function Layout({ view, onNavigate, children }) {
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 10);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  return (
    <main className="min-h-screen font-sans relative">
      {/* ─── HEADER ─── */}
      <header className={`transition-all duration-300 px-6 lg:px-10 py-3 sticky top-0 z-50 ${
        scrolled
          ? 'bg-white/95 backdrop-blur-xl shadow-md'
          : 'bg-white/90 backdrop-blur-lg'
      }`}>
        <div className="mx-auto max-w-7xl flex items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            {/* Logo */}
            <div className="relative group">
              <div className="bg-gradient-to-br from-[#667eea] to-[#764ba2] p-[2px] rounded-xl transition-transform duration-300 group-hover:scale-105">
                <div className="bg-white rounded-[10px] p-2">
                  <Cpu className="h-5 w-5 text-[#1e3c72]" />
                </div>
              </div>
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-[11px] font-semibold tracking-[0.18em] uppercase text-[#1e3c72]">Network Lab Analyzer</span>
                <span className="px-1.5 py-0.5 text-[9px] font-bold bg-[#667eea]/10 text-[#667eea] rounded-md border border-[#667eea]/20">v2.0</span>
              </div>
              <h1 className="text-base font-bold tracking-tight text-[#1e3c72] mt-0.5">
                Plateforme d'Audit &amp; <span className="text-[#667eea]">Reconnaissance Réseau</span>
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <LabStatus />
            <SafetyBadge />
          </div>
        </div>
      </header>

      {/* ─── NAVIGATION TABS ─── */}
      <div className="border-b border-[#e9ecef] bg-white/80 backdrop-blur">
        <div className="mx-auto max-w-7xl px-6 lg:px-10">
          <nav className="flex gap-1 -mb-px">
            {NAV_TABS.map((tab) => {
              const TabIcon = tab.icon;
              const active = view === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => onNavigate(tab.id)}
                  className={`relative flex items-center gap-2.5 px-5 py-3 text-xs font-semibold tracking-wider border-b-2 transition-all duration-200 group ${
                    active
                      ? 'border-[#667eea] text-[#667eea] bg-gradient-to-t from-[#667eea]/6 to-transparent'
                      : 'border-transparent text-[#666] hover:text-[#333] hover:border-[#ccc]'
                  }`}
                >
                  <div className={`p-1.5 rounded-lg transition-all duration-200 ${
                    active
                      ? 'bg-[#667eea]/12 text-[#667eea]'
                      : 'text-[#999] group-hover:text-[#666]'
                  }`}>
                    <TabIcon className="h-4 w-4" />
                  </div>
                  <div className="text-left">
                    <span className="block text-xs font-bold leading-tight">{tab.label}</span>
                    <span className="block text-[8px] text-[#999] font-normal tracking-normal mt-0.5">{tab.desc}</span>
                  </div>
                  {active && (
                    <span className="absolute -bottom-px left-0 right-0 h-[2px] bg-gradient-to-r from-[#667eea] to-[#764ba2]" />
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </div>

      {/* ─── CONTENT ─── */}
      <section className="mx-auto max-w-7xl px-6 lg:px-10 py-6">
        {children}
      </section>

      {/* ─── FOOTER ─── */}
      <footer className="border-t border-[#e9ecef] bg-white/80 px-6 py-5 mt-10">
        <div className="mx-auto max-w-7xl flex flex-col sm:flex-row justify-between items-center gap-3 text-[10px] text-[#999]">
          <p className="flex items-center gap-2">
            <Cpu className="h-3 w-3 text-[#ccc]" />
            Network Lab Analyzer <span className="text-[#ccc]">·</span> Plateforme de Reconnaissance Réseau
          </p>
          <p className="flex items-center gap-2">
            <span className="inline-block w-1.5 h-1.5 rounded-full bg-[#28a745]/60" />
            Scans limités au périmètre autorisé
          </p>
        </div>
      </footer>
    </main>
  );
}
