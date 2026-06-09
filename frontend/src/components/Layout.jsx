import React, { useEffect, useState, useCallback, useMemo } from 'react';
import {
  LayoutDashboard, Network, Globe, Bug, Target, Shield,
  Droplets, Terminal, Wifi, Zap, FileText, Activity,
  Bot, Server, Cpu, Clock, User, FlaskConical,
  ChevronDown, Lock, Menu, FileSignature, LogOut,
} from 'lucide-react';
import MatrixRain from './Common/MatrixRain.jsx';
import DataStream from './Common/DataStream.jsx';
import GridOverlay from './Common/GridOverlay.jsx';
import { useAuth } from './AuthContext.jsx';

/* ─── SIDEBAR NAVIGATION STRUCTURE ─── */
const NAV_GROUPS = [
  {
    label: 'INTELLIGENCE',
    key: 'intel',
    items: [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard, nav: ['dashboard'] },
      { id: 'scan', label: 'Network Scan', icon: Network, nav: ['audit', 'scan'] },
      { id: 'ip', label: 'IP Recon', icon: Globe, nav: ['audit', 'ip'] },
      {
        id: 'vuln', label: 'Vuln Scanner', icon: Bug, nav: ['audit', 'vuln'],
        children: [
          { id: 'mitre', label: 'MITRE ATT\u0026CK', icon: Target, nav: ['mitre'] },
        ],
      },
      { id: 'bruteforce', label: 'Brute Force', icon: Shield, nav: ['audit', 'bruteforce'] },
    ],
  },
  {
    label: 'EXPLOITATION',
    key: 'exploit',
    items: [
      { id: 'sqlmap', label: 'SQLMap', icon: Droplets, nav: ['sqlmap'] },
      { id: 'metasploit', label: 'Metasploit', icon: Terminal, nav: ['metasploit'] },
      { id: 'wifi', label: 'Wi-Fi Scanner', icon: Wifi, nav: ['audit', 'wifi'] },
    ],
  },
  {
    label: 'OPERATIONS',
    key: 'ops',
    items: [
      { id: 'campaigns', label: 'Campaigns', icon: Zap, nav: ['campaigns'] },
      { id: 'reports', label: 'Reports', icon: FileText, nav: ['reports'] },
      { id: 'audit', label: 'Audit Logs', icon: Activity, nav: ['audit'] },
    ],
  },
  {
    label: 'SYSTEM',
    key: 'system',
    items: [
      { id: 'automation', label: 'Automation', icon: Bot, nav: ['automation'] },
      { id: 'hosts', label: 'Hosts', icon: Server, nav: ['hosts'] },
      { id: 'profile', label: 'Profil', icon: User, nav: ['profile'] },
      { id: 'lab', label: 'Lab', icon: FlaskConical, nav: ['lab'] },
      { id: 'authorizations', label: 'Autorisations', icon: FileSignature, nav: ['authorizations'] },
    ],
  },
];

/* ─── Flatten helper for page title lookup ─── */
function findActiveNav(group, view, subMode) {
  for (const item of group.items) {
    const [tv, m] = item.nav;
    if (item.children) {
      if (m && tv === view && subMode === m) return item;
      if (!m && tv === view) return item;
      for (const child of item.children) {
        if (child.nav[0] === view && !child.nav[1]) return child;
      }
    } else {
      if (m && tv === view && subMode === m) return item;
      if (tv === 'audit' && view === 'audit' && subMode === null) return item;
      if (!m && tv === view) return item;
    }
  }
  return null;
}

/* ─── REALTIME CLOCK ─── */
function RealtimeClock() {
  const [time, setTime] = useState(new Date());
  useEffect(() => {
    const t = setInterval(() => setTime(new Date()), 1000);
    return () => clearInterval(t);
  }, []);

  return (
    <span className="flex items-center gap-1.5 text-[10px] text-cyber-text-dim tracking-wider font-mono">
      <Clock className="h-3 w-3 text-[#404040]" aria-hidden="true" />
      {time.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
      <span className="text-[#404040]">UTC</span>
    </span>
  );
}

/* ─── SYSTEM STATUS INDICATOR ─── */
function SystemStatus() {
  const [status, setStatus] = useState(null);

  useEffect(() => {
    let cancelled = false;
    fetch(`${import.meta.env.VITE_API_URL || 'http://localhost:8000'}/api/config/safety`)
      .then((r) => {
        if (!r.ok) throw new Error('Network error');
        return r.json();
      })
      .then(() => { if (!cancelled) setStatus(true); })
      .catch(() => { if (!cancelled) setStatus(false); });
    return () => { cancelled = true; };
  }, []);

  const isSafe = status === true;
  const isUnsafe = status === false;
  const isLoading = status === null;

  return (
    <div
      className="hidden sm:flex items-center gap-2 border border-cyber-red/20 px-3 py-1.5 rounded-sm"
      role="status"
      aria-label={isSafe ? 'System safe mode' : isUnsafe ? 'System unsafe mode' : 'Checking system status'}
    >
      <span
        className={`relative flex h-2 w-2 rounded-full ${
          isSafe ? 'bg-cyber-green' : isUnsafe ? 'bg-cyber-red' : 'bg-cyber-text-dim'
        }`}
        style={{
          boxShadow: isSafe
            ? '0 0 6px rgba(0,255,65,0.5)'
            : isUnsafe
              ? '0 0 6px rgba(255,0,64,0.5)'
              : 'none',
        }}
      />
      {isLoading && <span className="absolute -top-0.5 -right-0.5 w-1.5 h-1.5 bg-cyber-text-dim rounded-full" />}
      <span className="text-[9px] text-cyber-text-dim tracking-widest uppercase">
        {isSafe ? 'SAFE::MODE' : isUnsafe ? 'UNSAFE::MODE' : 'CHECKING...'}
      </span>
    </div>
  );
}

/* ─── AUTHORIZATION BADGE ─── */
function AuthBadge() {
  const { authorization, hasAuthorization } = useAuth();
  if (!hasAuthorization) return null;
  return (
    <div className="hidden sm:flex items-center gap-1.5 border border-[rgba(0,64,255,0.3)] bg-[rgba(0,64,255,0.08)] px-2.5 py-1.5 rounded-sm" title={`Autorisation: ${authorization.reference}`}>
      <FileSignature className="h-3 w-3 text-[#0040ff]" />
      <span className="text-[9px] text-[#0040ff] font-mono tracking-wider uppercase max-w-[120px] truncate">
        {authorization.reference}
      </span>
    </div>
  );
}

/* ─── LOGOUT BUTTON (sidebar) ─── */
function SidebarLogout() {
  const { logout, user } = useAuth();
  return (
    <div className="border-t border-cyber-red/10 px-3 py-3 space-y-2">
      <button
        type="button"
        onClick={logout}
        className="w-full flex items-center gap-2 px-3 py-2 rounded-sm text-[10px] font-medium tracking-wider uppercase
          text-[#505050] hover:text-[#ff0040] hover:bg-cyber-red/5 transition-all duration-200 group"
        title="Se déconnecter"
      >
        <LogOut className="h-3.5 w-3.5 text-[#404040] group-hover:text-[#ff0040] transition-colors" />
        <span>Déconnexion</span>
        <span className="ml-auto text-[8px] text-[#303030] font-mono normal-case">{user?.username || ''}</span>
      </button>
      <div className="flex items-center justify-between">
        <span className="text-[8px] text-[#303030] tracking-wider">SYS v3.0</span>
        <span className="text-[8px] text-[#303030] tracking-wider">NAV::LOCKED</span>
      </div>
    </div>
  );
}

/* ─── KEYFRAMES FOR VIEW TRANSITION ─── */
const VIEW_TRANSITION_STYLES = `
@keyframes viewFadeIn {
  from { opacity: 0; transform: translateY(8px); }
  to   { opacity: 1; transform: translateY(0); }
}
.view-enter {
  animation: viewFadeIn 0.35s ease-out forwards;
}
`;

/* ═══════════════════════════════════════════════════
   MAIN LAYOUT COMPONENT
   ═══════════════════════════════════════════════════ */
export default function Layout({ view, onNavigate, children }) {
  /* ── State ── */
  const [scrolled, setScrolled] = useState(false);
  const [activeSubMode, setActiveSubMode] = useState(null);
  const [expandedParents, setExpandedParents] = useState({ vuln: true });
  const [sidebarOpen, setSidebarOpen] = useState(true);

  /* ── Scroll listener ── */
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 10);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  /* ── Reset sub-mode when view leaves audit ── */
  useEffect(() => {
    if (view !== 'audit') setActiveSubMode(null);
  }, [view]);

  /* ── Lookup active nav item for page indicator ── */
  const activePageLabel = useMemo(() => {
    for (const group of NAV_GROUPS) {
      const found = findActiveNav(group, view, activeSubMode);
      if (found) return found.label.toUpperCase().replace(/\s+/g, '_');
    }
    return view ? view.toUpperCase() : 'UNKNOWN';
  }, [view, activeSubMode]);

  /* ── Nav click handler ── */
  const handleNavClick = useCallback(
    (item) => {
      const [targetView, mode] = item.nav;
      if (mode) {
        setActiveSubMode(mode);
      } else if (targetView === 'audit') {
        setActiveSubMode(null);
      }
      onNavigate(targetView, mode);
    },
    [onNavigate],
  );

  /* ── Active state checker ── */
  const isActive = useCallback(
    (item) => {
      const [targetView, mode] = item.nav;
      if (mode) return view === targetView && activeSubMode === mode;
      if (targetView === 'audit' && view === 'audit') return activeSubMode === null;
      return view === targetView;
    },
    [view, activeSubMode],
  );

  const isChildActive = useCallback((childId) => view === childId, [view]);

  /* ── Toggle parent expansion ── */
  const toggleParent = useCallback((parentId, e) => {
    if (e) {
      e.stopPropagation();
    }
    setExpandedParents((prev) => ({ ...prev, [parentId]: !prev[parentId] }));
  }, []);

  /* ── Toggle sidebar ── */
  const toggleSidebar = useCallback(() => {
    setSidebarOpen((prev) => !prev);
  }, []);

  /* ─────────────────────────────────────────────────
     RENDER
     ───────────────────────────────────────────────── */
  return (
    <main className="min-h-screen font-mono bg-cyber-black text-cyber-text relative overflow-x-hidden">
      {/* Global view transition styles */}
      <style>{VIEW_TRANSITION_STYLES}</style>

      {/* Background effects */}
      <MatrixRain color="#001a4d" secondaryColor="#003380" />
      <DataStream count={15} />
      <GridOverlay />

      {/* ══════════════════════════════════════════════
          FLOATING SIDEBAR TOGGLE (toujours visible)
          Suit le scroll — position fixed en haut à gauche
          ══════════════════════════════════════════════ */}
      <button
        type="button"
        onClick={toggleSidebar}
        className={`
          fixed top-4 z-[60] p-2 rounded-sm
          border border-cyber-red/20
          bg-cyber-black/80 backdrop-blur-md
          text-[#505050] hover:text-cyber-red hover:border-cyber-red/40
          transition-all duration-300 ease-in-out
          hover:shadow-[0_0_12px_rgba(255,0,64,0.15)]
          ${sidebarOpen ? 'left-[228px]' : 'left-4'}
        `}
        aria-label={sidebarOpen ? 'Fermer la navigation' : 'Ouvrir la navigation'}
        title={sidebarOpen ? 'Fermer le menu' : 'Ouvrir le menu'}
      >
        <Menu className="h-4 w-4" />
      </button>

      {/* ══════════════════════════════════════════════
          SIDEBAR
          ══════════════════════════════════════════════ */}
      <aside
        className={`
          fixed top-0 left-0 z-50 h-full flex flex-col w-60
          bg-cyber-black/95 backdrop-blur-xl
          border-r border-cyber-red/10
          transition-all duration-300 ease-in-out
          ${sidebarOpen ? 'translate-x-0' : '-translate-x-full'}
          ${scrolled ? 'shadow-[2px_0_20px_rgba(0,0,0,0.5)]' : ''}
        `}
        role="navigation"
        aria-label="Navigation principale"
      >
        {/* ── Sidbar header ── */}
        <div className="flex items-center justify-between px-3 py-3 border-b border-cyber-red/10 min-h-[52px]">
          <div className="flex items-center gap-2.5">
            <div className="relative">
              <div className="border border-cyber-red p-[2px] rounded-sm">
                <div className="bg-cyber-black rounded-[1px] p-1">
                  <Shield className="h-3.5 w-3.5 text-cyber-red" aria-hidden="true" />
                </div>
              </div>
              <span className="absolute -top-0.5 -right-0.5 w-1.5 h-1.5 bg-cyber-red rounded-full" />
            </div>
            <div>
              <span className="block text-[9px] font-bold tracking-[0.25em] uppercase text-cyber-red leading-tight">
                CYBEROS
              </span>
              <span className="block text-[7px] text-[#404040] tracking-wider font-mono leading-tight">
                SYS::NAV
              </span>
            </div>
          </div>

          {/* Close sidebar button */}
          <button
            type="button"
            onClick={toggleSidebar}
            className="p-1 rounded hover:bg-cyber-red/10 transition-colors text-[#404040] hover:text-cyber-red"
            aria-label="Fermer la navigation"
          >
            <Menu className="h-4 w-4" />
          </button>
        </div>

        {/* ── Scrollable nav area ── */}
        <nav className="flex-1 overflow-y-auto overflow-x-hidden py-4 px-2 space-y-5 scrollbar-thin" role="menu">
          {NAV_GROUPS.map((group) => (
            <div key={group.key} role="none">
              {/* Group label */}
              <div className="px-3 mb-2">
                <span className="block text-[8px] font-bold tracking-[0.2em] text-[#404040] uppercase">
                  {group.label}
                </span>
                <div className="mt-1 h-px bg-gradient-to-r from-cyber-red/20 to-transparent" />
              </div>

              <ul className="space-y-0.5" role="none">
                {group.items.map((item) => {
                  const active = isActive(item);
                  const hasChildren = !!item.children;
                  const isExpanded = expandedParents[item.id];

                  return (
                    <li key={item.id} role="none">
                      {/* ── Nav item ── */}
                      <div className="relative">
                        <button
                          type="button"
                          onClick={() => {
                            if (hasChildren) {
                              // Navigate + expand
                              handleNavClick(item);
                            } else {
                              handleNavClick(item);
                            }
                          }}
                          className={`
                            w-full flex items-center gap-3 rounded-sm px-3 py-2.5
                            text-[11px] font-semibold tracking-wider uppercase
                            transition-all duration-200 group relative
                            ${
                              active
                                ? 'text-cyber-red bg-cyber-red/10'
                                : 'text-[#505050] hover:text-[#808080] hover:bg-white/[0.02]'
                            }
                          `}
                          role="menuitem"
                          aria-current={active ? 'page' : undefined}
                          aria-label={item.label}
                        >
                          <item.icon
                            className={`
                              min-w-4 h-4 w-4 transition-colors
                              ${active ? 'text-cyber-red' : 'text-[#404040] group-hover:text-[#606060]'}
                            `}
                            aria-hidden="true"
                          />

                          <span className="flex-1 text-left truncate">{item.label}</span>

                          {/* Expand chevron for parent items */}
                          {hasChildren && (
                            <button
                              type="button"
                              onClick={(e) => toggleParent(item.id, e)}
                              className="p-0.5 rounded hover:bg-cyber-red/10 transition-colors flex-shrink-0"
                              aria-label={isExpanded ? 'Replier les sous-options' : 'Déplier les sous-options'}
                              aria-expanded={isExpanded}
                            >
                              <ChevronDown
                                className={`h-3 w-3 text-[#404040] transition-transform duration-200 ${
                                  isExpanded ? '' : '-rotate-90'
                                }`}
                                aria-hidden="true"
                              />
                            </button>
                          )}
                        </button>

                        {/* Active indicator glow bar */}
                        {active && (
                          <span className="absolute left-0 top-1/2 -translate-y-1/2 w-0.5 h-5 bg-gradient-to-b from-cyber-red to-cyber-blue rounded-r-full shadow-[0_0_6px_rgba(255,0,64,0.4)]" />
                        )}
                      </div>

                      {/* ── Children (MITRE under Vuln Scanner) ── */}
                      {hasChildren && isExpanded && (
                        <ul className="ml-5 mt-0.5 space-y-0.5 border-l border-cyber-red/10 pl-2" role="menu">
                          {item.children.map((child) => {
                            const childActive = isChildActive(child.nav[0]);
                            return (
                              <li key={child.id} role="none">
                                <button
                                  type="button"
                                  onClick={() => handleNavClick(child)}
                                  className={`
                                    w-full flex items-center gap-3 px-3 py-2 rounded-sm
                                    text-[10px] font-medium tracking-wider uppercase
                                    transition-all duration-200 group relative
                                    ${
                                      childActive
                                        ? 'text-cyber-blue bg-cyber-blue/10'
                                        : 'text-[#505050] hover:text-[#808080] hover:bg-white/[0.02]'
                                    }
                                  `}
                                  role="menuitem"
                                  aria-current={childActive ? 'page' : undefined}
                                >
                                  <child.icon
                                    className={`h-3.5 w-3.5 ${
                                      childActive ? 'text-cyber-blue' : 'text-[#404040]'
                                    }`}
                                    aria-hidden="true"
                                  />
                                  <span>{child.label}</span>
                                  {childActive && (
                                    <span
                                      className="ml-auto w-1.5 h-1.5 rounded-full bg-cyber-blue"
                                      style={{ boxShadow: '0 0 6px rgba(0,64,255,0.5)' }}
                                    />
                                  )}
                                </button>
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        {/* ── Sidebar footer with logout ── */}
        <SidebarLogout />
      </aside>

      {/* ══════════════════════════════════════════════
          MAIN CONTENT AREA (shifts with sidebar)
          ══════════════════════════════════════════════ */}
      <div
        className={`
          min-h-screen flex flex-col transition-all duration-300 ease-in-out
          ${sidebarOpen ? 'ml-60' : 'ml-0'}
        `}
      >
        {/* ─── HEADER ─── */}
        <header
          className={`
            sticky top-0 z-30
            transition-all duration-300 ease-out
            px-4 lg:px-8
            ${
              scrolled
                ? 'py-2 bg-cyber-black/80 backdrop-blur-xl border-b border-cyber-red/20 shadow-lg shadow-black/20'
                : 'py-3 bg-cyber-black/60 border-b border-cyber-red/[0.06]'
            }
          `}
        >
          <div className="flex items-center justify-between gap-4">
            {/* Left side */}
            <div className="flex items-center gap-3">
              {/* Active page indicator */}
              <div className="hidden sm:flex items-center gap-2">
                <span className="inline-block w-1.5 h-1.5 rounded-sm bg-cyber-red" style={{ boxShadow: '0 0 6px rgba(255,0,64,0.5)' }} />
                <span className="text-[10px] text-[#404040] tracking-widest uppercase font-mono">
                  VIEW::{activePageLabel}
                </span>
              </div>
            </div>

            {/* Right side */}
            <div className="flex items-center gap-3">
              <AuthBadge />
              <SystemStatus />
              <RealtimeClock />
            </div>
          </div>
        </header>

        {/* ─── MAIN CONTENT ─── */}
        <section
          key={view}
          className="relative z-20 flex-1 px-4 lg:px-8 py-6 view-enter"
        >
          {children}
        </section>

        {/* ─── FOOTER ─── */}
        <footer className="relative z-20 border-t border-cyber-red/10 bg-cyber-black/90 backdrop-blur px-4 lg:px-8 py-3">
          <div className="flex flex-col sm:flex-row justify-between items-center gap-2 text-[9px] text-[#404040]">
            <p className="flex items-center gap-2 tracking-wider">
              <Cpu className="h-3 w-3 text-cyber-red" aria-hidden="true" />
              <span className="text-cyber-text-dim">CYBEROS</span>
              {' :: '}OSINT Microservices Platform
            </p>
            <p className="flex items-center gap-2 text-center">
              <span
                className="w-1.5 h-1.5 bg-cyber-blue rounded-sm"
                style={{ boxShadow: '0 0 4px rgba(0,64,255,0.5)' }}
              />
              <span>Tous les scans sont limités au périmètre autorisé</span>
            </p>
            <p className="text-[#303030] flex items-center gap-2">
              <Lock className="h-3 w-3" aria-hidden="true" />
              SYSTEM v3.0
              {' | '}
              SECURE::CHANNEL
            </p>
          </div>
        </footer>
      </div>
    </main>
  );
}
