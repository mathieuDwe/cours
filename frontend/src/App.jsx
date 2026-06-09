import React, { useState } from 'react';
import { AuthProvider, useAuth } from './components/AuthContext.jsx';
import Layout from './components/Layout.jsx';
import Dashboard from './components/Dashboard.jsx';
import AuditView from './components/AuditView.jsx';
import AutomationView from './components/AutomationView.jsx';
import CampaignsView from './components/CampaignsView.jsx';
import HostsView from './components/HostsView.jsx';
import MitreMatrix from './components/MitreMatrix.jsx';
import SqlmapView from './components/SqlmapView.jsx';
import MetasploitView from './components/MetasploitView.jsx';
import ReportsView from './components/ReportsView.jsx';
import ErrorBoundary from './components/ErrorBoundary.jsx';
import LabStatus from './components/LabStatus.jsx';
import LabView from './components/LabView.jsx';
import LoginView from './components/LoginView.jsx';
import SessionLock from './components/SessionLock.jsx';
import ProfileView from './components/ProfileView.jsx';
import AuthorizationsView from './components/AuthorizationsView.jsx';

/* ─── MainApp: View Switcher with Auth Guard ─── */
function MainApp() {
  const [view, setView] = useState('dashboard');
  const [initialMode, setInitialMode] = useState(null);
  const { isAuthenticated, loading, locked } = useAuth();

  const handleNavigate = (targetView, mode) => {
    setView(targetView);
    if (mode) setInitialMode(mode);
    else setInitialMode(null);
  };

  // Loading state (session restore in progress)
  if (loading) {
    return (
      <div className="min-h-screen bg-black flex items-center justify-center">
        <div className="text-[#00ff41] text-sm font-mono tracking-wider">
          INITIALISATION...
        </div>
      </div>
    );
  }

  // Not authenticated — show login
  if (!isAuthenticated) {
    return <LoginView onLogin={() => {}} />;
  }

  // Session locked — show lock screen
  if (locked) {
    return <SessionLock />;
  }

  // Authenticated — show the app
  return (
    <ErrorBoundary>
      <Layout view={view} onNavigate={handleNavigate}>
        {view === 'dashboard' && <Dashboard onNavigate={handleNavigate} />}
        {view === 'campaigns' && <CampaignsView />}
        {view === 'hosts' && <HostsView />}
        {view === 'mitre' && <MitreMatrix />}
        {view === 'sqlmap' && <SqlmapView />}
        {view === 'metasploit' && <MetasploitView />}
        {view === 'reports' && <ReportsView />}
        {view === 'automation' && <AutomationView />}
        {view === 'profile' && <ProfileView />}
        {view === 'authorizations' && <AuthorizationsView />}
        {view === 'lab' && <LabView onNavigate={handleNavigate} />}
        {(view === 'audit' || view === 'scan' || view === 'ip' || view === 'vuln' || view === 'bruteforce' || view === 'wifi') && <AuditView initialMode={initialMode} />}

        <LabStatus />
      </Layout>
    </ErrorBoundary>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <MainApp />
    </AuthProvider>
  );
}
