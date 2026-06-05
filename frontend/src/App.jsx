import React, { useState } from 'react';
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

/* ─── Root: View Switcher (7 pages) ─── */
function Root() {
  const [view, setView] = useState('dashboard');
  const [initialMode, setInitialMode] = useState(null);

  const handleNavigate = (targetView, mode) => {
    setView(targetView);
    if (mode) setInitialMode(mode);
    else setInitialMode(null);
  };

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
        {view === 'audit' && <AuditView initialMode={initialMode} />}
        {view === 'automation' && <AutomationView />}
      </Layout>
    </ErrorBoundary>
  );
}

export default Root;
