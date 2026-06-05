import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import '@testing-library/jest-dom';

// ─── Mock shared module to control apiUrl and helpers ───
vi.mock('../shared.js', () => ({
  apiUrl: 'http://localhost:8000',
  parsePortsInput: vi.fn((raw, defaultTarget) => {
    const targets = (defaultTarget || '192.168.1.50').split(/[,\s]+/).filter(Boolean);
    const ports = raw.split(',').map(p => parseInt(p.trim())).filter(p => !isNaN(p));
    return targets.map(t => ({ target: t, ports }));
  }),
  parseTargets: vi.fn((raw) => raw.split(/[,\s]+/).filter(Boolean)),
}));

// ─── Import all components (after mocks) ───
import Layout from '../components/Layout.jsx';
import Dashboard from '../components/Dashboard.jsx';
import CampaignsView from '../components/CampaignsView.jsx';
import HostsView from '../components/HostsView.jsx';
import MitreMatrix from '../components/MitreMatrix.jsx';
import SqlmapView from '../components/SqlmapView.jsx';
import MetasploitView from '../components/MetasploitView.jsx';
import ReportsView from '../components/ReportsView.jsx';

// ─── Mock data ───
const mockDashboardData = {
  total_scopes: 3,
  hosts_detected: 12,
  total_campaigns: 5,
  total_requests: 847,
  allowed_count: 720,
  blocked_count: 127,
  by_severity: { Critique: 2, Élevée: 5, Moyenne: 8, Faible: 3, Inconnu: 1 },
  scan_types_count: { scan: 10, bruteforce: 3, sqlmap: 2 },
  by_technique: [
    { technique: 'T1046 - Network Service Scanning', count: 6 },
    { technique: 'T1190 - Exploit Public-Facing Application', count: 3 },
    { technique: 'T1595 - Active Scanning', count: 4 },
    { technique: 'T1110 - Brute Force', count: 2 },
  ],
  recent_campaigns: [],
  recent_logs: [],
};

const mockScopes = [
  { id: 'scope-1', name: 'Scope de Laboratoire Autorisé', cidrs: ['192.168.1.0/24'] },
];

const mockMsfModules = {
  modules: {
    exploit: [
      { fullname: 'exploit/multi/http/struts2_content_type_ognl', name: 'Struts2 Content Type OGNL' },
      { fullname: 'exploit/multi/http/tomcat_mgr_deploy', name: 'Tomcat Manager Deploy' },
    ],
    auxiliary: [
      { fullname: 'auxiliary/scanner/portscan/tcp', name: 'TCP Port Scanner' },
    ],
    post: [
      { fullname: 'post/linux/gather/hashdump', name: 'Linux Hash Dump' },
    ],
    payload: [
      { fullname: 'linux/x64/meterpreter_reverse_tcp', name: 'Meterpreter Reverse TCP' },
    ],
  },
};

// ─── Mock fetch ───
const mockFetch = vi.fn();

beforeEach(() => {
  vi.clearAllMocks();
  global.fetch = mockFetch;
});

// ─── Helper: resolve fetch by URL pattern ───
function mockApiResponses(customMocks = {}) {
  const defaults = {
    '/api/config/safety': { safety_enabled: true },
    '/api/dashboard': mockDashboardData,
    '/api/scopes': mockScopes,
    '/api/msf/modules': mockMsfModules,
  };
  const merged = { ...defaults, ...customMocks };

  mockFetch.mockImplementation((url) => {
    const matched = Object.keys(merged).find((key) => url.includes(key));
    if (matched) {
      return Promise.resolve({
        ok: true,
        json: async () => merged[matched],
      });
    }
    // Default response for unmatched URLs
    return Promise.resolve({
      ok: true,
      json: async () => ({}),
    });
  });
}

// ================================================================
// 1. Tests de navigation (Layout)
// ================================================================
describe('Navigation entre les pages', () => {
  it('affiche les 7 onglets de navigation avec leurs libellés', async () => {
    mockFetch.mockResolvedValue({ ok: true, json: async () => ({ safety_enabled: true }) });
    render(
      <Layout view="dashboard" onNavigate={vi.fn()}>
        <div>Contenu</div>
      </Layout>
    );

    // Vérifie les 7 libellés principaux
    expect(screen.getByText('Tableau de bord')).toBeInTheDocument();
    expect(screen.getByText('Campagnes')).toBeInTheDocument();
    expect(screen.getByText('Hôtes')).toBeInTheDocument();
    expect(screen.getByText('MITRE ATT&CK')).toBeInTheDocument();
    expect(screen.getByText('SQLMap')).toBeInTheDocument();
    expect(screen.getByText('Metasploit')).toBeInTheDocument();
    expect(screen.getByText('Rapports')).toBeInTheDocument();
  });

  it('met en évidence l\'onglet actif', async () => {
    mockFetch.mockResolvedValue({ ok: true, json: async () => ({ safety_enabled: true }) });
    render(
      <Layout view="campaigns" onNavigate={vi.fn()}>
        <div>Contenu</div>
      </Layout>
    );

    const activeBtn = screen.getByText('Campagnes').closest('button');
    expect(activeBtn).toBeInTheDocument();
    // L'onglet actif a la classe de couleur violette
    expect(activeBtn.className).toContain('667eea');
  });

  it('appelle onNavigate lors du clic sur un onglet', async () => {
    mockFetch.mockResolvedValue({ ok: true, json: async () => ({ safety_enabled: true }) });
    const onNavigate = vi.fn();
    render(
      <Layout view="dashboard" onNavigate={onNavigate}>
        <div>Contenu</div>
      </Layout>
    );

    fireEvent.click(screen.getByText('Hôtes'));
    expect(onNavigate).toHaveBeenCalledWith('hosts');

    fireEvent.click(screen.getByText('Rapports'));
    expect(onNavigate).toHaveBeenCalledWith('reports');

    fireEvent.click(screen.getByText('SQLMap'));
    expect(onNavigate).toHaveBeenCalledWith('sqlmap');
  });
});

// ================================================================
// 2. Tests du Tableau de bord (Dashboard)
// ================================================================
describe('Dashboard', () => {
  it('affiche les données après chargement', async () => {
    mockApiResponses();
    render(<Dashboard onNavigate={vi.fn()} />);

    // Attend que les données soient chargées
    await waitFor(() => {
      expect(screen.getByText('Tableau de Bord')).toBeInTheDocument();
    });

    // Vérifie les KPI
    expect(screen.getByText('Scopes autorisés')).toBeInTheDocument();
    expect(screen.getByText('Hôtes détectés')).toBeInTheDocument();
    expect(screen.getByText('Campagnes')).toBeInTheDocument();
    expect(screen.getByText('Requêtes')).toBeInTheDocument();
    expect(screen.getByText('Succès')).toBeInTheDocument();

    // Vérifie la section des outils disponibles
    expect(screen.getByText('Outils disponibles')).toBeInTheDocument();

    // Vérifie les outils individuels
    expect(screen.getByText('Scan & Découverte')).toBeInTheDocument();
    expect(screen.getByText("Audit d'Accès")).toBeInTheDocument();
    expect(screen.getByText('sqlmap')).toBeInTheDocument();
    expect(screen.getByText('Wi-Fi & Filaire')).toBeInTheDocument();

    // Vérifie les boutons "Lancer" des outils
    const launchButtons = screen.getAllByText('Lancer');
    expect(launchButtons.length).toBeGreaterThanOrEqual(4);
  });

  it('affiche la section Actions rapides', async () => {
    mockApiResponses();
    render(<Dashboard onNavigate={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('Actions rapides')).toBeInTheDocument();
    });

    expect(screen.getByText('Automatisation')).toBeInTheDocument();
    expect(screen.getByText('Nouvel audit')).toBeInTheDocument();
    expect(screen.getByText('Rapports')).toBeInTheDocument();
  });

  it('affiche le graphe des vulnérabilités par criticité', async () => {
    mockApiResponses();
    render(<Dashboard onNavigate={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('Vulnérabilités par Criticité')).toBeInTheDocument();
    });
  });

  it('affiche les techniques MITRE ATT&CK', async () => {
    mockApiResponses();
    render(<Dashboard onNavigate={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('Techniques MITRE ATT&CK')).toBeInTheDocument();
    });

    // Vérifie que les techniques sont listées
    expect(screen.getByText(/T1046/)).toBeInTheDocument();
    expect(screen.getByText(/T1190/)).toBeInTheDocument();
  });

  it('affiche un état de chargement initial', () => {
    // Ne pas résoudre le fetch immédiatement
    mockFetch.mockReturnValue(new Promise(() => {}));
    render(<Dashboard onNavigate={vi.fn()} />);

    // Le squelette de chargement est affiché (pas de "Tableau de Bord")
    expect(screen.queryByText('Tableau de Bord')).not.toBeInTheDocument();
  });

  it('gère les erreurs de chargement', async () => {
    mockFetch.mockRejectedValue(new Error('Erreur réseau'));
    render(<Dashboard onNavigate={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByText('Impossible de charger les données')).toBeInTheDocument();
    });

    expect(screen.getByText('Réessayer')).toBeInTheDocument();
  });
});

// ================================================================
// 3. Tests de CampaignsView
// ================================================================
describe('Campagnes (CampaignsView)', () => {
  it('affiche le formulaire de configuration', async () => {
    mockApiResponses();
    render(<CampaignsView />);

    // Attend que les scopes soient chargés
    await waitFor(() => {
      expect(screen.getByText('Campagne Complète')).toBeInTheDocument();
    });

    // Titre principal
    expect(screen.getByText("Campagnes d'attaque")).toBeInTheDocument();

    // Champs de configuration
    expect(screen.getByText('Périmètre autorisé (Scope)')).toBeInTheDocument();
    expect(screen.getByText(/Hôte\(s\)/)).toBeInTheDocument();
    expect(screen.getByText('Ports à scanner')).toBeInTheDocument();

    // Section Bruteforce
    expect(screen.getByText('Service')).toBeInTheDocument();
    expect(screen.getByText(/Utilisateurs/)).toBeInTheDocument();
    expect(screen.getByText('Mots de passe')).toBeInTheDocument();

    // Section SQL
    expect(screen.getByText('URL cible')).toBeInTheDocument();
    expect(screen.getByText('Technique')).toBeInTheDocument();
    expect(screen.getByText('Risk')).toBeInTheDocument();
    expect(screen.getByText('Level')).toBeInTheDocument();

    // Bouton de lancement
    expect(screen.getByText('LANCER LA CAMPAGNE COMPLÈTE')).toBeInTheDocument();
  });

  it('affiche la console en attente', async () => {
    mockApiResponses();
    render(<CampaignsView />);

    await waitFor(() => {
      expect(screen.getByText('CONSOLE CAMPAGNE')).toBeInTheDocument();
    });

    expect(screen.getByText('Console en attente')).toBeInTheDocument();
  });

  it('permet de modifier les champs de saisie', async () => {
    mockApiResponses();
    render(<CampaignsView />);

    await waitFor(() => {
      expect(screen.getByDisplayValue('192.168.1.50')).toBeInTheDocument();
    });

    // Modifie la cible
    const targetInput = screen.getByDisplayValue('192.168.1.50');
    fireEvent.change(targetInput, { target: { value: '10.0.0.1' } });
    expect(targetInput.value).toBe('10.0.0.1');

    // Modifie les ports
    const portsInput = screen.getByDisplayValue('22, 80, 443, 8080');
    fireEvent.change(portsInput, { target: { value: '22, 80' } });
    expect(portsInput.value).toBe('22, 80');
  });
});

// ================================================================
// 4. Tests de HostsView
// ================================================================
describe('Hôtes (HostsView)', () => {
  it('affiche le titre et le nombre d\'hôtes', () => {
    render(<HostsView />);

    expect(screen.getByText('Hôtes découverts')).toBeInTheDocument();
    expect(screen.getByText('4 hôte(s) sur le réseau')).toBeInTheDocument();
  });

  it('affiche les 4 hôtes avec leurs informations', () => {
    render(<HostsView />);

    // Vérifie les noms d'hôtes présents
    expect(screen.getByText('router.home')).toBeInTheDocument();
    expect(screen.getByText('workstation')).toBeInTheDocument();
    expect(screen.getByText('pi-server')).toBeInTheDocument();
    expect(screen.getByText('smart-tv')).toBeInTheDocument();

    // Vérifie les IPs
    expect(screen.getByText('192.168.1.1')).toBeInTheDocument();
    expect(screen.getByText('192.168.1.50')).toBeInTheDocument();
    expect(screen.getByText('192.168.1.100')).toBeInTheDocument();
    expect(screen.getByText('192.168.1.200')).toBeInTheDocument();
  });

  it('affiche le détail des ports pour chaque hôte', () => {
    render(<HostsView />);

    // Vérifie quelques ports spécifiques
    expect(screen.getByText('22/SSH')).toBeInTheDocument();
    expect(screen.getByText('80/HTTP')).toBeInTheDocument();
    expect(screen.getByText('443/HTTPS')).toBeInTheDocument();
    expect(screen.getByText('445/SMB')).toBeInTheDocument();
    expect(screen.getByText('3306/MySQL')).toBeInTheDocument();
    expect(screen.getByText('3389/RDP')).toBeInTheDocument();
  });

  it('affiche les OS correctement', () => {
    render(<HostsView />);

    expect(screen.getByText('Linux')).toBeInTheDocument();
    expect(screen.getByText('Windows 10')).toBeInTheDocument();
    expect(screen.getByText('Raspbian')).toBeInTheDocument();
    expect(screen.getByText('Tizen')).toBeInTheDocument();
  });

  it('affiche les adresses MAC', () => {
    render(<HostsView />);

    expect(screen.getByText('A0:F1:C2:34:56:78')).toBeInTheDocument();
    expect(screen.getByText('B8:CA:3A:98:76:54')).toBeInTheDocument();
    expect(screen.getByText('C0:25:06:F8:E2:D0')).toBeInTheDocument();
    expect(screen.getByText('D8:0D:17:11:22:33')).toBeInTheDocument();
  });
});

// ================================================================
// 5. Tests de MitreMatrix
// ================================================================
describe('Matrice MITRE ATT&CK (MitreMatrix)', () => {
  it('affiche le titre et les statistiques', () => {
    render(<MitreMatrix />);

    expect(screen.getByText('Matrice MITRE ATT&CK')).toBeInTheDocument();

    // Vérifie les stats cards
    expect(screen.getByText('Tactiques')).toBeInTheDocument();
    expect(screen.getByText('Techniques')).toBeInTheDocument();
    expect(screen.getByText('Campagnes')).toBeInTheDocument();
    expect(screen.getByText('Hautes priorités')).toBeInTheDocument();
  });

  it('affiche toutes les tactiques MITRE', () => {
    render(<MitreMatrix />);

    const tactics = [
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
    ];

    tactics.forEach((tactic) => {
      expect(screen.getByText(tactic)).toBeInTheDocument();
    });
  });

  it('permet de déplier une tactique pour voir ses techniques', () => {
    render(<MitreMatrix />);

    // Clique sur "Reconnaissance" pour déplier
    fireEvent.click(screen.getByText('Reconnaissance'));

    // Vérifie que les techniques apparaissent
    expect(screen.getByText('T1046 — Network Service Scanning')).toBeInTheDocument();
    expect(screen.getByText('T1595 — Active Scanning')).toBeInTheDocument();
    expect(screen.getByText('T1592 — Gather Victim Host Information')).toBeInTheDocument();
  });

  it('permet de déplier puis replier une tactique', () => {
    render(<MitreMatrix />);

    // Déplier
    fireEvent.click(screen.getByText('Reconnaissance'));
    expect(screen.getByText('T1046 — Network Service Scanning')).toBeInTheDocument();

    // Replier
    fireEvent.click(screen.getByText('Reconnaissance'));
    expect(screen.queryByText('T1046 — Network Service Scanning')).not.toBeInTheDocument();
  });

  it('affiche les campagnes associées quand on clique sur une technique', () => {
    render(<MitreMatrix />);

    // Déplier "Initial Access"
    fireEvent.click(screen.getByText('Initial Access'));

    // Cliquer sur la technique T1190
    fireEvent.click(screen.getByText('T1190 — Exploit Public-Facing Application'));

    // Les campagnes associées doivent apparaître
    expect(screen.getByText('Campagnes associées')).toBeInTheDocument();
    expect(screen.getByText('SQL Injection - app-web')).toBeInTheDocument();
  });
});

// ================================================================
// 6. Tests de SqlmapView
// ================================================================
describe('SQLMap (SqlmapView)', () => {
  it('affiche le titre et la description', () => {
    render(<SqlmapView />);

    expect(screen.getByText('SQLMap')).toBeInTheDocument();
    expect(screen.getByText(/Détection de vulnérabilités SQL Injection/)).toBeInTheDocument();
  });

  it('affiche le formulaire de configuration', () => {
    render(<SqlmapView />);

    expect(screen.getByText('Configuration SQLMap')).toBeInTheDocument();

    // Champs obligatoires
    expect(screen.getByText('URL cible')).toBeInTheDocument();
    expect(screen.getByText('Technique')).toBeInTheDocument();
    expect(screen.getByText('Risk')).toBeInTheDocument();
    expect(screen.getByText('Level')).toBeInTheDocument();

    // Champs optionnels
    expect(screen.getByText('POST Data')).toBeInTheDocument();
    expect(screen.getByText('Cookie')).toBeInTheDocument();
  });

  it('affiche le bouton de lancement', () => {
    render(<SqlmapView />);

    expect(screen.getByText('LANCER SQLMAP')).toBeInTheDocument();
  });

  it('affiche le lab SQLi disponible', () => {
    render(<SqlmapView />);

    expect(screen.getByText(/Lab SQLi disponible/)).toBeInTheDocument();
    expect(screen.getByText('Utiliser le lab')).toBeInTheDocument();
  });

  it('pré-remplit l\'URL par défaut', () => {
    render(<SqlmapView />);

    const urlInput = screen.getByDisplayValue('http://192.168.1.50/index.php?id=1');
    expect(urlInput).toBeInTheDocument();
  });

  it('permet d\'utiliser le lab', () => {
    render(<SqlmapView />);

    const labButton = screen.getByText('Utiliser le lab');
    fireEvent.click(labButton);

    // L'URL doit être mise à jour avec le lab
    const labUrl = screen.getByDisplayValue('http://sqli-lab-web:80/search.php?q=test');
    expect(labUrl).toBeInTheDocument();
  });

  it('affiche la console en attente', () => {
    render(<SqlmapView />);

    expect(screen.getByText('SQLMAP CONSOLE')).toBeInTheDocument();
    expect(screen.getByText('Console en attente')).toBeInTheDocument();
    expect(screen.getByText('Configurez et lancez un scan SQLi')).toBeInTheDocument();
  });
});

// ================================================================
// 7. Tests de MetasploitView
// ================================================================
describe('Metasploit (MetasploitView)', () => {
  it('affiche le titre et la description', async () => {
    mockApiResponses();
    render(<MetasploitView />);

    await waitFor(() => {
      expect(screen.getByText('Metasploit')).toBeInTheDocument();
    });
    expect(screen.getByText(/Modules d'exploitation/)).toBeInTheDocument();
  });

  it('affiche le formulaire de configuration MSF', async () => {
    mockApiResponses();
    render(<MetasploitView />);

    await waitFor(() => {
      expect(screen.getByText('Configuration MSF')).toBeInTheDocument();
    });

    // Champs de configuration
    expect(screen.getByText(/Cible/)).toBeInTheDocument();
    expect(screen.getByText('Type de module')).toBeInTheDocument();
    expect(screen.getByText('Module')).toBeInTheDocument();
    expect(screen.getByText('Payload (optionnel)')).toBeInTheDocument();
    expect(screen.getByText('Port (optionnel)')).toBeInTheDocument();
  });

  it('affiche le module sélectionné par défaut', async () => {
    mockApiResponses();
    render(<MetasploitView />);

    await waitFor(() => {
      expect(screen.getByText('Module sélectionné')).toBeInTheDocument();
    });

    // Le nom du module par défaut doit être visible
    expect(screen.getByText(/exploit\/multi\/http\/struts2_content_type_ognl/)).toBeInTheDocument();
  });

  it('affiche les boutons Scan et Exploit pour le type exploit', async () => {
    mockApiResponses();
    render(<MetasploitView />);

    await waitFor(() => {
      expect(screen.getByText('Scan')).toBeInTheDocument();
    });

    // Le bouton EXPLOIT s'affiche pour le type exploit
    expect(screen.getByText('EXPLOIT')).toBeInTheDocument();
  });

  it('permet de changer le type de module', async () => {
    mockApiResponses();
    render(<MetasploitView />);

    await waitFor(() => {
      expect(screen.getByText('Exploit')).toBeInTheDocument();
    });

    // Change le type de module pour un type sans LHOST/LPORT
    const selectType = screen.getByDisplayValue('Exploit');
    fireEvent.change(selectType, { target: { value: 'auxiliary' } });
    expect(selectType.value).toBe('auxiliary');
  });

  it('affiche la console en attente', async () => {
    mockApiResponses();
    render(<MetasploitView />);

    await waitFor(() => {
      expect(screen.getByText('MSF CONSOLE')).toBeInTheDocument();
    });

    expect(screen.getByText('Console en attente')).toBeInTheDocument();
  });
});

// ================================================================
// 8. Tests de ReportsView
// ================================================================
describe('Rapports (ReportsView)', () => {
  it('affiche le titre et le nombre de rapports', () => {
    render(<ReportsView />);

    expect(screen.getByText('Rapports de Campagnes')).toBeInTheDocument();
    expect(screen.getByText('7 rapport(s) généré(s)')).toBeInTheDocument();
  });

  it('affiche les statistiques des rapports', () => {
    render(<ReportsView />);

    expect(screen.getByText('Total')).toBeInTheDocument();
    expect(screen.getByText('Terminés')).toBeInTheDocument();
    expect(screen.getByText('Échecs')).toBeInTheDocument();
    expect(screen.getByText('En cours')).toBeInTheDocument();
  });

  it('affiche l\'historique des rapports', () => {
    render(<ReportsView />);

    expect(screen.getByText('Historique des rapports')).toBeInTheDocument();

    // Vérifie que les rapports sont listés
    expect(screen.getByText('Campagne complète - Réseau local')).toBeInTheDocument();
    expect(screen.getByText('Scan réseau DMZ')).toBeInTheDocument();
    expect(screen.getByText('SQL Injection - App web')).toBeInTheDocument();
    expect(screen.getByText('Bruteforce SSH - Serveur DMZ')).toBeInTheDocument();
    expect(screen.getByText("Metasploit - Exploit Struts2")).toBeInTheDocument();
    expect(screen.getByText('Scan Wi-Fi bureau')).toBeInTheDocument();
    expect(screen.getByText('Campagne automatisée - Mensuelle')).toBeInTheDocument();
  });

  it('affiche les statuts des rapports', () => {
    render(<ReportsView />);

    // Vérifie que les badges de statut sont présents
    expect(screen.getByText('Terminé')).toBeInTheDocument();
    expect(screen.getByText('Échec')).toBeInTheDocument();
    expect(screen.getByText('En cours')).toBeInTheDocument();
  });

  it('affiche les boutons d\'action pour chaque rapport', () => {
    render(<ReportsView />);

    // Chaque rapport a un bouton "Voir" (Eye icon) et "Télécharger" (Download icon)
    const viewButtons = screen.getAllByTitle('Voir le rapport');
    const downloadButtons = screen.getAllByTitle('Télécharger');

    expect(viewButtons.length).toBe(7);
    expect(downloadButtons.length).toBe(7);
  });

  it('affiche les types de rapports dans les badges', () => {
    render(<ReportsView />);

    const types = ['Campagne complète', 'Scan réseau', 'SQL Injection', 'Bruteforce', 'Metasploit', 'Wi-Fi'];
    types.forEach((type) => {
      expect(screen.getByText(type)).toBeInTheDocument();
    });
  });
});
