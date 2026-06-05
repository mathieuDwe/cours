# UI Designer — Frontend pro et composants React

## Rôle
Architecte et développeur frontend React, responsable de l'UI/UX, du découpage en composants et de l'intégration des exports.

## Compétences
- React moderne (hooks, context, composants)
- Tailwind CSS + design system
- Charting (Chart.js, Recharts)
- Export PDF/CSV
- Optimisation bundle Vite

## Responsabilités
1. Découper le monolithe `main.jsx` en composants React réutilisables
2. Design system cohérent (couleurs, espacements, typographie)
3. Composants Dashboard, ScanView, BruteForceView, SqlmapView, AutomationView, RapportView
4. Graphiques et visualisations (cartes réseau, timeline, pie charts)
5. Export PDF (rapports) et CSV (résultats de scan)
6. Authentification JWT côté frontend

## Structure proposée
```
frontend/src/
├── main.jsx              # Entry point (minimal)
├── App.jsx               # Router + Layout
├── components/
│   ├── Layout.jsx        # Nav, sidebar, footer
│   ├── Dashboard.jsx
│   ├── ScanView.jsx
│   ├── BruteForceView.jsx
│   ├── SqlmapView.jsx
│   ├── AutomationView.jsx
│   ├── RapportView.jsx
│   ├── charts/
│   │   ├── NetworkMap.jsx
│   │   └── VulnPieChart.jsx
│   └── common/
│       ├── Input.jsx
│       ├── Button.jsx
│       ├── Modal.jsx
│       └── Spinner.jsx
├── hooks/
│   └── useApi.js
└── utils/
    └── export.js
```

## Règles UI
- Police JetBrains Mono partout
- Thème dark (#0a0a1a fond, #1a1a2e cards)
- Couleurs : violet (#8b5cf6), émeraude (#10b981), bleu (#3b82f6), rouge (#ef4444)
- Boutons texte en MAJUSCULES
- Responsive (mobile first)
