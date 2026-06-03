import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { ShieldCheck, Server, Activity, FileText } from 'lucide-react';
import './index.css';

const apiUrl = import.meta.env.VITE_API_URL || 'http://localhost:8000';

function App() {
  const [safety, setSafety] = useState(null);
  useEffect(() => {
    fetch(`${apiUrl}/api/config/safety`).then((r) => r.json()).then(setSafety).catch(() => setSafety(null));
  }, []);

  const cards = [
    ['Campagnes', 'Préparer et lancer des workflows autorisés', Activity],
    ['Actifs', 'Inventaire des hôtes et services exposés', Server],
    ['MITRE & CVE', 'Corrélation théorique sans exploitation active', ShieldCheck],
    ['Rapports', 'Exports JSON/CSV et historique des audits', FileText],
  ];

  return <main className="min-h-screen p-8">
    <section className="mx-auto max-w-6xl">
      <p className="text-cyan-300 font-semibold">Network Lab Analyzer</p>
      <h1 className="mt-3 text-4xl font-bold">Découverte et analyse réseau en audit autorisé</h1>
      <p className="mt-4 max-w-3xl text-slate-300">Plateforme Dockerisée FastAPI, MongoDB et Tailwind CSS. La Phase 2 est désactivée par défaut et tout scan doit rester dans un périmètre autorisé.</p>
      <div className="mt-8 grid gap-4 md:grid-cols-4">
        {cards.map(([title, text, Icon]) => <article key={title} className="rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-xl">
          <Icon className="h-8 w-8 text-cyan-300" />
          <h2 className="mt-4 font-semibold">{title}</h2>
          <p className="mt-2 text-sm text-slate-400">{text}</p>
        </article>)}
      </div>
      <section className="mt-8 rounded-2xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-xl font-semibold">Garde-fous actifs</h2>
        <pre className="mt-4 overflow-auto rounded-xl bg-slate-950 p-4 text-sm text-cyan-100">{JSON.stringify(safety, null, 2) || 'Chargement...'}</pre>
      </section>
    </section>
  </main>;
}

createRoot(document.getElementById('root')).render(<App />);
