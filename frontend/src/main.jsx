import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import './index.css';

// ─── Global error handlers to catch async/react crashes ───
window.onerror = (msg, url, line, col, err) => {
  console.error('[GLOBAL ERROR]', msg, err);
  const root = document.getElementById('root');
  if (root) {
    root.innerHTML = `
      <div style="min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#1e3c72 0%,#2a5298 100%);color:#333;font-family:'Segoe UI',Tahoma,Geneva,Verdana,sans-serif;padding:20px;">
        <div style="max-width:500px;text-align:center;background:#fff;border-radius:16px;padding:40px;box-shadow:0 8px 32px rgba(0,0,0,0.15);">
          <div style="width:64px;height:64px;margin:0 auto 20px;border-radius:16px;background:linear-gradient(135deg,#fa709a,#fee140);display:flex;align-items:center;justify-content:center;">
            <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2"><path d="M12 9v4M12 17h.01"/><path d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10z"/></svg>
          </div>
          <h2 style="font-size:20px;margin-bottom:8px;color:#1e3c72;font-weight:700;">Erreur applicative</h2>
          <p style="font-size:14px;color:#666;margin-bottom:20px;">Un problème est survenu.</p>
          <div style="background:#f8f9fa;border:1px solid #e9ecef;border-radius:12px;padding:16px;margin-bottom:20px;text-align:left;font-size:12px;color:#dc3545;font-family:'JetBrains Mono',monospace;word-break:break-all;">${(err?.message || msg || 'Erreur inconnue').toString().replace(/</g, '&lt;')}</div>
          <button onclick="location.reload()" style="padding:12px 32px;border-radius:5px;background:linear-gradient(135deg,#667eea,#764ba2);color:#fff;border:none;cursor:pointer;font-family:'Segoe UI',sans-serif;font-size:14px;font-weight:600;box-shadow:0 4px 8px rgba(102,126,234,0.3);">Recharger la page</button>
        </div>
      </div>
    `;
  }
};

window.addEventListener('unhandledrejection', (event) => {
  console.error('[UNHANDLED PROMISE]', event.reason);
  window.onerror?.(event.reason?.message || 'Unhandled Promise Rejection', null, null, null, event.reason);
});

// ─── Mount React ───
createRoot(document.getElementById('root')).render(<App />);
