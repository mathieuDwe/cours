import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import './index.css';

// ─── Global error handler — Matrix style ───
window.onerror = (msg, url, line, col, err) => {
  console.error('[SYSTEM::CRASH]', msg, err);
  const root = document.getElementById('root');
  if (root) {
    root.innerHTML = `
      <div style="min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0a0a;color:#ff0040;font-family:'JetBrains Mono',monospace;padding:20px;">
        <div style="max-width:500px;text-align:center;border:1px solid rgba(255,0,64,0.3);background:rgba(10,10,10,0.95);padding:40px;border-radius:4px;">
          <div style="width:64px;height:64px;margin:0 auto 20px;border:2px solid #ff0040;display:flex;align-items:center;justify-content:center;border-radius:2px;">
            <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#ff0040" stroke-width="2"><path d="M12 9v4M12 17h.01"/><path d="M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10z"/></svg>
          </div>
          <h2 style="font-size:16px;margin-bottom:8px;color:#ff0040;font-weight:700;letter-spacing:2px;text-transform:uppercase;">System::FATAL</h2>
          <p style="font-size:12px;color:#606060;margin-bottom:20px;">Une erreur critique est survenue.</p>
          <div style="background:#050505;border:1px solid rgba(255,0,64,0.2);padding:16px;margin-bottom:20px;text-align:left;font-size:11px;color:#ff0040;word-break:break-all;">${(err?.message || msg || 'Erreur inconnue').toString().replace(/</g, '&lt;')}</div>
          <button onclick="location.reload()" style="padding:12px 32px;background:transparent;border:1px solid #ff0040;color:#ff0040;cursor:pointer;font-family:'JetBrains Mono',monospace;font-size:12px;letter-spacing:1px;text-transform:uppercase;transition:all 0.3s;"
            onmouseover="this.style.background='rgba(255,0,64,0.1)'" onmouseout="this.style.background='transparent'">REBOOT SYSTEM</button>
        </div>
      </div>
    `;
  }
};

window.addEventListener('unhandledrejection', (event) => {
  console.error('[SYSTEM::PROMISE::FAIL]', event.reason);
  window.onerror?.(event.reason?.message || 'Unhandled Promise Rejection', null, null, null, event.reason);
});

createRoot(document.getElementById('root')).render(<App />);
