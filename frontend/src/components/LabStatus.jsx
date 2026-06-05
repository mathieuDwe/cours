import React, { useEffect, useState } from 'react';

export default function LabStatus() {
  const [status, setStatus] = useState(null);

  useEffect(() => {
    let cancelled = false;
    const check = () => {
      fetch(`${import.meta.env.VITE_API_URL || 'http://localhost:8000'}/api/lab/status`)
        .then(r => r.json())
        .then(d => { if (!cancelled) setStatus(d); })
        .catch(() => { if (!cancelled) setStatus(null); });
    };
    check();
    const interval = setInterval(check, 30000);
    return () => { cancelled = true; clearInterval(interval); };
  }, []);

  if (status === null) {
    return (
      <div className="flex items-center gap-1.5 bg-[#e9ecef] rounded-xl px-3 py-1.5 text-xs text-[#666]">
        <div className="spinner !w-3 !h-3 !border-2" />
        Lab...
      </div>
    );
  }

  if (status.running) {
    return (
      <div className="flex items-center gap-1.5 bg-[#d4edda] border border-[#c3e6cb] rounded-xl px-3 py-1.5 text-xs shadow-sm" title={`${status.url} — ${status.type}`}>
        <span className="relative flex h-2 w-2">
          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#28a745] opacity-75" />
          <span className="relative inline-flex rounded-full h-2 w-2 bg-[#28a745]" />
        </span>
        <span className="text-[#155724] font-semibold">Lab actif</span>
      </div>
    );
  }

  return (
    <div className="flex items-center gap-1.5 bg-[#f8d7da] border border-[#f5c6cb] rounded-xl px-3 py-1.5 text-xs shadow-sm" title={status.error || 'Lab inaccessible'}>
      <span className="relative flex h-2 w-2">
        <span className="relative inline-flex rounded-full h-2 w-2 bg-[#dc3545]" />
      </span>
      <span className="text-[#721c24] font-semibold">Lab arrêté</span>
    </div>
  );
}
