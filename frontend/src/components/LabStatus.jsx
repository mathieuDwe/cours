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
      <div className="cyber-card flex items-center gap-1.5 px-3 py-1.5">
        <div className="cyber-spinner !w-3 !h-3 !border-2" />
        <span className="text-[#606060] text-xs uppercase tracking-wider">Lab...</span>
      </div>
    );
  }

  if (status.running) {
    return (
      <div className="cyber-card flex items-center gap-1.5 px-3 py-1.5" title={`${status.url} - ${status.type}`}>
        <span className="relative flex h-2 w-2">
          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#00ff41] opacity-75" />
          <span className="relative inline-flex rounded-full h-2 w-2 bg-[#00ff41]" />
        </span>
        <span className="text-[#00ff41] text-xs font-semibold uppercase tracking-wider">Lab actif</span>
      </div>
    );
  }

  return (
    <div className="cyber-card flex items-center gap-1.5 px-3 py-1.5" title={status.error || 'Lab inaccessible'}>
      <span className="relative flex h-2 w-2">
        <span className="relative inline-flex rounded-full h-2 w-2 bg-[#ff0040]" />
      </span>
      <span className="text-[#ff0040] text-xs font-semibold uppercase tracking-wider">Lab arrete</span>
    </div>
  );
}
