import React, { useRef, useEffect } from 'react';
import { Terminal } from 'lucide-react';

export default function LogViewer({
  logs = [],
  isRunning = false,
  progress = 0,
  emptyMessage = 'Aucune tâche active.',
  title = 'CONSOLE',
  accentColor = 'text-[#667eea]',
  height = 'h-[320px]',
  logClass = () => 'text-slate-200',
}) {
  const logsEndRef = useRef(null);

  useEffect(() => {
    logsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  return (
    <div className={`rounded-2xl border border-[#e9ecef] bg-[#1a1a2e] overflow-hidden flex flex-col shadow-sm ${height}`}>
      <div className="border-b border-white/[0.06] bg-[#1a1a2e]/90 px-5 py-3 flex justify-between items-center">
        <span className="text-xs font-mono font-semibold text-slate-400 flex items-center gap-2">
          <Terminal className={`h-3.5 w-3.5 ${accentColor}`} /> {title}
        </span>
        <div className="flex gap-2">
          <span className="h-2.5 w-2.5 rounded-full bg-rose-500/30 border border-rose-500/40" />
          <span className="h-2.5 w-2.5 rounded-full bg-amber-500/30 border border-amber-500/40" />
          <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/30 border border-emerald-500/40" />
        </div>
      </div>
      <div className="p-4 flex-1 overflow-y-auto bg-[#1a1a2e] font-mono text-xs space-y-2">
        {logs.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-slate-600 gap-2">
            <Terminal className="h-8 w-8 opacity-30" />
            <p className="text-sm">{emptyMessage}</p>
          </div>
        ) : logs.map((log, idx) => (
          <div key={idx} className={`terminal-line ${logClass(log.text)} text-[11px]`}>
            <span className="text-slate-600 mr-2">[{log.ts}]</span>{log.text}
          </div>
        ))}
        <div ref={logsEndRef} />
      </div>
      {isRunning && (
        <div className="mx-4 mb-4">
          <div className="progress-bar"><div className="progress-bar-fill" style={{ width: `${progress}%` }} /></div>
        </div>
      )}
    </div>
  );
}
