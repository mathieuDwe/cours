import React, { useState } from 'react';
import { Lock, Unlock, AlertTriangle } from 'lucide-react';
import { useAuth } from './AuthContext.jsx';

export default function SessionLock() {
  const { unlock, user, logout } = useAuth();
  const [password, setPassword] = useState('');
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleUnlock = async (e) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    // Simulate slight delay for UX
    setTimeout(() => {
      unlock(password);
      setLoading(false);
    }, 500);
  };

  return (
    <div className="fixed inset-0 z-[9999] bg-black/95 backdrop-blur-xl flex items-center justify-center">
      <div className="bg-black/90 border border-[#00ff41]/20 rounded-lg p-8 max-w-sm w-full mx-4 shadow-[0_0_60px_rgba(0,255,65,0.08)]">
        <div className="text-center mb-6">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-full border-2 border-[#00ff41]/30 mb-4">
            <Lock className="h-8 w-8 text-[#00ff41]" />
          </div>
          <h2 className="text-lg font-bold text-[#00ff41] tracking-[0.2em] uppercase">SESSION VERROUILLEE</h2>
          <p className="text-[10px] text-[#004d00] mt-1 tracking-wider">
            {user?.username?.toUpperCase() || 'ANALYSTE'}
          </p>
        </div>

        <form onSubmit={handleUnlock} className="space-y-4">
          <div>
            <label className="block text-[9px] text-[#004d00] tracking-[0.2em] uppercase mb-1">
              Mot de passe pour déverrouiller
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full bg-black border border-[#00ff41]/20 rounded px-3 py-2.5 text-[13px] text-[#00ff41] font-mono outline-none focus:border-[#00ff41]/60"
              placeholder="••••••••"
              autoFocus
              required
            />
          </div>

          {error && (
            <div className="flex items-center gap-2 text-[11px] text-[#ff0040]">
              <AlertTriangle className="h-3.5 w-3.5" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex gap-2">
            <button
              type="submit"
              disabled={loading}
              className="flex-1 flex items-center justify-center gap-2 bg-[#00ff41]/10 border border-[#00ff41]/40 rounded px-4 py-2.5 text-[11px] font-bold text-[#00ff41] tracking-[0.2em] uppercase hover:bg-[#00ff41]/20 transition-all"
            >
              <Unlock className="h-4 w-4" />
              {loading ? '...' : 'DEVERROUILLER'}
            </button>
            <button
              type="button"
              onClick={logout}
              className="px-4 py-2.5 border border-[#ff0040]/40 rounded text-[11px] text-[#ff0040] hover:bg-[#ff0040]/10 transition-all uppercase tracking-wider"
            >
              QUITTER
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
