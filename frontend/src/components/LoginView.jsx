import React, { useState } from 'react';
import { LogIn, User, Lock, Shield, Eye, EyeOff, AlertTriangle, Loader2 } from 'lucide-react';
import { useAuth } from './AuthContext.jsx';
import MatrixRain from './Common/MatrixRain.jsx';

export default function LoginView({ onLogin }) {
  const { login, register } = useAuth();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('admin');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [isRegister, setIsRegister] = useState(false);
  const [fullName, setFullName] = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (isRegister) {
        await register(username, password, fullName);
      } else {
        await login(username, password);
      }
      if (onLogin) onLogin();
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-black font-mono relative overflow-hidden flex items-center justify-center">
      <MatrixRain color="#00ff41" secondaryColor="#003b00" />

      {/* Scan line effect */}
      <div className="fixed inset-0 pointer-events-none z-10 opacity-[0.03]"
        style={{
          background: 'repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,255,65,0.1) 2px, rgba(0,255,65,0.1) 4px)',
        }}
      />

      <div className="relative z-20 w-full max-w-md px-4">
        {/* Logo */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-lg border border-[#00ff41]/30 bg-black/50 mb-4">
            <Shield className="h-8 w-8 text-[#00ff41]" />
          </div>
          <h1 className="text-2xl font-bold text-[#00ff41] tracking-[0.3em] uppercase">CYBEROS</h1>
          <p className="text-[10px] text-[#004d00] tracking-[0.2em] uppercase mt-1">OSINT Intelligence Platform</p>
        </div>

        {/* Login Card */}
        <div className="bg-black/80 backdrop-blur-xl border border-[#00ff41]/20 rounded-lg p-8 shadow-[0_0_40px_rgba(0,255,65,0.05)]">
          <div className="flex items-center gap-2 mb-6">
            <div className="h-px flex-1 bg-gradient-to-r from-transparent to-[#00ff41]/20" />
            <span className="text-[10px] text-[#00ff41] tracking-[0.3em] uppercase font-bold">
              {isRegister ? 'INSCRIPTION' : 'AUTHENTIFICATION'}
            </span>
            <div className="h-px flex-1 bg-gradient-to-l from-transparent to-[#00ff41]/20" />
          </div>

          <form onSubmit={handleSubmit} className="space-y-5">
            {isRegister && (
              <div>
                <label className="block text-[9px] text-[#004d00] tracking-[0.2em] uppercase mb-1.5">
                  Nom complet
                </label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full bg-black border border-[#00ff41]/20 rounded px-3 py-2.5 text-[13px] text-[#00ff41] font-mono outline-none transition-colors focus:border-[#00ff41]/60 focus:shadow-[0_0_10px_rgba(0,255,65,0.1)]"
                  placeholder="Analyste"
                />
              </div>
            )}

            <div>
              <label className="block text-[9px] text-[#004d00] tracking-[0.2em] uppercase mb-1.5">
                <User className="h-3 w-3 inline mr-1" />
                Identifiant
              </label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full bg-black border border-[#00ff41]/20 rounded px-3 py-2.5 text-[13px] text-[#00ff41] font-mono outline-none transition-colors focus:border-[#00ff41]/60 focus:shadow-[0_0_10px_rgba(0,255,65,0.1)]"
                placeholder="admin"
                required
                autoFocus
              />
            </div>

            <div>
              <label className="block text-[9px] text-[#004d00] tracking-[0.2em] uppercase mb-1.5">
                <Lock className="h-3 w-3 inline mr-1" />
                Mot de passe
              </label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full bg-black border border-[#00ff41]/20 rounded px-3 py-2.5 text-[13px] text-[#00ff41] font-mono outline-none transition-colors focus:border-[#00ff41]/60 focus:shadow-[0_0_10px_rgba(0,255,65,0.1)] pr-10"
                  placeholder="••••••••"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#004d00] hover:text-[#00ff41]/60 transition-colors"
                  tabIndex={-1}
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {error && (
              <div className="flex items-center gap-2 text-[11px] text-[#ff0040] bg-[#ff0040]/5 border border-[#ff0040]/20 rounded px-3 py-2">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full flex items-center justify-center gap-2 bg-[#00ff41]/10 border border-[#00ff41]/40 rounded px-4 py-3 text-[11px] font-bold text-[#00ff41] tracking-[0.2em] uppercase transition-all duration-200 hover:bg-[#00ff41]/20 hover:shadow-[0_0_20px_rgba(0,255,65,0.15)] disabled:opacity-40 disabled:cursor-not-allowed"
            >
              {loading ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <LogIn className="h-4 w-4" />
              )}
              {loading ? 'CONNEXION...' : isRegister ? 'CREER UN COMPTE' : 'SE CONNECTER'}
            </button>
          </form>

          <div className="mt-6 text-center">
            <button
              type="button"
              onClick={() => { setIsRegister(!isRegister); setError(null); }}
              className="text-[10px] text-[#004d00] hover:text-[#00ff41]/60 transition-colors tracking-wider uppercase"
            >
              {isRegister ? 'DEJA UN COMPTE ? CONNECTEZ-VOUS' : 'NOUVEAU ? CREER UN COMPTE'}
            </button>
          </div>

          <div className="mt-4 pt-4 border-t border-[#00ff41]/10">
            <p className="text-[8px] text-[#003300] text-center tracking-wider">
              DEFAULT CREDENTIALS: admin / admin
            </p>
          </div>
        </div>

        <p className="text-center mt-6 text-[8px] text-[#003300] tracking-[0.3em] uppercase">
          SYS::SECURE v3.0 :: AUTHORIZED PERSONNEL ONLY
        </p>
      </div>
    </div>
  );
}
