import React, { useState } from 'react';
import { User, Lock, Save, AlertTriangle, CheckCircle, Eye, EyeOff, Loader2, Shield, Key } from 'lucide-react';
import { useAuth } from './AuthContext.jsx';
import { apiUrl } from '../shared.js';

export default function ProfileView() {
  const { user, token, logout } = useAuth();

  // ─── Change username form ───
  const [newUsername, setNewUsername] = useState('');
  const [passwordForUsername, setPasswordForUsername] = useState('');
  const [showPwUsername, setShowPwUsername] = useState(false);

  // ─── Change password form ───
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showCurrentPw, setShowCurrentPw] = useState(false);
  const [showNewPw, setShowNewPw] = useState(false);
  const [showConfirmPw, setShowConfirmPw] = useState(false);

  // ─── Shared state ───
  const [message, setMessage] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(false);

  const clearMessages = () => { setMessage(null); setError(null); };

  // ─── Change Username ───
  const handleChangeUsername = async (e) => {
    e.preventDefault();
    clearMessages();
    if (!newUsername.trim()) { setError("Le nouvel identifiant est requis"); return; }
    setLoading(true);
    try {
      const res = await fetch(`${apiUrl}/api/auth/change-username`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
        body: JSON.stringify({ new_username: newUsername.trim(), password: passwordForUsername }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Erreur lors du changement d'identifiant");
      setMessage(`Identifiant changé en "${data.username}" — reconnectez-vous`);
      setNewUsername('');
      setPasswordForUsername('');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  // ─── Change Password ───
  const handleChangePassword = async (e) => {
    e.preventDefault();
    clearMessages();
    if (newPassword.length < 4) { setError("Le mot de passe doit faire au moins 4 caractères"); return; }
    if (newPassword !== confirmPassword) { setError("Les mots de passe ne correspondent pas"); return; }
    setLoading(true);
    try {
      const res = await fetch(`${apiUrl}/api/auth/change-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Erreur lors du changement de mot de passe");
      setMessage("Mot de passe changé avec succès");
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-2xl mx-auto space-y-6 animate-fade-in">

      {/* ─── Header ─── */}
      <div className="soc-card p-6">
        <div className="flex items-center gap-4">
          <div className="p-3 rounded-sm border border-[rgba(0,180,216,0.2)]">
            <Shield className="h-6 w-6 text-[#00b4d8]" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-[0.2em] uppercase glow-blue">PROFIL ANALYSTE</h1>
            <p className="text-[11px] text-[#5a6a7a] tracking-widest mt-1 font-mono">
              {user?.username?.toUpperCase() || 'ANALYSTE'} :: GESTION DU COMPTE
            </p>
          </div>
        </div>
      </div>

      {/* ─── Notification ─── */}
      {message && (
        <div className="flex items-center gap-2 text-[12px] text-[#00ff88] bg-[rgba(0,255,136,0.06)] border border-[rgba(0,255,136,0.2)] rounded px-4 py-3">
          <CheckCircle className="h-4 w-4 shrink-0" />
          <span>{message}</span>
        </div>
      )}
      {error && (
        <div className="flex items-center gap-2 text-[12px] text-[#ff1a4f] bg-[rgba(255,26,79,0.06)] border border-[rgba(255,26,79,0.2)] rounded px-4 py-3">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* ─── Current Info ─── */}
      <div className="soc-card p-5">
        <div className="flex items-center gap-2 mb-4">
          <div className="h-px flex-1 bg-gradient-to-r from-[rgba(0,180,216,0.3)] to-transparent" />
          <span className="text-[10px] font-bold tracking-[0.2em] text-[#5a6a7a] uppercase flex items-center gap-2">
            <User className="h-3.5 w-3.5 text-[#00b4d8]" />
            INFORMATIONS ACTUELLES
          </span>
          <div className="h-px flex-1 bg-gradient-to-l from-[rgba(0,180,216,0.3)] to-transparent" />
        </div>
        <div className="grid grid-cols-2 gap-4 text-[12px]">
          <div>
            <span className="text-[#5a6a7a] tracking-wider text-[10px] uppercase">Identifiant</span>
            <p className="text-[#e0e6ed] font-bold mt-1 font-mono">{user?.username || '—'}</p>
          </div>
          <div>
            <span className="text-[#5a6a7a] tracking-wider text-[10px] uppercase">ID Utilisateur</span>
            <p className="text-[#5a6a7a] mt-1 font-mono text-[10px] truncate">{user?.user_id || '—'}</p>
          </div>
        </div>
      </div>

      {/* ─── Change Username ─── */}
      <div className="soc-card p-5">
        <div className="flex items-center gap-2 mb-4">
          <div className="h-px flex-1 bg-gradient-to-r from-[rgba(255,170,0,0.3)] to-transparent" />
          <span className="text-[10px] font-bold tracking-[0.2em] text-[#5a6a7a] uppercase flex items-center gap-2">
            <Key className="h-3.5 w-3.5 text-[#ffaa00]" />
            CHANGER L'IDENTIFIANT
          </span>
          <div className="h-px flex-1 bg-gradient-to-l from-[rgba(255,170,0,0.3)] to-transparent" />
        </div>
        <form onSubmit={handleChangeUsername} className="space-y-4">
          <div>
            <label className="block text-[9px] text-[#5a6a7a] tracking-[0.2em] uppercase mb-1.5">
              Nouvel identifiant
            </label>
            <input
              type="text"
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              className="w-full bg-black border border-[rgba(255,255,255,0.08)] rounded px-3 py-2.5 text-[13px] text-[#e0e6ed] font-mono outline-none transition-colors focus:border-[rgba(0,180,216,0.4)] focus:shadow-[0_0_10px_rgba(0,180,216,0.08)]"
              placeholder="Nouvel identifiant"
              required
            />
          </div>
          <div>
            <label className="block text-[9px] text-[#5a6a7a] tracking-[0.2em] uppercase mb-1.5">
              <Lock className="h-3 w-3 inline mr-1" />
              Mot de passe actuel (requis)
            </label>
            <div className="relative">
              <input
                type={showPwUsername ? 'text' : 'password'}
                value={passwordForUsername}
                onChange={(e) => setPasswordForUsername(e.target.value)}
                className="w-full bg-black border border-[rgba(255,255,255,0.08)] rounded px-3 py-2.5 text-[13px] text-[#e0e6ed] font-mono outline-none transition-colors focus:border-[rgba(0,180,216,0.4)] pr-10"
                placeholder="••••••••"
                required
              />
              <button
                type="button"
                onClick={() => setShowPwUsername(!showPwUsername)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#5a6a7a] hover:text-[#e0e6ed] transition-colors"
                tabIndex={-1}
              >
                {showPwUsername ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>
          <button
            type="submit"
            disabled={loading}
            className="flex items-center justify-center gap-2 bg-[rgba(0,180,216,0.1)] border border-[rgba(0,180,216,0.3)] rounded px-4 py-2.5 text-[11px] font-bold text-[#00b4d8] tracking-[0.2em] uppercase transition-all hover:bg-[rgba(0,180,216,0.2)] hover:shadow-[0_0_20px_rgba(0,180,216,0.1)] disabled:opacity-40 disabled:cursor-not-allowed"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
            {loading ? 'EN COURS...' : 'CHANGER L\'IDENTIFIANT'}
          </button>
        </form>
      </div>

      {/* ─── Change Password ─── */}
      <div className="soc-card p-5">
        <div className="flex items-center gap-2 mb-4">
          <div className="h-px flex-1 bg-gradient-to-r from-[rgba(255,26,79,0.3)] to-transparent" />
          <span className="text-[10px] font-bold tracking-[0.2em] text-[#5a6a7a] uppercase flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 text-[#ff1a4f]" />
            CHANGER LE MOT DE PASSE
          </span>
          <div className="h-px flex-1 bg-gradient-to-l from-[rgba(255,26,79,0.3)] to-transparent" />
        </div>
        <form onSubmit={handleChangePassword} className="space-y-4">
          <div>
            <label className="block text-[9px] text-[#5a6a7a] tracking-[0.2em] uppercase mb-1.5">
              Mot de passe actuel
            </label>
            <div className="relative">
              <input
                type={showCurrentPw ? 'text' : 'password'}
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full bg-black border border-[rgba(255,255,255,0.08)] rounded px-3 py-2.5 text-[13px] text-[#e0e6ed] font-mono outline-none transition-colors focus:border-[rgba(255,26,79,0.4)] pr-10"
                placeholder="••••••••"
                required
              />
              <button
                type="button"
                onClick={() => setShowCurrentPw(!showCurrentPw)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#5a6a7a] hover:text-[#e0e6ed] transition-colors"
                tabIndex={-1}
              >
                {showCurrentPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>
          <div>
            <label className="block text-[9px] text-[#5a6a7a] tracking-[0.2em] uppercase mb-1.5">
              Nouveau mot de passe
            </label>
            <div className="relative">
              <input
                type={showNewPw ? 'text' : 'password'}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full bg-black border border-[rgba(255,255,255,0.08)] rounded px-3 py-2.5 text-[13px] text-[#e0e6ed] font-mono outline-none transition-colors focus:border-[rgba(255,26,79,0.4)] pr-10"
                placeholder="••••••••"
                required
                minLength={4}
              />
              <button
                type="button"
                onClick={() => setShowNewPw(!showNewPw)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#5a6a7a] hover:text-[#e0e6ed] transition-colors"
                tabIndex={-1}
              >
                {showNewPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>
          <div>
            <label className="block text-[9px] text-[#5a6a7a] tracking-[0.2em] uppercase mb-1.5">
              Confirmer le nouveau mot de passe
            </label>
            <div className="relative">
              <input
                type={showConfirmPw ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full bg-black border border-[rgba(255,255,255,0.08)] rounded px-3 py-2.5 text-[13px] text-[#e0e6ed] font-mono outline-none transition-colors focus:border-[rgba(255,26,79,0.4)] pr-10"
                placeholder="••••••••"
                required
                minLength={4}
              />
              <button
                type="button"
                onClick={() => setShowConfirmPw(!showConfirmPw)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#5a6a7a] hover:text-[#e0e6ed] transition-colors"
                tabIndex={-1}
              >
                {showConfirmPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>
          <button
            type="submit"
            disabled={loading}
            className="flex items-center justify-center gap-2 bg-[rgba(255,26,79,0.1)] border border-[rgba(255,26,79,0.3)] rounded px-4 py-2.5 text-[11px] font-bold text-[#ff1a4f] tracking-[0.2em] uppercase transition-all hover:bg-[rgba(255,26,79,0.2)] hover:shadow-[0_0_20px_rgba(255,26,79,0.1)] disabled:opacity-40 disabled:cursor-not-allowed"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
            {loading ? 'EN COURS...' : 'CHANGER LE MOT DE PASSE'}
          </button>
        </form>
      </div>

      {/* ─── Footer ─── */}
      <div className="soc-card p-4">
        <p className="text-[9px] text-[#3a4a5a] text-center tracking-wider flex items-center justify-center gap-2">
          <Lock className="h-3 w-3" />
          Toutes les modifications sont enregistrées immédiatement et nécessitent le mot de passe actuel
        </p>
      </div>

    </div>
  );
}
