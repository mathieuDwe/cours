import React, { useEffect, useState } from 'react';
import {
  FileSignature, Plus, Trash2, CheckCircle2, XCircle,
  AlertTriangle, Shield, Calendar, User, Target,
  Search, X, Clock, Loader2, Eye, ChevronDown,
} from 'lucide-react';
import { useAuth } from './AuthContext.jsx';
import { apiUrl } from '../shared.js';
import SignaturePad from './Common/SignaturePad.jsx';

export default function AuthorizationsView() {
  const { token, signatureImage, setSignatureImage, hasAuthorization, authorization } = useAuth();
  const [auths, setAuths] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState({
    reference: '',
    client_name: '',
    scope: '',
    targets: '',
    valid_from: '',
    valid_until: '',
    signed_by: '',
    notes: '',
    signature_image: null,
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [deleteConfirm, setDeleteConfirm] = useState(null);
  const [expandedId, setExpandedId] = useState(null);

  const headers = token ? { Authorization: `Bearer ${token}` } : {};

  const fetchAuths = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${apiUrl}/api/authorizations`, { headers });
      if (res.ok) {
        const data = await res.json();
        setAuths(data);
      }
    } catch (e) { /* ignore */ }
    setLoading(false);
  };

  useEffect(() => { fetchAuths(); }, []);

  const handleCreate = async (e) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const res = await fetch(`${apiUrl}/api/authorizations`, {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || 'Erreur création');
      }
      setShowForm(false);
      setForm({ reference: '', client_name: '', scope: '', targets: '', valid_from: '', valid_until: '', signed_by: '', notes: '', signature_image: null });
      await fetchAuths();
    } catch (e) {
      setError(e.message);
    }
    setSaving(false);
  };

  const handleDelete = async (authId) => {
    try {
      const res = await fetch(`${apiUrl}/api/authorizations/${authId}`, {
        method: 'DELETE',
        headers,
      });
      if (res.ok) {
        setDeleteConfirm(null);
        await fetchAuths();
      }
    } catch (e) { /* ignore */ }
  };

  const isExpired = (validUntil) => {
    if (!validUntil) return false;
    return new Date(validUntil) < new Date();
  };

  const isValidDate = (validFrom, validUntil) => {
    const now = new Date();
    if (validFrom && new Date(validFrom) > now) return false;
    if (validUntil && new Date(validUntil) < now) return false;
    return true;
  };

  return (
    <div className="space-y-6 animate-fadeInUp">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-[#c0c0c0] mb-1 uppercase tracking-wider">
            <FileSignature className="h-5 w-5 inline mr-2 text-[#0040ff]" />
            Autorisations de Mission
          </h1>
          <p className="text-sm text-[#606060]">
            Gérez les signatures et mandats d'audit pour légitimer vos campagnes
          </p>
        </div>
        <button
          type="button"
          onClick={() => { setShowForm(!showForm); setError(null); }}
          className="cyber-btn flex items-center gap-2 !px-4 !py-2"
        >
          {showForm ? <X className="h-4 w-4" /> : <Plus className="h-4 w-4" />}
          {showForm ? 'FERMER' : 'NOUVELLE AUTORISATION'}
        </button>
      </div>

      {/* Signature de la session active */}
      {signatureImage && (
        <div className="cyber-card p-5 border-l-4 border-l-[#00ff41]">
          <div className="flex items-start justify-between gap-4">
            <div className="flex-1">
              <h2 className="text-sm font-bold text-[#00ff41] uppercase tracking-wider flex items-center gap-2 mb-2">
                <Eye className="h-4 w-4" />
                Signature de la session active
              </h2>
              {hasAuthorization && authorization?.reference && (
                <p className="text-[10px] text-[#606060] mb-3">
                  Mission : <span className="text-[#c0c0c0] font-mono">{authorization.reference}</span>
                  {authorization.client_name && <span className="ml-2">— {authorization.client_name}</span>}
                </p>
              )}
              <div className="border border-[rgba(0,255,65,0.2)] bg-black rounded overflow-hidden max-w-[360px]">
                <img src={signatureImage} alt="Signature active"
                  className="w-full h-auto max-h-[100px] object-contain"
                  style={{ imageRendering: 'auto' }} />
              </div>
              <p className="text-[9px] text-[#404040] mt-1">
                Signé le {new Date().toLocaleDateString('fr-FR')} à {new Date().toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' })}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setSignatureImage(null)}
              className="p-1.5 text-[#404040] hover:text-[#ff0040] transition-colors shrink-0"
              title="Effacer la signature de session"
            >
              <Trash2 className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}

      {/* Creation Form */}
      {showForm && (
        <div className="cyber-card p-6 border-l-4 border-l-[#0040ff]">
          <h2 className="text-sm font-bold text-[#0040ff] uppercase tracking-wider mb-4 flex items-center gap-2">
            <FileSignature className="h-4 w-4" /> Nouvelle Autorisation
          </h2>
          <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1">
              <label className="text-[10px] font-semibold uppercase tracking-wider text-[#606060]">Référence *</label>
              <input type="text" value={form.reference} onChange={(e) => setForm({...form, reference: e.target.value})}
                placeholder="AUTH-2026-001" required className="cyber-input" />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-semibold uppercase tracking-wider text-[#606060]">Client / Mission</label>
              <input type="text" value={form.client_name} onChange={(e) => setForm({...form, client_name: e.target.value})}
                placeholder="Client X — Pentest 2026" className="cyber-input" />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-semibold uppercase tracking-wider text-[#606060]">Périmètre autorisé</label>
              <input type="text" value={form.scope} onChange={(e) => setForm({...form, scope: e.target.value})}
                placeholder="192.168.1.0/24, 10.0.0.0/8" className="cyber-input" />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-semibold uppercase tracking-wider text-[#606060]">Cibles spécifiques</label>
              <input type="text" value={form.targets} onChange={(e) => setForm({...form, targets: e.target.value})}
                placeholder="lab-target, 192.168.1.50" className="cyber-input" />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-semibold uppercase tracking-wider text-[#606060]">Valide du</label>
              <input type="date" value={form.valid_from} onChange={(e) => setForm({...form, valid_from: e.target.value})}
                className="cyber-input" />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-semibold uppercase tracking-wider text-[#606060]">Valide jusqu'au</label>
              <input type="date" value={form.valid_until} onChange={(e) => setForm({...form, valid_until: e.target.value})}
                className="cyber-input" />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-semibold uppercase tracking-wider text-[#606060]">Signé par</label>
              <input type="text" value={form.signed_by} onChange={(e) => setForm({...form, signed_by: e.target.value})}
                placeholder="Responsable sécurité client" className="cyber-input" />
            </div>
            <div className="space-y-1">
              <label className="text-[10px] font-semibold uppercase tracking-wider text-[#606060]">Notes</label>
              <input type="text" value={form.notes} onChange={(e) => setForm({...form, notes: e.target.value})}
                placeholder="Contexte, restrictions..." className="cyber-input" />
            </div>
            <div className="md:col-span-2">
              <SignaturePad
                value={form.signature_image}
                onChange={(dataURL) => setForm({...form, signature_image: dataURL})}
                height={140}
                label="Signature du responsable"
              />
            </div>
            <div className="md:col-span-2 flex justify-end gap-3 mt-2">
              {error && <p className="text-[#ff0040] text-xs flex items-center gap-1"><AlertTriangle className="h-3 w-3" />{error}</p>}
              <button type="button" onClick={() => setShowForm(false)} className="cyber-btn !px-4 !py-2 opacity-60 hover:opacity-100">
                Annuler
              </button>
              <button type="submit" disabled={saving || !form.reference}
                className="cyber-btn cyber-btn-blue !px-4 !py-2 flex items-center gap-2">
                {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
                Enregistrer
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Authorizations List */}
      <div className="cyber-card overflow-hidden">
        <div className="bg-[#0a0a0a] border-b border-[rgba(255,0,64,0.15)] px-6 py-3 flex items-center justify-between">
          <h2 className="text-sm font-bold text-[#c0c0c0] uppercase tracking-wider flex items-center gap-2">
            <Shield className="h-4 w-4 text-[#0040ff]" />
            Autorisations enregistrées
            <span className="text-[10px] text-[#606060] font-normal">({auths.length})</span>
          </h2>
        </div>

        {loading ? (
          <div className="p-12 text-center text-[#606060]">
            <Loader2 className="h-6 w-6 animate-spin mx-auto mb-2" />
            <p className="text-xs">Chargement...</p>
          </div>
        ) : auths.length === 0 ? (
          <div className="p-12 text-center">
            <FileSignature className="h-8 w-8 mx-auto text-[#303030] mb-2" />
            <p className="text-sm text-[#606060]">Aucune autorisation enregistrée</p>
            <p className="text-xs text-[#404040] mt-1">Créez votre première autorisation pour légitimer vos campagnes</p>
          </div>
        ) : (
          <div className="divide-y divide-[rgba(255,0,64,0.08)]">
            {auths.map((a) => {
              const expired = isExpired(a.valid_until);
              const active = a.active && !expired;
              const isExpanded = expandedId === a.id;

              return (
                <div key={a.id} className="divide-y divide-[rgba(255,0,64,0.06)]">
                  {/* ── Ligne résumé (toujours visible) ── */}
                  <div
                    className="p-4 flex items-center justify-between gap-3 cursor-pointer hover:bg-[rgba(255,255,255,0.02)] transition-colors group"
                    onClick={() => setExpandedId(isExpanded ? null : a.id)}
                  >
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      <ChevronDown className={`h-3.5 w-3.5 text-[#404040] shrink-0 transition-transform duration-200 ${isExpanded ? '' : '-rotate-90'}`} />
                      <span className="font-mono text-sm font-bold text-[#0040ff] tracking-wider shrink-0">
                        {a.reference || 'Sans référence'}
                      </span>
                      <span className={`px-2 py-0.5 text-[10px] font-bold rounded-full border flex items-center gap-1 ${
                        active
                          ? 'bg-[rgba(0,255,65,0.1)] border-[rgba(0,255,65,0.3)] text-[#00ff41]'
                          : expired
                            ? 'bg-[rgba(255,0,64,0.1)] border-[rgba(255,0,64,0.3)] text-[#ff0040]'
                            : 'bg-[rgba(255,255,255,0.05)] border-[rgba(255,255,255,0.1)] text-[#606060]'
                      }`}>
                        {active ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
                        {active ? 'Active' : expired ? 'Expirée' : 'Inactive'}
                      </span>
                      {a.client_name && (
                        <span className="text-xs text-[#606060] hidden sm:block truncate">{a.client_name}</span>
                      )}
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-[9px] text-[#404040] font-mono hidden sm:block">
                        {new Date(a.created_at).toLocaleDateString('fr-FR')}
                      </span>
                      {deleteConfirm === a.id ? (
                        <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                          <button onClick={() => handleDelete(a.id)}
                            className="px-2 py-1 text-[10px] font-bold text-[#ff0040] bg-[rgba(255,0,64,0.1)] border border-[#ff0040]/30 rounded hover:bg-[rgba(255,0,64,0.2)] transition-colors">
                            Confirmer
                          </button>
                          <button onClick={() => setDeleteConfirm(null)}
                            className="px-2 py-1 text-[10px] text-[#606060] bg-[rgba(255,255,255,0.05)] border border-white/10 rounded hover:bg-[rgba(255,255,255,0.1)] transition-colors">
                            Annuler
                          </button>
                        </div>
                      ) : (
                        <button onClick={(e) => { e.stopPropagation(); setDeleteConfirm(a.id); }}
                          className="p-1.5 text-[#404040] hover:text-[#ff0040] transition-colors opacity-0 group-hover:opacity-100"
                          title="Supprimer">
                          <Trash2 className="h-4 w-4" />
                        </button>
                      )}
                    </div>
                  </div>

                  {/* ── Détails dépliés (signature + infos) ── */}
                  {isExpanded && (
                    <div className="px-4 pb-4 pt-3 bg-[rgba(0,0,0,0.3)] animate-fadeInUp">
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs mb-3">
                        {a.client_name && (
                          <div className="flex items-center gap-1.5 text-[#c0c0c0]">
                            <User className="h-3 w-3 text-[#606060]" />
                            <span className="truncate">{a.client_name}</span>
                          </div>
                        )}
                        {a.scope && (
                          <div className="flex items-center gap-1.5 text-[#c0c0c0]">
                            <Target className="h-3 w-3 text-[#606060]" />
                            <span className="truncate">{a.scope}</span>
                          </div>
                        )}
                        {a.signed_by && (
                          <div className="flex items-center gap-1.5 text-[#c0c0c0]">
                            <FileSignature className="h-3 w-3 text-[#606060]" />
                            <span className="truncate">{a.signed_by}</span>
                          </div>
                        )}
                        {(a.valid_from || a.valid_until) && (
                          <div className="flex items-center gap-1.5 text-[#c0c0c0]">
                            <Calendar className="h-3 w-3 text-[#606060]" />
                            <span className="truncate">
                              {a.valid_from ? a.valid_from.split('T')[0] : '—'} → {a.valid_until ? a.valid_until.split('T')[0] : '∞'}
                            </span>
                          </div>
                        )}
                      </div>

                      {a.targets && (
                        <p className="text-xs text-[#606060] mb-2">
                          <span className="text-[10px] uppercase tracking-wider">Cibles: </span>
                          {a.targets}
                        </p>
                      )}
                      {a.notes && (
                        <p className="text-[10px] text-[#404040] italic mb-3">{a.notes}</p>
                      )}

                      {/* Signature associée */}
                      <div className="border-t border-[rgba(255,0,64,0.08)] pt-3">
                        <h4 className="text-[10px] font-semibold uppercase tracking-wider text-[#606060] mb-2 flex items-center gap-1.5">
                          <Eye className="h-3 w-3" />
                          Signature associée
                        </h4>
                        {a.signature_image ? (
                          <div className="border border-[rgba(0,255,65,0.2)] bg-black rounded overflow-hidden max-w-[400px]">
                            <img src={a.signature_image} alt="Signature"
                              className="w-full h-auto max-h-[110px] object-contain"
                              style={{ imageRendering: 'auto' }} />
                          </div>
                        ) : (
                          <div className="border border-dashed border-[rgba(255,255,255,0.1)] rounded p-6 text-center">
                            <FileSignature className="h-5 w-5 mx-auto text-[#303030] mb-1" />
                            <p className="text-[10px] text-[#404040]">Aucune signature associée</p>
                            {active && (
                              <p className="text-[9px] text-[#303030] mt-1">
                                La signature sera ajoutée lors de la validation sur l'écran de connexion
                              </p>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Info footer */}
      <div className="bg-[rgba(0,64,255,0.05)] border border-[rgba(0,64,255,0.15)] rounded-lg p-4 text-xs text-[#606060]">
        <p className="flex items-center gap-2">
          <AlertTriangle className="h-3.5 w-3.5 text-[#0040ff]" />
          Les autorisations sont horodatées et signées numériquement. Une campagne sans autorisation valide sera bloquée.
        </p>
      </div>
    </div>
  );
}
