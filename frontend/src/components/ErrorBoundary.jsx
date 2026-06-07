import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

export default class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  componentDidCatch(error, info) {
    console.error('[ErrorBoundary]', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen flex items-center justify-center p-6 bg-[#0a0a0a]">
          <div className="max-w-md text-center cyber-card p-10">
            <div className="mx-auto w-16 h-16 rounded-lg flex items-center justify-center mb-5 bg-[rgba(255,0,64,0.1)] border border-[rgba(255,0,64,0.3)]">
              <AlertTriangle className="h-8 w-8 text-[#ff0040]" />
            </div>
            <h2 className="text-xl font-bold text-[#ff0040] mb-2 uppercase tracking-wider">Erreur application</h2>
            <p className="text-sm text-[#c0c0c0] mb-5">Un probleme est survenu lors du rendu.</p>
            <div className="cyber-card p-4 mb-5 text-left">
              <p className="text-xs text-[#ff0040] font-mono break-all">{this.state.error?.message || 'Erreur inconnue'}</p>
            </div>
            <button
              onClick={() => window.location.reload()}
              className="cyber-btn cyber-btn-blue"
            >
              <RefreshCw className="h-4 w-4" /> Recharger la page
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
