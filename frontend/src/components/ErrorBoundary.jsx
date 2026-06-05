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
        <div className="min-h-screen flex items-center justify-center p-6" style={{background: 'linear-gradient(135deg, #1e3c72 0%, #2a5298 100%)'}}>
          <div className="max-w-md text-center bg-white rounded-2xl p-10 shadow-lg">
            <div className="mx-auto w-16 h-16 rounded-2xl flex items-center justify-center mb-5" style={{background: 'linear-gradient(135deg, #fa709a, #fee140)'}}>
              <AlertTriangle className="h-8 w-8 text-white" />
            </div>
            <h2 className="text-xl font-bold text-[#1e3c72] mb-2">Erreur d'application</h2>
            <p className="text-sm text-[#666] mb-5">Un problème est survenu lors du rendu.</p>
            <div className="bg-[#f8f9fa] border border-[#e9ecef] rounded-xl p-4 mb-5 text-left">
              <p className="text-[12px] text-[#dc3545] font-mono break-all">{this.state.error?.message || 'Erreur inconnue'}</p>
            </div>
            <button
              onClick={() => window.location.reload()}
              className="btn-primary"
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
