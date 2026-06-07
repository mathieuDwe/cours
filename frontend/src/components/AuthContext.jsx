import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { apiUrl } from '../shared.js';

const AuthContext = createContext(null);

const TOKEN_KEY = 'osint_auth_token';
const USER_KEY = 'osint_auth_user';

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [token, setToken] = useState(null);
  const [loading, setLoading] = useState(true);
  const [locked, setLocked] = useState(false);

  // Restore session on mount
  useEffect(() => {
    const savedToken = localStorage.getItem(TOKEN_KEY);
    const savedUser = localStorage.getItem(USER_KEY);
    if (savedToken && savedUser) {
      // Verify token is still valid
      fetch(`${apiUrl}/api/auth/verify`, {
        headers: { 'Authorization': `Bearer ${savedToken}` }
      })
        .then(r => {
          if (r.ok) {
            setToken(savedToken);
            setUser(JSON.parse(savedUser));
          } else {
            localStorage.removeItem(TOKEN_KEY);
            localStorage.removeItem(USER_KEY);
          }
        })
        .catch(() => {
          // API unavailable — still allow access with saved token
          setToken(savedToken);
          setUser(JSON.parse(savedUser));
        })
        .finally(() => setLoading(false));
    } else {
      setLoading(false);
    }
  }, []);

  const login = useCallback(async (username, password) => {
    const res = await fetch(`${apiUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: 'Erreur de connexion' }));
      throw new Error(err.detail || 'Erreur de connexion');
    }
    const data = await res.json();
    localStorage.setItem(TOKEN_KEY, data.access_token);
    localStorage.setItem(USER_KEY, JSON.stringify({ username: data.username, user_id: data.user_id }));
    setToken(data.access_token);
    setUser({ username: data.username, user_id: data.user_id });
    return data;
  }, []);

  const register = useCallback(async (username, password, fullName = '') => {
    const res = await fetch(`${apiUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, full_name: fullName }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: "Erreur d'inscription" }));
      throw new Error(err.detail || "Erreur d'inscription");
    }
    const data = await res.json();
    localStorage.setItem(TOKEN_KEY, data.access_token);
    localStorage.setItem(USER_KEY, JSON.stringify({ username: data.username, user_id: data.user_id }));
    setToken(data.access_token);
    setUser({ username: data.username, user_id: data.user_id });
    return data;
  }, []);

  const logout = useCallback(() => {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    setToken(null);
    setUser(null);
    setLocked(false);
  }, []);

  const lock = useCallback(() => {
    setLocked(true);
  }, []);

  const unlock = useCallback(() => {
    setLocked(false);
    return true;
  }, [user]);

  const value = {
    user, token, loading, locked,
    login, register, logout, lock, unlock,
    isAuthenticated: !!token,
  };

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}

export { AuthContext };
