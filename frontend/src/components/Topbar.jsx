import React, { useState, useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import axios from 'axios';
import { Bell, UserCircle, BrainCircuit, ShieldAlert, Command } from 'lucide-react';
import { useLiveTelemetry } from '../context/useLiveTelemetry';

export default function Topbar({ demoMode }) {
  const location = useLocation();
  const { alerts: liveAlerts, wsConnected, connectionLost } = useLiveTelemetry();
  const [geminiConnected, setGeminiConnected] = useState(null);

  useEffect(() => {
    let active = true;
    const fetchHealth = async () => {
      try {
        const healthRes = await axios.get('/api/health').catch(() => ({ data: {} }));
        if (active && healthRes.data && healthRes.data.gemini_connected !== undefined) {
          setGeminiConnected(healthRes.data.gemini_connected);
        }
      } catch (err) {
        console.error("Header health fetch error:", err);
      }
    };
    fetchHealth();
    return () => { active = false; };
  }, []);

  const criticalCount = (liveAlerts || []).filter(a => (a.severity || '').toLowerCase() === 'critical').length;

  const getPageTitle = (path) => {
    if (path.startsWith('/dashboard')) return 'SOC Command Center';
    if (path.startsWith('/threats')) return 'Threat Intelligence';
    if (path.startsWith('/alerts')) return 'Security Alerts & AI Triage';
    if (path.startsWith('/incidents')) return 'AI Incident Correlation';
    if (path.startsWith('/risk')) return 'Enterprise Risk Analysis';
    if (path.startsWith('/posture')) return 'CIA Security Posture';
    if (path.startsWith('/investigation')) return 'AI Incident Investigation';
    if (path.startsWith('/resolution')) return 'AI Resolution Center';
    if (path.startsWith('/health')) return 'System Health & Telemetry';
    return 'SOC Command Center';
  };

  return (
    <header className="h-16 mx-4 my-2 rounded-2xl glass-panel-3d flex items-center justify-between px-6 sticky top-2 z-30 shadow-xl shadow-slate-950/60 border border-slate-700/40">
      {/* Left Branding & Page Location */}
      <div className="flex items-center space-x-3">
        <div className="p-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
          <Command className="w-4 h-4" />
        </div>
        <div className="flex items-center space-x-2">
          <span className="font-heading font-bold text-sm text-slate-100">
            {getPageTitle(location.pathname)}
          </span>
        </div>

        {demoMode && (
          <span className="px-2.5 py-0.5 text-[10px] font-bold bg-amber-500/20 text-amber-400 border border-amber-500/40 rounded-full font-mono">
            DEMO MODE
          </span>
        )}
      </div>

      {/* Right Floating Status Indicators */}
      <div className="flex items-center space-x-3 text-xs">
        {/* Connection Status */}
        <div className="hidden sm:flex items-center space-x-1.5 bg-slate-900/80 px-3 py-1.5 rounded-xl border border-slate-800 font-mono shadow-inner">
          <span className={`w-2 h-2 rounded-full ${wsConnected ? 'bg-emerald-500' : connectionLost ? 'bg-red-500' : 'bg-amber-500'}`} />
          <span className="text-slate-400">STREAM</span>
          <span className={`font-bold ${wsConnected ? 'text-emerald-400' : connectionLost ? 'text-red-400' : 'text-amber-400'}`}>
            {wsConnected ? 'ONLINE' : connectionLost ? 'RETRYING' : 'INIT'}
          </span>
        </div>

        {/* Gemini Status */}
        <div className="hidden md:flex items-center space-x-1.5 bg-slate-900/80 px-3 py-1.5 rounded-xl border border-slate-800 font-mono shadow-inner">
          <BrainCircuit className="w-3.5 h-3.5 text-purple-400" />
          <span className="text-slate-400">GEMINI</span>
          <span className={`font-bold ${geminiConnected ? 'text-purple-400' : 'text-amber-400'}`}>
            {geminiConnected === null ? 'CHECKING' : geminiConnected ? 'CONNECTED' : 'FALLBACK'}
          </span>
        </div>

        {/* Critical Threat Badge */}
        <div className="flex items-center space-x-1.5 bg-red-950/60 border border-red-500/40 px-3 py-1.5 rounded-xl font-mono text-red-400 shadow-md">
          <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
          <span className="font-bold">{criticalCount} Critical</span>
        </div>

        {/* Notification Bell */}
        <button className="p-2 hover:bg-slate-800/80 rounded-xl relative text-slate-300 transition-colors border border-slate-800" title="Notifications">
          <Bell className="w-4 h-4" />
          {criticalCount > 0 && <span className="absolute top-1 right-1 w-2 h-2 bg-red-500 rounded-full" />}
        </button>

        {/* User Profile Pill */}
        <div className="flex items-center space-x-2 border-l border-slate-800 pl-3">
          <UserCircle className="w-6 h-6 text-cyan-400" />
          <span className="hidden xl:inline text-xs font-mono font-bold text-slate-300">SOC Analyst</span>
        </div>
      </div>
    </header>
  );
}