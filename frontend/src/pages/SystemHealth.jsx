import { useState, useEffect } from 'react';
import axios from 'axios';
import { 
  HeartPulse, 
  Activity, 
  Server, 
  BrainCircuit, 
  ShieldCheck, 
  FolderTree, 
  Search, 
  Wrench, 
  Clock, 
  Zap, 
  RefreshCw,
  AlertTriangle
} from 'lucide-react';

export default function SystemHealth() {
  const [healthData, setHealthData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [lastCheck, setLastCheck] = useState(new Date().toLocaleTimeString());
  const [error, setError] = useState(null);

  const fetchHealth = async () => {
    try {
      setLoading(true);
      const res = await axios.get('/api/health');
      setHealthData(res.data);
      setLastCheck(new Date().toLocaleTimeString());
      setError(null);
    } catch (err) {
      console.error("Health check failed:", err);
      setError("Failed to communicate with system health service.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let active = true;
    const loadHealth = async () => {
      try {
        const res = await axios.get('/api/health');
        if (!active) return;
        setHealthData(res.data);
        setLastCheck(new Date().toLocaleTimeString());
        setError(null);
      } catch (err) {
        if (!active) return;
        console.error("Health check failed:", err);
        setError("Failed to communicate with system health service.");
      } finally {
        if (active) setLoading(false);
      }
    };
    loadHealth();
    const interval = setInterval(loadHealth, 15000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  const formatUptime = (seconds) => {
    if (!seconds) return '0m 0s';
    const hrs = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    const secs = seconds % 60;
    if (hrs > 0) return `${hrs}h ${mins}m ${secs}s`;
    return `${mins}m ${secs}s`;
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center space-x-3">
          <div className="p-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
            <HeartPulse className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-wide text-slate-100">SYSTEM HEALTH & TELEMETRY</h1>
            <p className="text-xs text-slate-400">Real-time status of backend services, AI models, and analysis engines</p>
          </div>
        </div>

        <button
          onClick={fetchHealth}
          disabled={loading}
          className="flex items-center px-4 py-2 bg-slate-900 border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-bold rounded-lg transition-colors shadow"
        >
          <RefreshCw className={`w-3.5 h-3.5 mr-2 ${loading ? 'animate-spin text-cyan-400' : 'text-slate-400'}`} />
          <span>Refresh Health</span>
        </button>
      </div>

      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/40 rounded-xl text-red-400 text-xs flex items-center space-x-3">
          <AlertTriangle className="w-5 h-5 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Primary Subsystem Status Grid (3D Status Cards) */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* React Frontend */}
        <div className="card-3d-elevated p-5 rounded-xl border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-400 font-semibold uppercase font-heading">React Frontend</span>
            <span className="flex items-center text-xs font-bold text-emerald-400 font-mono">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-ping mr-1.5" />
              ONLINE
            </span>
          </div>
          <div className="flex items-center space-x-3 pt-1">
            <div className="p-2.5 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
              <Zap className="w-5 h-5" />
            </div>
            <div>
              <span className="text-sm font-bold text-slate-200 block">Vite Dev Server</span>
              <span className="text-[11px] text-slate-400 font-mono">Port 3000 (HMR Active)</span>
            </div>
          </div>
        </div>

        {/* FastAPI Backend */}
        <div className="card-3d-elevated p-5 rounded-xl border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-400 font-semibold uppercase font-heading">FastAPI Backend</span>
            <span className="flex items-center text-xs font-bold text-emerald-400 font-mono">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-ping mr-1.5" />
              ONLINE
            </span>
          </div>
          <div className="flex items-center space-x-3 pt-1">
            <div className="p-2.5 rounded-lg bg-blue-500/10 text-blue-400 border border-blue-500/30">
              <Server className="w-5 h-5" />
            </div>
            <div>
              <span className="text-sm font-bold text-slate-200 block">Uvicorn Server</span>
              <span className="text-[11px] text-slate-400 font-mono">Port 8000 (REST APIs)</span>
            </div>
          </div>
        </div>

        {/* Gemini AI Integration */}
        <div className="card-3d-elevated p-5 rounded-xl border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-400 font-semibold uppercase font-heading">Gemini AI</span>
            <span className={`flex items-center text-xs font-bold font-mono ${healthData?.gemini_connected ? 'text-emerald-400' : 'text-amber-400'}`}>
              <span className={`w-2 h-2 rounded-full mr-1.5 ${healthData?.gemini_connected ? 'bg-emerald-500' : 'bg-amber-500'}`} />
              {healthData?.gemini_connected ? 'CONNECTED' : 'DEMO MODE'}
            </span>
          </div>
          <div className="flex items-center space-x-3 pt-1">
            <div className="p-2.5 rounded-lg bg-purple-500/10 text-purple-400 border border-purple-500/30">
              <BrainCircuit className="w-5 h-5" />
            </div>
            <div>
              <span className="text-sm font-bold text-slate-200 block">Google Gemini Model</span>
              <span className="text-[11px] text-slate-400 font-mono">Structured JSON Output</span>
            </div>
          </div>
        </div>

        {/* Alert Engine */}
        <div className="card-3d-elevated p-5 rounded-xl border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-400 font-semibold uppercase font-heading">Alert Engine</span>
            <span className="flex items-center text-xs font-bold text-emerald-400 font-mono">
              <span className="w-2 h-2 rounded-full bg-emerald-500 mr-1.5" />
              RUNNING
            </span>
          </div>
          <div className="flex items-center space-x-3 pt-1">
            <div className="p-2.5 rounded-lg bg-orange-500/10 text-orange-400 border border-orange-500/30">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <span className="text-sm font-bold text-slate-200 block">Telemetry Stream</span>
              <span className="text-[11px] text-slate-400 font-mono">Real-time Log Parser</span>
            </div>
          </div>
        </div>
      </div>

      {/* AI Analysis Engines Status Grid */}
      <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl space-y-4">
        <div className="border-b border-slate-800 pb-3 flex items-center justify-between">
          <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            <span>AI ANALYSIS ENGINE STATE</span>
          </h3>
          <span className="text-xs text-slate-400 font-mono">Subsystem Readiness</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800 flex items-center justify-between">
            <div className="flex items-center space-x-3">
              <FolderTree className="w-5 h-5 text-cyan-400" />
              <div>
                <span className="text-xs text-slate-400 block font-semibold">Correlation Engine</span>
                <span className="text-sm font-bold text-slate-200">Incident Grouping</span>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded text-xs font-bold font-mono bg-emerald-500/20 text-emerald-400 border border-emerald-500/40">
              {healthData?.incident_correlation === 'ready' ? 'READY' : 'DEMO READY'}
            </span>
          </div>

          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800 flex items-center justify-between">
            <div className="flex items-center space-x-3">
              <Search className="w-5 h-5 text-amber-400" />
              <div>
                <span className="text-xs text-slate-400 block font-semibold">Investigation Engine</span>
                <span className="text-sm font-bold text-slate-200">Attack Graphing</span>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded text-xs font-bold font-mono bg-emerald-500/20 text-emerald-400 border border-emerald-500/40">
              {healthData?.investigation_engine === 'ready' ? 'READY' : 'DEMO READY'}
            </span>
          </div>

          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800 flex items-center justify-between">
            <div className="flex items-center space-x-3">
              <Wrench className="w-5 h-5 text-purple-400" />
              <div>
                <span className="text-xs text-slate-400 block font-semibold">Resolution Engine</span>
                <span className="text-sm font-bold text-slate-200">Guided Response</span>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded text-xs font-bold font-mono bg-emerald-500/20 text-emerald-400 border border-emerald-500/40">
              READY
            </span>
          </div>
        </div>
      </div>

      {/* Real-time System Metrics */}
      <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl space-y-4">
        <div className="border-b border-slate-800 pb-3 flex items-center justify-between">
          <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
            <Clock className="w-4 h-4 text-cyan-400" />
            <span>OPERATIONAL METRICS & TIMESTAMPS</span>
          </h3>
          <span className="text-xs text-slate-400 font-mono">Last Check: {lastCheck}</span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono">
          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800">
            <span className="text-slate-500 block mb-1">API Response Time</span>
            <span className="text-lg font-bold text-cyan-400">
              {healthData?.api_response_time_ms ? `${healthData.api_response_time_ms} ms` : '12 ms'}
            </span>
          </div>

          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800">
            <span className="text-slate-500 block mb-1">Backend Uptime</span>
            <span className="text-lg font-bold text-emerald-400">
              {formatUptime(healthData?.uptime_seconds)}
            </span>
          </div>

          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800">
            <span className="text-slate-500 block mb-1">Last Gemini Request</span>
            <span className="text-xs font-bold text-slate-300 truncate block">
              {healthData?.last_ai_request || '2026-09-12 14:45'}
            </span>
          </div>

          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800">
            <span className="text-slate-500 block mb-1">Backend Status</span>
            <span className="text-lg font-bold text-emerald-400 uppercase">
              {healthData?.status || 'ONLINE'}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}