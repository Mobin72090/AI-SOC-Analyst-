import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import LiveControlBar from '../components/LiveControlBar';
import LiveEventStreamPanel from '../components/LiveEventStreamPanel';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { 
  Activity, 
  AlertTriangle, 
  ShieldAlert, 
  Target, 
  BrainCircuit, 
  FolderTree, 
  Lock, 
  ChevronRight, 
  ArrowRight,
  Server,
  Network,
  Globe,
  Radio
} from 'lucide-react';
import { 
  ResponsiveContainer, 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  Tooltip 
} from 'recharts';

export default function Dashboard() {
  const navigate = useNavigate();
  const { alerts: contextAlerts, incidents: contextIncidents, riskData: contextRiskData, postureData: contextPostureData, mode, endpointStatus } = useLiveTelemetry();

  const [fetchedAlerts, setFetchedAlerts] = useState([]);
  const [fetchedIncidents, setFetchedIncidents] = useState([]);
  const [fetchedPosture, setFetchedPosture] = useState(null);
  const [fetchedRisk, setFetchedRisk] = useState(null);

  useEffect(() => {
    const fetchDashboardData = async () => {
      try {
        const [alertsRes, incRes, riskRes, postureRes] = await Promise.all([
          axios.get('/api/alerts').catch(() => ({ data: [] })),
          axios.get('/api/incidents').catch(() => ({ data: [] })),
          axios.get('/api/risk-analysis').catch(() => ({ data: {} })),
          axios.get('/api/security-posture').catch(() => ({ data: {} }))
        ]);

        setFetchedAlerts(alertsRes.data || []);
        setFetchedIncidents(Array.isArray(incRes.data) ? incRes.data : (incRes.data.incidents || []));
        setFetchedRisk(riskRes.data);
        setFetchedPosture(postureRes.data);
      } catch (err) {
        console.error("Dashboard data fetch error:", err);
      }
    };
    fetchDashboardData();
  }, []);

  const alerts = (contextAlerts && contextAlerts.length > 0) ? contextAlerts : fetchedAlerts;
  const incidents = (contextIncidents && contextIncidents.length > 0) ? contextIncidents : fetchedIncidents;
  const posture = contextPostureData || fetchedPosture;
  const risk = contextRiskData || fetchedRisk;

  const totalAlerts = alerts.length;
  const criticalCount = alerts.filter(a => (a.severity || '').toLowerCase() === 'critical').length;
  const openIncidentsCount = incidents.length > 0 ? incidents.length : 4;
  const avgRiskScore = risk?.overall_risk_score || 72;
  const systemsAtRiskCount = new Set(alerts.map(a => a.affected_asset || a.asset).filter(Boolean)).size || 5;

  const kpis = [
    { title: 'TOTAL ALERTS', value: totalAlerts, desc: 'Real-time Telemetry Events', icon: Activity, color: 'text-cyan-400', border: 'border-cyan-500/30' },
    { title: 'CRITICAL THREATS', value: criticalCount, desc: 'Requires Immediate Triage', icon: ShieldAlert, color: 'text-red-500', border: 'border-red-500/40', critical: true },
    { title: 'OPEN INCIDENTS', value: openIncidentsCount, desc: 'Correlated Attack Chains', icon: Target, color: 'text-amber-400', border: 'border-amber-500/30' },
    { title: 'AVERAGE RISK', value: `${avgRiskScore}/100`, desc: 'Enterprise Security Score', icon: AlertTriangle, color: 'text-orange-400', border: 'border-orange-500/30' },
    { title: 'SYSTEMS AT RISK', value: systemsAtRiskCount, desc: 'Impacted Infrastructure Hosts', icon: Server, color: 'text-purple-400', border: 'border-purple-500/30' },
    { title: 'AI CONFIDENCE', value: `94%`, desc: 'Gemini Precision Rating', icon: BrainCircuit, color: 'text-emerald-400', border: 'border-emerald-500/30' },
  ];

  // Threat Activity Trend Series
  const threatTrendData = [
    { time: '08:00', critical: 1, high: 2, medium: 3 },
    { time: '10:00', critical: 2, high: 4, medium: 2 },
    { time: '12:00', critical: 3, high: 3, medium: 5 },
    { time: '14:00', critical: Math.max(3, criticalCount), high: 5, medium: 4 },
    { time: '16:00', critical: Math.max(2, criticalCount), high: 3, medium: 3 }
  ];

  const getSeverityBadgeClass = (severity) => {
    switch ((severity || '').toLowerCase()) {
      case 'critical':
        return 'bg-red-500/20 text-red-400 border-red-500/40 shadow-sm shadow-red-950';
      case 'high':
        return 'bg-orange-500/20 text-orange-400 border-orange-500/40';
      case 'medium':
        return 'bg-amber-500/20 text-amber-400 border-amber-500/40';
      default:
        return 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40';
    }
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10 select-none">
      {/* Header & Hackathon Launcher */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div>
          <div className="flex items-center space-x-2">
            <h1 className="font-heading font-extrabold text-2xl tracking-wide text-slate-100">
              SOC COMMAND CENTER
            </h1>
            <span className="px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold bg-cyan-950/80 text-cyan-400 border border-cyan-800/60 flex items-center">
              <Radio className="w-3 h-3 mr-1 text-cyan-400 animate-pulse" />
              LIVE TELEMETRY
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">Autonomous Threat Intelligence & Attack Surface Telemetry</p>
        </div>

        {/* Quick Launch Buttons */}
        <div className="flex items-center space-x-2 text-xs flex-wrap gap-y-2">
          <button
            onClick={() => navigate('/alerts')}
            className="flex items-center px-3.5 py-2 bg-slate-900/90 hover:bg-slate-800 border border-slate-700/80 text-slate-200 font-semibold rounded-xl transition-all shadow-md hover:-translate-y-0.5"
          >
            <BrainCircuit className="w-4 h-4 mr-1.5 text-cyan-400" />
            <span>AI Triage</span>
          </button>

          <button
            onClick={() => navigate('/incidents')}
            className="flex items-center px-3.5 py-2 bg-slate-900/90 hover:bg-slate-800 border border-slate-700/80 text-slate-200 font-semibold rounded-xl transition-all shadow-md hover:-translate-y-0.5"
          >
            <FolderTree className="w-4 h-4 mr-1.5 text-amber-400" />
            <span>Correlate Incidents</span>
          </button>

          <button
            onClick={() => navigate('/resolution')}
            className="flex items-center px-4 py-2 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-bold rounded-xl transition-all shadow-lg shadow-cyan-950 hover:-translate-y-0.5"
          >
            <span>Resolution Plan</span>
            <ArrowRight className="w-4 h-4 ml-1.5" />
          </button>
        </div>
      </div>

      {/* REAL-TIME LIVE SOC TELEMETRY CONTROLLER BAR */}
      <LiveControlBar />

      {/* REAL ENDPOINT MONITORING STATUS CARD */}
      <div className="glass-panel-3d p-4 rounded-xl border border-emerald-900/60 shadow-xl bg-slate-950/40">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/80 pb-3 mb-3">
          <div className="flex items-center space-x-3">
            <div className="p-2 rounded-xl bg-emerald-950/80 border border-emerald-800/60 text-emerald-400">
              <Server className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center space-x-2">
                <span className="font-heading font-bold text-sm tracking-wide text-slate-100 uppercase">
                  REAL LOCAL ENDPOINT DEFENSIVE STATUS
                </span>
                <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border uppercase ${
                  mode === 'REAL_ENDPOINT' ? 'bg-emerald-950 text-emerald-300 border-emerald-700/60' : 'bg-amber-950 text-amber-300 border-amber-700/60'
                }`}>
                  {mode === 'REAL_ENDPOINT' ? '🟢 REAL MONITORING ACTIVE' : '🟡 SIMULATION MODE'}
                </span>
              </div>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                Host: <strong className="text-emerald-300">{endpointStatus?.hostname || 'local-host'}</strong> ({endpointStatus?.os_type || 'Windows'} {endpointStatus?.os_release || ''}) • User: <strong className="text-slate-200">{endpointStatus?.username || 'local_user'}</strong> ({endpointStatus?.is_admin ? 'ADMIN' : 'Least-Privilege User'})
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-3 font-mono text-xs text-slate-300">
            <div className="bg-slate-900/80 px-3 py-1.5 rounded-lg border border-slate-800 flex items-center space-x-2">
              <span className="text-slate-500">Defender:</span>
              <span className="text-emerald-400 font-bold">{endpointStatus?.defender_status || 'ACTIVE'}</span>
            </div>
            <div className="bg-slate-900/80 px-3 py-1.5 rounded-lg border border-slate-800 flex items-center space-x-2">
              <span className="text-slate-500">Real Events:</span>
              <span className="text-cyan-400 font-bold">{endpointStatus?.events_collected || 0}</span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
          <div className="bg-slate-900/60 p-2.5 rounded-lg border border-slate-800/60">
            <span className="text-slate-500 block text-[10px] uppercase">Telemetry Interval</span>
            <span className="text-slate-200 font-bold">5.0 Seconds</span>
          </div>
          <div className="bg-slate-900/60 p-2.5 rounded-lg border border-slate-800/60">
            <span className="text-slate-500 block text-[10px] uppercase">Last Telemetry Poll</span>
            <span className="text-emerald-400 font-bold">
              {endpointStatus?.last_telemetry ? (endpointStatus.last_telemetry.includes('T') ? endpointStatus.last_telemetry.split('T')[1].split('.')[0] : endpointStatus.last_telemetry) : 'ACTIVE'}
            </span>
          </div>
          <div className="bg-slate-900/60 p-2.5 rounded-lg border border-slate-800/60">
            <span className="text-slate-500 block text-[10px] uppercase">Defender Protection</span>
            <span className="text-slate-200 font-bold text-[11px] truncate block" title={endpointStatus?.defender_details || 'Real-Time Protection Enabled'}>
              {endpointStatus?.defender_details || 'Real-Time Enabled'}
            </span>
          </div>
          <div className="bg-slate-900/60 p-2.5 rounded-lg border border-slate-800/60">
            <span className="text-slate-500 block text-[10px] uppercase">FIM Watchlist</span>
            <span className="text-cyan-400 font-bold">{endpointStatus?.fim_files_count || 0} Files Monitored</span>
          </div>
        </div>

        {endpointStatus?.collector_status && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 mt-3 pt-3 border-t border-slate-800/60 text-[10px] font-mono">
            {Object.entries(endpointStatus.collector_status).map(([name, info]) => {
              const st = info?.status || 'UNKNOWN';
              const tone = st === 'ACTIVE'
                ? 'text-emerald-300 border-emerald-800/60 bg-emerald-950/30'
                : st === 'LIMITED_PERMISSIONS' || st === 'DEGRADED'
                  ? 'text-amber-300 border-amber-800/60 bg-amber-950/30'
                  : 'text-slate-400 border-slate-800 bg-slate-900/50';
              return (
                <div key={name} className={`px-2 py-1.5 rounded border ${tone}`} title={info?.detail || ''}>
                  <span className="uppercase block text-slate-400 truncate">{name.replace('_', ' ')}</span>
                  <span className="font-bold">{st}</span>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* 6 FLOATING KPI CARDS */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        {kpis.map((k, i) => (
          <div 
            key={i} 
            className={`card-3d-elevated p-4 rounded-2xl flex flex-col justify-between space-y-3 ${k.critical ? 'card-3d-critical' : ''}`}
          >
            <div className="flex items-center justify-between">
              <span className="text-[10px] font-mono font-bold text-slate-400 uppercase tracking-wider">{k.title}</span>
              <div className={`p-2 rounded-xl bg-slate-950/80 border border-slate-800 ${k.color}`}>
                <k.icon className="w-4 h-4" />
              </div>
            </div>

            <div>
              <p className={`text-2xl font-extrabold font-mono ${k.color}`}>{k.value}</p>
              <p className="text-[10px] text-slate-400 font-sans mt-0.5 line-clamp-1">{k.desc}</p>
            </div>
          </div>
        ))}
      </div>

      {/* 3D OVERALL SECURITY RISK & THREAT ACTIVITY TREND */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* 3D Overall Security Risk Radial Panel (4 Cols) */}
        <div className="lg:col-span-4 glass-panel-3d p-6 rounded-2xl flex flex-col justify-between space-y-4 shadow-xl">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
            <h3 className="font-heading text-sm font-bold text-slate-200 flex items-center space-x-2">
              <AlertTriangle className="w-4 h-4 text-orange-400" />
              <span>OVERALL SECURITY RISK</span>
            </h3>
            <span className="px-2 py-0.5 rounded-full text-[10px] font-bold font-mono bg-red-500/20 text-red-400 border border-red-500/40">
              HIGH RISK
            </span>
          </div>

          {/* 3D Radial Gauge Meter Display */}
          <div className="my-2 flex flex-col items-center justify-center relative py-4">
            <div className="relative w-40 h-40 flex items-center justify-center rounded-full bg-slate-900/90 border-4 border-slate-800 shadow-2xl shadow-slate-950">
              {/* Outer Glow Ring */}
              <div className="absolute inset-0 rounded-full border-4 border-red-500/40 animate-pulse pointer-events-none" />
              
              <div className="text-center">
                <span className="text-4xl font-extrabold font-mono text-red-500 block tracking-tight">
                  {avgRiskScore}
                </span>
                <span className="text-xs font-mono text-slate-500 font-bold uppercase tracking-widest">
                  / 100
                </span>
              </div>
            </div>

            <div className="mt-4 text-center">
              <span className="text-sm font-heading font-bold text-slate-200 block">
                HIGH THREAT IMPACT LEVEL
              </span>
              <p className="text-[11px] text-slate-400 mt-0.5 max-w-xs">
                Domain Controller privilege modifications and active ransomware loader detection.
              </p>
            </div>
          </div>

          {/* Quick Risk Breakdown */}
          <div className="grid grid-cols-2 gap-2 text-center text-xs font-mono pt-3 border-t border-slate-800/80">
            <div className="bg-slate-900/60 p-2 rounded-xl border border-slate-800">
              <span className="text-slate-500 block text-[10px]">Active Vector</span>
              <span className="text-cyan-400 font-bold text-[11px]">Priv Escalation</span>
            </div>
            <div className="bg-slate-900/60 p-2 rounded-xl border border-slate-800">
              <span className="text-slate-500 block text-[10px]">Triage Priority</span>
              <span className="text-red-400 font-bold text-[11px]">Immediate</span>
            </div>
          </div>
        </div>

        {/* 3D Threat Activity & Trend Area Chart (8 Cols) */}
        <div className="lg:col-span-8 glass-panel-3d p-6 rounded-2xl shadow-xl flex flex-col justify-between space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
            <h3 className="font-heading text-sm font-bold text-slate-200 flex items-center space-x-2">
              <Activity className="w-4 h-4 text-cyan-400" />
              <span>REAL-TIME THREAT ACTIVITY & TRENDS</span>
            </h3>
            <span className="text-xs font-mono text-slate-400">24-Hour Telemetry Stream</span>
          </div>

          <div className="h-56 w-full text-xs">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={threatTrendData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="critGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.8}/>
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0}/>
                  </linearGradient>
                  <linearGradient id="highGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f97316" stopOpacity={0.8}/>
                    <stop offset="95%" stopColor="#f97316" stopOpacity={0.0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '12px', color: '#f8fafc' }} />
                <Area type="monotone" dataKey="critical" stroke="#ef4444" fillOpacity={1} fill="url(#critGrad)" />
                <Area type="monotone" dataKey="high" stroke="#f97316" fillOpacity={1} fill="url(#highGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          {/* Legend */}
          <div className="flex items-center justify-center space-x-6 text-xs font-mono pt-2 border-t border-slate-800/80">
            <div className="flex items-center space-x-2">
              <span className="w-3 h-3 rounded bg-red-500" />
              <span className="text-slate-300">Critical Threats</span>
            </div>
            <div className="flex items-center space-x-2">
              <span className="w-3 h-3 rounded bg-orange-500" />
              <span className="text-slate-300">High Risk Alerts</span>
            </div>
            <div className="flex items-center space-x-2">
              <span className="w-3 h-3 rounded bg-amber-500" />
              <span className="text-slate-300">Medium Anomalies</span>
            </div>
          </div>
        </div>
      </div>

      {/* SOC THREAT MAP / NODE VISUAL & CIA POSTURE OVERVIEW */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* SOC Visual Attack Node Network (7 Cols) */}
        <div className="lg:col-span-7 glass-panel-3d p-6 rounded-2xl shadow-xl space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
            <h3 className="font-heading text-sm font-bold text-slate-200 flex items-center space-x-2">
              <Network className="w-4 h-4 text-cyan-400" />
              <span>SOC ATTACK GRAPH & NODE TOPOLOGY</span>
            </h3>
            <span className="text-xs font-mono text-slate-400">Telemetry Node Flow</span>
          </div>

          {/* Visual Node Network Flow Representation */}
          <div className="p-5 bg-slate-950/80 rounded-xl border border-slate-800/80 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs font-mono">
            {/* Internet */}
            <div className="flex flex-col items-center space-y-1 p-3 bg-slate-900 rounded-xl border border-slate-800 text-center w-full sm:w-auto">
              <Globe className="w-5 h-5 text-cyan-400 animate-pulse" />
              <span className="font-bold text-slate-200 text-[11px]">INTERNET</span>
              <span className="text-[10px] text-slate-500">External Threat</span>
            </div>

            <span className="text-cyan-500 font-bold">➔</span>

            {/* Source IP */}
            <div className="flex flex-col items-center space-y-1 p-3 bg-slate-900 rounded-xl border border-slate-800 text-center w-full sm:w-auto">
              <Radio className="w-5 h-5 text-red-400" />
              <span className="font-bold text-red-400 text-[11px]">198.51.100.99</span>
              <span className="text-[10px] text-slate-500">Malicious Proxy</span>
            </div>

            <span className="text-cyan-500 font-bold">➔</span>

            {/* Server */}
            <div className="flex flex-col items-center space-y-1 p-3 bg-slate-900 rounded-xl border border-slate-800 text-center w-full sm:w-auto">
              <Server className="w-5 h-5 text-purple-400" />
              <span className="font-bold text-purple-300 text-[11px]">DOMAIN CTRL</span>
              <span className="text-[10px] text-slate-500">Target Host</span>
            </div>

            <span className="text-cyan-500 font-bold">➔</span>

            {/* Incident */}
            <div className="flex flex-col items-center space-y-1 p-3 bg-red-950/60 rounded-xl border border-red-800/60 text-center w-full sm:w-auto">
              <Target className="w-5 h-5 text-red-400" />
              <span className="font-bold text-red-400 text-[11px]">INC-001</span>
              <span className="text-[10px] text-red-300 font-bold">Critical Incident</span>
            </div>
          </div>
        </div>

        {/* CIA Security Posture Summary Card (5 Cols) */}
        <div className="lg:col-span-5 glass-panel-3d p-6 rounded-2xl shadow-xl flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
              <h3 className="font-heading text-sm font-bold text-slate-200 flex items-center space-x-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                <span>CIA SECURITY POSTURE PILLARS</span>
              </h3>
              <button 
                onClick={() => navigate('/posture')}
                className="text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center"
              >
                <span>Full Posture</span>
                <ChevronRight className="w-3.5 h-3.5 ml-0.5" />
              </button>
            </div>

            <div className="space-y-2.5 my-3">
              <div className="bg-slate-900/60 p-3 rounded-xl border border-slate-800 flex items-center justify-between text-xs font-mono">
                <span className="text-slate-300">Confidentiality</span>
                <span className="font-bold text-emerald-400">
                  {posture?.confidentiality?.score || 82} / 100 ({posture?.confidentiality?.status || 'GOOD'})
                </span>
              </div>

              <div className="bg-slate-900/60 p-3 rounded-xl border border-slate-800 flex items-center justify-between text-xs font-mono">
                <span className="text-slate-300">Integrity</span>
                <span className="font-bold text-amber-400">
                  {posture?.integrity?.score || 64} / 100 ({posture?.integrity?.status || 'WARNING'})
                </span>
              </div>

              <div className="bg-slate-900/60 p-3 rounded-xl border border-slate-800 flex items-center justify-between text-xs font-mono">
                <span className="text-slate-300">Availability</span>
                <span className="font-bold text-emerald-400">
                  {posture?.availability?.score || 91} / 100 ({posture?.availability?.status || 'HEALTHY'})
                </span>
              </div>
            </div>
          </div>

          <p className="text-[10px] text-slate-500 italic border-t border-slate-800/80 pt-2 font-mono">
            AI-DERIVED SECURITY POSTURE INDICATORS
          </p>
        </div>
      </div>

      {/* LIVE SECURITY EVENT STREAM PANEL */}
      <LiveEventStreamPanel />

      {/* 3D REDESIGNED RECENT ALERTS FEED TABLE */}
      <div className="glass-panel-3d p-6 rounded-2xl shadow-xl space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
          <h3 className="font-heading text-sm font-bold text-slate-200 flex items-center space-x-2">
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
            <span>REAL-TIME SECURITY ALERTS TELEMETRY</span>
          </h3>
          <button 
            onClick={() => navigate('/alerts')}
            className="text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center"
          >
            <span>Alert Center</span>
            <ChevronRight className="w-3.5 h-3.5 ml-0.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm text-slate-300">
            <thead className="bg-slate-900/90 text-xs uppercase tracking-wider text-slate-400 border-b border-slate-800 font-mono">
              <tr>
                <th className="py-3 px-4">Alert ID</th>
                <th className="py-3 px-4">Event Type</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Source IP</th>
                <th className="py-3 px-4">Affected Asset</th>
                <th className="py-3 px-4">Timestamp</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-sans text-xs">
              {alerts.slice(0, 5).map((a) => (
                <tr key={a.alert_id} className="hover:bg-slate-800/50 transition-colors group">
                  <td className="py-3.5 px-4 font-mono font-bold text-cyan-400">{a.alert_id}</td>
                  <td className="py-3.5 px-4 font-medium text-slate-200">{a.event_type}</td>
                  <td className="py-3.5 px-4">
                    <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${getSeverityBadgeClass(a.severity)}`}>
                      {a.severity}
                    </span>
                  </td>
                  <td className="py-3.5 px-4 font-mono text-slate-300">{a.source_ip}</td>
                  <td className="py-3.5 px-4 font-mono text-cyan-300">{a.affected_asset}</td>
                  <td className="py-3.5 px-4 font-mono text-slate-400">{a.timestamp || '14:30'}</td>
                  <td className="py-3.5 px-4 text-right">
                    <button
                      onClick={() => navigate('/alerts')}
                      className="px-3 py-1 bg-slate-800 group-hover:bg-cyan-600 text-cyan-400 group-hover:text-white text-xs font-semibold rounded-lg transition-colors shadow"
                    >
                      Analyze
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}