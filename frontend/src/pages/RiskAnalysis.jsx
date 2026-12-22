import { useState, useEffect } from 'react';
import axios from 'axios';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { 
  Activity, 
  ShieldAlert, 
  BrainCircuit, 
  TrendingUp, 
  Layers, 
  Server, 
  PieChart as PieIcon, 
  BarChart3
} from 'lucide-react';
import { 
  ResponsiveContainer, 
  BarChart, 
  Bar, 
  XAxis, 
  YAxis, 
  Tooltip, 
  PieChart, 
  Pie, 
  Cell, 
  AreaChart, 
  Area 
} from 'recharts';

export default function RiskAnalysis() {
  const { riskData: contextRiskData, alerts: contextAlerts } = useLiveTelemetry();
  const [fetchedRiskData, setFetchedRiskData] = useState(null);
  const [fetchedAlerts, setFetchedAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        setLoading(true);
        const [riskRes, alertsRes] = await Promise.all([
          axios.get('/api/risk-analysis'),
          axios.get('/api/alerts').catch(() => ({ data: [] }))
        ]);
        setFetchedRiskData(riskRes.data);
        setFetchedAlerts(alertsRes.data || []);
      } catch (err) {
        console.error("Error fetching risk analysis data:", err);
        setError("Failed to load risk analysis data from security engine.");
      } finally {
        setLoading(false);
      }
    };
    fetchData();
  }, []);

  const riskData = contextRiskData || fetchedRiskData;
  const alerts = (contextAlerts && contextAlerts.length > 0) ? contextAlerts : fetchedAlerts;

  if (loading) {
    return (
      <div className="bg-[var(--color-cyber-panel)] p-12 rounded-xl border border-slate-800 text-center text-slate-400 space-y-3 max-w-7xl mx-auto my-8">
        <Activity className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
        <p className="text-sm">Calculating organizational risk metrics and threat distribution...</p>
      </div>
    );
  }

  if (error || !riskData) {
    return (
      <div className="bg-[var(--color-cyber-panel)] p-8 rounded-xl border border-red-500/30 max-w-7xl mx-auto my-8 text-red-400 flex items-center space-x-4">
        <ShieldAlert className="w-8 h-8 flex-shrink-0" />
        <div>
          <h3 className="font-bold text-lg text-slate-100">Risk Assessment Unavailable</h3>
          <p className="text-sm text-slate-400 mt-1">{error || "Data unavailable"}</p>
        </div>
      </div>
    );
  }

  const { 
    overall_risk_score, 
    risk_status, 
    distribution, 
    risk_by_threat_type = [], 
    risk_by_asset = [], 
    top_high_risk_incidents = [], 
    ai_explanation 
  } = riskData;

  // Custom Colors for Recharts
  const SEVERITY_COLORS = {
    critical: '#ef4444', // Red
    high: '#f97316',     // Orange
    medium: '#f59e0b',   // Amber
    low: '#10b981'       // Green
  };

  const distributionPieData = distribution ? [
    { name: 'Critical', value: distribution.critical || 0, color: SEVERITY_COLORS.critical },
    { name: 'High', value: distribution.high || 0, color: SEVERITY_COLORS.high },
    { name: 'Medium', value: distribution.medium || 0, color: SEVERITY_COLORS.medium },
    { name: 'Low', value: distribution.low || 0, color: SEVERITY_COLORS.low }
  ].filter(d => d.value > 0) : [];

  // Generate Risk Over Time Data using alerts timestamps or hourly risk timeline if supported
  const riskOverTimeData = (() => {
    if (!alerts || alerts.length === 0) return null;
    
    // Group alerts by time bucket (or sorted timestamps)
    const timeMap = {};
    alerts.forEach(alert => {
      const timeKey = alert.timestamp ? alert.timestamp.substring(11, 16) : '12:00';
      const sev = (alert.severity || '').toLowerCase();
      const weight = sev === 'critical' ? 95 : sev === 'high' ? 80 : sev === 'medium' ? 55 : 25;
      if (!timeMap[timeKey]) {
        timeMap[timeKey] = { time: timeKey, risk: weight, count: 1 };
      } else {
        timeMap[timeKey].risk = Math.max(timeMap[timeKey].risk, weight);
        timeMap[timeKey].count += 1;
      }
    });

    const sortedTimeline = Object.values(timeMap).sort((a, b) => a.time.localeCompare(b.time));
    return sortedTimeline.length > 1 ? sortedTimeline : null;
  })();

  const getRiskScoreBadge = (score) => {
    if (score >= 90) return 'bg-red-500/20 text-red-400 border-red-500/40';
    if (score >= 75) return 'bg-orange-500/20 text-orange-400 border-orange-500/40';
    if (score >= 50) return 'bg-amber-500/20 text-amber-400 border-amber-500/40';
    return 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40';
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center space-x-3">
          <div className="p-2 rounded-lg bg-orange-500/10 border border-orange-500/30 text-orange-400">
            <Activity className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-wide text-slate-100">ENTERPRISE RISK ANALYSIS</h1>
            <p className="text-xs text-slate-400">Quantitative risk scoring & AI security impact metrics</p>
          </div>
        </div>
      </div>

      {/* Top Overview Cards Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Overall Risk Score Card */}
        <div className="glass-panel-3d p-6 rounded-xl border border-slate-800 flex flex-col justify-between shadow-2xl relative overflow-hidden">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider font-heading">Overall Security Risk</span>
            <span className={`px-3 py-1 rounded-full text-xs font-bold border ${overall_risk_score >= 70 ? 'bg-red-500/20 text-red-400 border-red-500/40 animate-pulse' : 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40'}`}>
              {risk_status || (overall_risk_score >= 70 ? 'HIGH RISK' : 'MODERATE')}
            </span>
          </div>

          <div className="my-6 flex items-baseline space-x-3">
            <span className={`text-6xl font-extrabold font-mono ${overall_risk_score >= 80 ? 'text-red-500 drop-shadow-[0_0_15px_rgba(239,68,68,0.3)]' : overall_risk_score >= 60 ? 'text-orange-400' : 'text-amber-400'}`}>
              {overall_risk_score !== undefined ? overall_risk_score : 'Data unavailable'}
            </span>
            <span className="text-xl font-bold text-slate-500 font-mono">/ 100</span>
          </div>

          {/* Risk Gauge Bar */}
          <div className="space-y-1.5">
            <div className="w-full bg-slate-900 h-3 rounded-full overflow-hidden p-0.5 border border-slate-800">
              <div 
                className={`h-full rounded-full transition-all duration-500 ${
                  overall_risk_score >= 80 ? 'bg-gradient-to-r from-orange-500 to-red-500' : 'bg-gradient-to-r from-yellow-500 to-orange-500'
                }`}
                style={{ width: `${overall_risk_score || 0}%` }}
              />
            </div>
            <div className="flex justify-between text-[10px] font-mono text-slate-500">
              <span>0 (Low)</span>
              <span>50 (Moderate)</span>
              <span>100 (Critical)</span>
            </div>
          </div>
        </div>

        {/* Threat Distribution Summary Grid */}
        <div className="lg:col-span-2 glass-panel-3d p-6 rounded-xl border border-slate-800 shadow-2xl flex flex-col justify-between">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider flex items-center space-x-2 font-heading">
              <Layers className="w-4 h-4 text-cyan-400" />
              <span>Active Threat Severities Breakdown</span>
            </h3>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="card-3d-critical p-4 rounded-xl border border-red-500/30 flex flex-col justify-between">
              <div className="text-xs text-red-400 font-bold uppercase">Critical Threats</div>
              <div className="text-3xl font-bold font-mono text-slate-100 mt-2">
                {distribution?.critical !== undefined ? distribution.critical : 'Data unavailable'}
              </div>
              <span className="text-[10px] text-slate-500 mt-1">Requires Immediate Triage</span>
            </div>

            <div className="card-3d-elevated p-4 rounded-xl border border-orange-500/30 flex flex-col justify-between">
              <div className="text-xs text-orange-400 font-bold uppercase">High Threats</div>
              <div className="text-3xl font-bold font-mono text-slate-100 mt-2">
                {distribution?.high !== undefined ? distribution.high : 'Data unavailable'}
              </div>
              <span className="text-[10px] text-slate-500 mt-1">Priority Mitigation</span>
            </div>

            <div className="card-3d-elevated p-4 rounded-xl border border-amber-500/30 flex flex-col justify-between">
              <div className="text-xs text-amber-400 font-bold uppercase">Medium Threats</div>
              <div className="text-3xl font-bold font-mono text-slate-100 mt-2">
                {distribution?.medium !== undefined ? distribution.medium : 'Data unavailable'}
              </div>
              <span className="text-[10px] text-slate-500 mt-1">Monitor Anomalies</span>
            </div>

            <div className="card-3d-elevated p-4 rounded-xl border border-emerald-500/30 flex flex-col justify-between">
              <div className="text-xs text-emerald-400 font-bold uppercase">Low Threats</div>
              <div className="text-3xl font-bold font-mono text-slate-100 mt-2">
                {distribution?.low !== undefined ? distribution.low : 'Data unavailable'}
              </div>
              <span className="text-[10px] text-slate-500 mt-1">Low Impact Alerts</span>
            </div>
          </div>
        </div>
      </div>

      {/* WHY IS THIS RISK HIGH? Explanation Section */}
      <div className="bg-gradient-to-r from-[var(--color-cyber-panel)] to-cyan-950/30 p-6 rounded-xl border border-cyan-800/50 shadow-xl shadow-black/20 space-y-3">
        <div className="flex items-center space-x-3 text-cyan-400">
          <BrainCircuit className="w-6 h-6" />
          <h2 className="text-lg font-bold tracking-wide text-slate-100">WHY IS THIS RISK HIGH?</h2>
        </div>
        
        <div className="p-4 bg-slate-900/80 rounded-lg border border-slate-800/80 text-sm text-slate-300 leading-relaxed font-sans">
          {ai_explanation ? (
            <p>{ai_explanation}</p>
          ) : (
            <p className="text-slate-500 italic">Data unavailable</p>
          )}
        </div>
      </div>

      {/* Charts Section */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Chart 1: Risk by Threat Type */}
        <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
              <BarChart3 className="w-4 h-4 text-cyan-400" />
              <span>Risk Score by Threat Type</span>
            </h3>
          </div>

          {risk_by_threat_type && risk_by_threat_type.length > 0 ? (
            <div className="h-64 w-full text-xs">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={risk_by_threat_type} layout="vertical" margin={{ top: 5, right: 20, left: 40, bottom: 5 }}>
                  <XAxis type="number" domain={[0, 100]} stroke="#64748b" />
                  <YAxis type="category" dataKey="threat" stroke="#94a3b8" width={110} tick={{ fontSize: 11 }} />
                  <Tooltip 
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }}
                    formatter={(val) => [`Risk Score: ${val}`, 'Risk']}
                  />
                  <Bar dataKey="risk" fill="#06b6d4" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-slate-500 text-sm">
              Data unavailable
            </div>
          )}
        </div>

        {/* Chart 2: Risk by Asset */}
        <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
              <Server className="w-4 h-4 text-orange-400" />
              <span>Critical Asset Exposure Risk</span>
            </h3>
          </div>

          {risk_by_asset && risk_by_asset.length > 0 ? (
            <div className="h-64 w-full text-xs">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={risk_by_asset} margin={{ top: 10, right: 10, left: -10, bottom: 20 }}>
                  <XAxis dataKey="asset" stroke="#94a3b8" tick={{ fontSize: 10 }} interval={0} angle={-15} textAnchor="end" />
                  <YAxis domain={[0, 100]} stroke="#64748b" />
                  <Tooltip 
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }}
                    formatter={(val) => [`Risk: ${val}/100`, 'Asset Risk']}
                  />
                  <Bar dataKey="risk" fill="#f97316" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-slate-500 text-sm">
              Data unavailable
            </div>
          )}
        </div>

        {/* Chart 3: Risk Distribution Donut */}
        <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
              <PieIcon className="w-4 h-4 text-emerald-400" />
              <span>Threat Severity Distribution</span>
            </h3>
          </div>

          {distributionPieData.length > 0 ? (
            <div className="h-64 w-full flex items-center justify-center text-xs">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={distributionPieData}
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={85}
                    paddingAngle={5}
                    dataKey="value"
                    label={({ name, value }) => `${name}: ${value}`}
                  >
                    {distributionPieData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-slate-500 text-sm">
              Data unavailable
            </div>
          )}
        </div>

        {/* Chart 4: Risk Over Time */}
        <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
              <TrendingUp className="w-4 h-4 text-purple-400" />
              <span>Risk Trend Timeline</span>
            </h3>
          </div>

          {riskOverTimeData ? (
            <div className="h-64 w-full text-xs">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={riskOverTimeData} margin={{ top: 10, right: 10, left: -10, bottom: 0 }}>
                  <defs>
                    <linearGradient id="riskGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#a855f7" stopOpacity={0.8}/>
                      <stop offset="95%" stopColor="#a855f7" stopOpacity={0.0}/>
                    </linearGradient>
                  </defs>
                  <XAxis dataKey="time" stroke="#64748b" />
                  <YAxis domain={[0, 100]} stroke="#64748b" />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }} />
                  <Area type="monotone" dataKey="risk" stroke="#a855f7" fillOpacity={1} fill="url(#riskGrad)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-slate-500 text-sm">
              Data unavailable
            </div>
          )}
        </div>
      </div>

      {/* Top 5 Highest-Risk Incidents */}
      <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-2">
            <ShieldAlert className="w-5 h-5 text-red-400" />
            <h3 className="text-lg font-bold text-slate-100">TOP HIGHEST-RISK SECURITY INCIDENTS</h3>
          </div>
          <span className="text-xs text-slate-400">Critical Priority Triage</span>
        </div>

        {top_high_risk_incidents && top_high_risk_incidents.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm text-slate-300">
              <thead className="bg-slate-900/80 text-xs uppercase tracking-wider text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4 font-semibold">Incident ID</th>
                  <th className="py-3 px-4 font-semibold">Threat Vector</th>
                  <th className="py-3 px-4 font-semibold">Severity</th>
                  <th className="py-3 px-4 font-semibold">Risk Score</th>
                  <th className="py-3 px-4 font-semibold">Impact Rationale</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 font-sans">
                {top_high_risk_incidents.slice(0, 5).map((inc) => (
                  <tr key={inc.incident_id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3.5 px-4 font-mono text-xs font-bold text-cyan-400">
                      {inc.incident_id || 'Data unavailable'}
                    </td>
                    <td className="py-3.5 px-4 font-medium text-slate-200">
                      {inc.threat || 'Data unavailable'}
                    </td>
                    <td className="py-3.5 px-4">
                      <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${
                        (inc.severity || '').toLowerCase() === 'critical' ? 'bg-red-500/20 text-red-400 border-red-500/40' : 'bg-orange-500/20 text-orange-400 border-orange-500/40'
                      }`}>
                        {inc.severity || 'High'}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 font-mono font-bold">
                      <span className={`px-2 py-0.5 rounded border text-xs ${getRiskScoreBadge(inc.risk_score || 0)}`}>
                        {inc.risk_score !== undefined ? `${inc.risk_score}/100` : 'Data unavailable'}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-400 leading-normal">
                      {inc.reason || 'Data unavailable'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-8 text-center text-slate-500 text-sm">
            Data unavailable
          </div>
        )}
      </div>
    </div>
  );
}