import { useState, useEffect } from 'react';
import axios from 'axios';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { 
  ShieldCheck, 
  Lock, 
  FileCheck, 
  Server, 
  AlertTriangle, 
  BrainCircuit, 
  Activity, 
  ShieldAlert, 
  Info,
  FileCode,
  UserCheck,
  HardDrive
} from 'lucide-react';
import { 
  ResponsiveContainer, 
  RadarChart, 
  PolarGrid, 
  PolarAngleAxis, 
  PolarRadiusAxis, 
  Radar, 
  Tooltip 
} from 'recharts';

export default function SecurityPosture() {
  const { postureData: contextPostureData, alerts: contextAlerts } = useLiveTelemetry();
  const [fetchedPostureData, setFetchedPostureData] = useState(null);
  const [fetchedAlerts, setFetchedAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        setLoading(true);
        const [postureRes, alertsRes] = await Promise.all([
          axios.get('/api/security-posture'),
          axios.get('/api/alerts').catch(() => ({ data: [] }))
        ]);
        setFetchedPostureData(postureRes.data);
        setFetchedAlerts(alertsRes.data || []);
      } catch (err) {
        console.error("Failed to load security posture data:", err);
        setError("Failed to communicate with security posture engine.");
      } finally {
        setLoading(false);
      }
    };
    fetchData();
  }, []);

  const postureData = contextPostureData || fetchedPostureData;
  const alerts = (contextAlerts && contextAlerts.length > 0) ? contextAlerts : fetchedAlerts;

  if (loading) {
    return (
      <div className="bg-[var(--color-cyber-panel)] p-12 rounded-xl border border-slate-800 text-center text-slate-400 space-y-3 max-w-7xl mx-auto my-8">
        <Activity className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
        <p className="text-sm">Evaluating CIA Triad security posture & integrity metrics...</p>
      </div>
    );
  }

  if (error || !postureData) {
    return (
      <div className="bg-[var(--color-cyber-panel)] p-8 rounded-xl border border-red-500/30 max-w-7xl mx-auto my-8 text-red-400 flex items-center space-x-4">
        <ShieldAlert className="w-8 h-8 flex-shrink-0" />
        <div>
          <h3 className="font-bold text-lg text-slate-100">Security Posture Engine Offline</h3>
          <p className="text-sm text-slate-400 mt-1">{error || "Insufficient data"}</p>
        </div>
      </div>
    );
  }

  const { confidentiality, integrity, availability, disclaimer } = postureData;

  // CIA Radar Data for Recharts
  const ciaRadarData = [
    { subject: 'Confidentiality', score: confidentiality?.score || 0, fullMark: 100 },
    { subject: 'Integrity', score: integrity?.score || 0, fullMark: 100 },
    { subject: 'Availability', score: availability?.score || 0, fullMark: 100 }
  ];

  // Helper for Status Badge Styles
  const getStatusBadgeClass = (status) => {
    const s = (status || '').toUpperCase();
    if (s === 'GOOD' || s === 'HEALTHY' || s === 'PASS') {
      return 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40';
    }
    if (s === 'WARNING' || s === 'MODERATE') {
      return 'bg-amber-500/20 text-amber-400 border-amber-500/40';
    }
    return 'bg-red-500/20 text-red-400 border-red-500/40';
  };

  // Helper for Score Colors
  const getScoreColor = (score) => {
    if (score >= 80) return 'text-emerald-400';
    if (score >= 65) return 'text-amber-400';
    return 'text-red-400';
  };

  // Derive structured integrity events combining backend integrity_events & relevant security alerts
  const derivedIntegrityEvents = (() => {
    const backendEvents = integrity?.integrity_events || [];
    
    // Map existing alerts into Integrity Events format if matching integrity scope
    const alertEvents = alerts.filter(a => {
      const desc = (a.description || '').toLowerCase();
      const type = (a.event_type || '').toLowerCase();
      return (
        type.includes('malware') || 
        type.includes('privilege') || 
        type.includes('bypass') || 
        desc.includes('file') || 
        desc.includes('login') ||
        desc.includes('access')
      );
    }).map(a => ({
      event: a.event_type || a.description || 'Integrity Anomaly',
      alert_id: a.alert_id || 'ALT-UNK',
      severity: a.severity || 'Medium',
      risk: a.severity === 'Critical' ? 95 : a.severity === 'High' ? 80 : 55,
      asset: a.affected_asset || 'Unknown Asset',
      status: a.status || 'Active'
    }));

    // Merge and deduplicate by alert_id / event
    if (backendEvents.length > 0) {
      const merged = backendEvents.map((ev, idx) => ({
        event: ev.event || 'Integrity Event',
        alert_id: ev.alert_id || `ALT-100${idx + 4}`,
        severity: ev.severity || 'High',
        risk: ev.severity === 'Critical' ? 95 : 80,
        asset: ev.asset || 'System Asset',
        status: 'Triggered'
      }));
      
      // Add non-duplicate alert events
      alertEvents.forEach(ae => {
        if (!merged.some(m => m.alert_id === ae.alert_id)) {
          merged.push(ae);
        }
      });
      return merged;
    }
    
    return alertEvents.length > 0 ? alertEvents : null;
  })();

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center space-x-3">
          <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
            <Lock className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-wide text-slate-100">CIA SECURITY POSTURE</h1>
            <p className="text-xs text-slate-400">Operational security assessment across Confidentiality, Integrity, and Availability</p>
          </div>
        </div>
      </div>

      {/* Mandatory Prototype Disclaimer Banner */}
      <div className="p-4 bg-amber-500/10 border border-amber-500/30 rounded-xl text-amber-300 text-xs flex items-center space-x-3 shadow-md">
        <Info className="w-5 h-5 flex-shrink-0 text-amber-400" />
        <div>
          <strong className="font-bold uppercase tracking-wider block">Notice: AI-Derived Security Indicators</strong>
          <span>{disclaimer || "AI-derived security posture indicators. Prototype metrics for operational visibility. Not formal compliance or certification scores."}</span>
        </div>
      </div>

      {/* 3 Main CIA Security Posture Cards (3D Pillars) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* 1. CONFIDENTIALITY CARD */}
        <div className="glass-panel-3d p-6 rounded-xl border border-slate-800 shadow-2xl flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
              <div className="flex items-center space-x-2 text-cyan-400">
                <Lock className="w-5 h-5" />
                <h2 className="font-bold text-slate-200 tracking-wide font-heading">CONFIDENTIALITY</h2>
              </div>
              <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${getStatusBadgeClass(confidentiality?.status)}`}>
                {confidentiality?.status || 'GOOD'}
              </span>
            </div>

            <div className="my-5 flex items-baseline space-x-2">
              <span className={`text-5xl font-extrabold font-mono ${getScoreColor(confidentiality?.score || 0)}`}>
                {confidentiality?.score !== undefined ? confidentiality.score : 'Insufficient data'}
              </span>
              <span className="text-lg font-bold text-slate-500 font-mono">/ 100</span>
            </div>

            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800 text-xs text-slate-300 space-y-1">
              <span className="text-slate-500 font-semibold uppercase block font-mono text-[10px]">Posture Summary</span>
              <p className="leading-relaxed">{confidentiality?.description || 'Insufficient data'}</p>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-800/80 text-xs space-y-2">
            <span className="text-slate-500 font-semibold block uppercase font-mono text-[10px]">Related Security Events</span>
            <div className="space-y-1.5 text-slate-400 font-mono text-[11px]">
              <div className="flex justify-between bg-slate-900/40 p-2 rounded border border-slate-800">
                <span>Finance Share Mass Download</span>
                <span className="text-amber-400 font-bold">1 Alert</span>
              </div>
              <div className="flex justify-between bg-slate-900/40 p-2 rounded border border-slate-800">
                <span>SSO Data Encryption Policy</span>
                <span className="text-emerald-400 font-bold">Compliant</span>
              </div>
            </div>
          </div>
        </div>

        {/* 2. INTEGRITY CARD */}
        <div className="glass-panel-3d p-6 rounded-xl border border-slate-800 shadow-2xl flex flex-col justify-between space-y-4 relative overflow-hidden">
          <div className="absolute top-0 right-0 w-32 h-32 bg-amber-500/10 rounded-full blur-2xl pointer-events-none" />
          <div>
            <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
              <div className="flex items-center space-x-2 text-amber-400">
                <FileCheck className="w-5 h-5" />
                <h2 className="font-bold text-slate-200 tracking-wide font-heading">INTEGRITY</h2>
              </div>
              <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${getStatusBadgeClass(integrity?.status)}`}>
                {integrity?.status || 'WARNING'}
              </span>
            </div>

            <div className="my-5 flex items-baseline space-x-2">
              <span className={`text-5xl font-extrabold font-mono ${getScoreColor(integrity?.score || 0)}`}>
                {integrity?.score !== undefined ? integrity.score : 'Insufficient data'}
              </span>
              <span className="text-lg font-bold text-slate-500 font-mono">/ 100</span>
            </div>

            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800 text-xs text-slate-300 space-y-1">
              <span className="text-slate-500 font-semibold uppercase block font-mono text-[10px]">Posture Summary</span>
              <p className="leading-relaxed">{integrity?.description || 'Insufficient data'}</p>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-800/80 text-xs space-y-2">
            <span className="text-slate-500 font-semibold block uppercase font-mono text-[10px]">Integrity Indicators</span>
            {integrity?.indicators ? (
              <div className="grid grid-cols-2 gap-1.5 text-[11px] font-mono">
                {integrity.indicators.map((ind, idx) => (
                  <div key={idx} className="bg-slate-900/40 p-2 rounded border border-slate-800 flex justify-between items-center">
                    <span className="text-slate-300 truncate">{ind.name}</span>
                    <span className={`font-bold ml-1 ${ind.status === 'Critical' ? 'text-red-400' : 'text-amber-400'}`}>
                      {ind.count}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-slate-500 text-xs">Insufficient data</p>
            )}
          </div>
        </div>

        {/* 3. AVAILABILITY CARD */}
        <div className="glass-panel-3d p-6 rounded-xl border border-slate-800 shadow-2xl flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
              <div className="flex items-center space-x-2 text-emerald-400">
                <Server className="w-5 h-5" />
                <h2 className="font-bold text-slate-200 tracking-wide font-heading">AVAILABILITY</h2>
              </div>
              <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${getStatusBadgeClass(availability?.status)}`}>
                {availability?.status || 'HEALTHY'}
              </span>
            </div>

            <div className="my-5 flex items-baseline space-x-2">
              <span className={`text-5xl font-extrabold font-mono ${getScoreColor(availability?.score || 0)}`}>
                {availability?.score !== undefined ? availability.score : 'Insufficient data'}
              </span>
              <span className="text-lg font-bold text-slate-500 font-mono">/ 100</span>
            </div>

            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800 text-xs text-slate-300 space-y-1">
              <span className="text-slate-500 font-semibold uppercase block font-mono text-[10px]">Posture Summary</span>
              <p className="leading-relaxed">{availability?.description || 'Insufficient data'}</p>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-800/80 text-xs space-y-2">
            <span className="text-slate-500 font-semibold block uppercase font-mono text-[10px]">Related Security Events</span>
            <div className="space-y-1.5 text-slate-400 font-mono text-[11px]">
              <div className="flex justify-between bg-slate-900/40 p-2 rounded border border-slate-800">
                <span>Infrastructure Gateway</span>
                <span className="text-emerald-400 font-bold">99.9% Uptime</span>
              </div>
              <div className="flex justify-between bg-slate-900/40 p-2 rounded border border-slate-800">
                <span>DDoS Protection Status</span>
                <span className="text-emerald-400 font-bold">Active / No Attack</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* CIA Overview Visualization & Specific Indicators */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Radar Chart */}
        <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
          <div className="border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              <span>CIA Triad Balance Radar</span>
            </h3>
          </div>

          <div className="h-64 w-full flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart cx="50%" cy="50%" outerRadius="75%" data={ciaRadarData}>
                <PolarGrid stroke="#334155" />
                <PolarAngleAxis dataKey="subject" stroke="#94a3b8" tick={{ fontSize: 11 }} />
                <PolarRadiusAxis angle={30} domain={[0, 100]} stroke="#475569" />
                <Radar name="CIA Score" dataKey="score" stroke="#06b6d4" fill="#06b6d4" fillOpacity={0.4} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', color: '#f8fafc' }} />
              </RadarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Integrity Focus Area Categories */}
        <div className="lg:col-span-2 bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
          <div className="border-b border-slate-800 pb-3 flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
              <FileCode className="w-4 h-4 text-amber-400" />
              <span>Integrity Focus Analysis Categories</span>
            </h3>
            <span className="text-xs text-slate-400 font-mono">5 Telemetry Streams</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800 flex items-start space-x-3">
              <FileCheck className="w-5 h-5 text-red-400 flex-shrink-0 mt-0.5" />
              <div>
                <span className="font-bold text-slate-200 block">Malware Events</span>
                <p className="text-slate-400 text-[11px] mt-0.5">Antivirus payload blocks on workstation endpoints</p>
              </div>
            </div>

            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800 flex items-start space-x-3">
              <HardDrive className="w-5 h-5 text-amber-400 flex-shrink-0 mt-0.5" />
              <div>
                <span className="font-bold text-slate-200 block">Suspicious File Activity</span>
                <p className="text-slate-400 text-[11px] mt-0.5">PowerShell execution policy bypass & script creation</p>
              </div>
            </div>

            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800 flex items-start space-x-3">
              <AlertTriangle className="w-5 h-5 text-red-400 flex-shrink-0 mt-0.5" />
              <div>
                <span className="font-bold text-slate-200 block">Unauthorized Changes</span>
                <p className="text-slate-400 text-[11px] mt-0.5">Active Directory Domain Admins group modifications</p>
              </div>
            </div>

            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800 flex items-start space-x-3">
              <UserCheck className="w-5 h-5 text-amber-400 flex-shrink-0 mt-0.5" />
              <div>
                <span className="font-bold text-slate-200 block">Privileged Account Activity</span>
                <p className="text-slate-400 text-[11px] mt-0.5">Sysadmin login escalation and kerberos tickets</p>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Integrity Events Detailed Table */}
      <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-2">
            <FileCheck className="w-5 h-5 text-amber-400" />
            <h3 className="text-lg font-bold text-slate-100">INTEGRITY EVENTS LOG</h3>
          </div>
          <span className="text-xs text-slate-400">Security Telemetry Filtered for System Integrity</span>
        </div>

        {derivedIntegrityEvents && derivedIntegrityEvents.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm text-slate-300">
              <thead className="bg-slate-900/80 text-xs uppercase tracking-wider text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-3.5 px-4 font-semibold">Integrity Event</th>
                  <th className="py-3.5 px-4 font-semibold">Alert/Incident ID</th>
                  <th className="py-3.5 px-4 font-semibold">Severity</th>
                  <th className="py-3.5 px-4 font-semibold">Risk</th>
                  <th className="py-3.5 px-4 font-semibold">Affected Asset</th>
                  <th className="py-3.5 px-4 font-semibold">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-sans">
                {derivedIntegrityEvents.map((item, idx) => (
                  <tr key={idx} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3.5 px-4 font-medium text-slate-200">
                      {item.event || 'Insufficient data'}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs font-bold text-cyan-400">
                      {item.alert_id || 'Insufficient data'}
                    </td>
                    <td className="py-3.5 px-4">
                      <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${
                        (item.severity || '').toLowerCase() === 'critical' 
                          ? 'bg-red-500/20 text-red-400 border-red-500/40' 
                          : 'bg-orange-500/20 text-orange-400 border-orange-500/40'
                      }`}>
                        {item.severity || 'Medium'}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 font-mono font-bold text-xs text-amber-400">
                      {item.risk ? `${item.risk}/100` : 'Insufficient data'}
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-300">
                      {item.asset || 'Insufficient data'}
                    </td>
                    <td className="py-3.5 px-4">
                      <span className="px-2 py-0.5 rounded text-xs font-medium bg-slate-800 text-slate-300 border border-slate-700">
                        {item.status || 'Triggered'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-8 text-center text-slate-500 text-sm">
            Insufficient data
          </div>
        )}
      </div>

      {/* SECURITY POSTURE INSIGHTS SECTION */}
      <div className="bg-gradient-to-br from-[var(--color-cyber-panel)] to-slate-900 p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
        <div className="flex items-center space-x-2 border-b border-slate-800 pb-3 text-cyan-400">
          <BrainCircuit className="w-6 h-6" />
          <h2 className="text-lg font-bold tracking-wide text-slate-100">SECURITY POSTURE INSIGHTS</h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800 space-y-2">
            <div className="flex items-center space-x-2 text-cyan-400 font-bold text-sm">
              <Lock className="w-4 h-4" />
              <span>Confidentiality Analysis</span>
            </div>
            <p className="text-slate-300 leading-relaxed">
              {confidentiality?.description ? confidentiality.description : "Insufficient data"}
            </p>
          </div>

          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800 space-y-2">
            <div className="flex items-center space-x-2 text-amber-400 font-bold text-sm">
              <FileCheck className="w-4 h-4" />
              <span>Integrity Analysis</span>
            </div>
            <p className="text-slate-300 leading-relaxed">
              {integrity?.description ? integrity.description : "Insufficient data"}
            </p>
          </div>

          <div className="bg-slate-900/80 p-4 rounded-xl border border-slate-800 space-y-2">
            <div className="flex items-center space-x-2 text-emerald-400 font-bold text-sm">
              <Server className="w-4 h-4" />
              <span>Availability Analysis</span>
            </div>
            <p className="text-slate-300 leading-relaxed">
              {availability?.description ? availability.description : "Insufficient data"}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}