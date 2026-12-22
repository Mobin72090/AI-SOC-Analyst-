import { useState, useEffect } from 'react';
import axios from 'axios';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { 
  ShieldAlert, 
  Search, 
  Filter, 
  ArrowUpDown, 
  BrainCircuit, 
  X, 
  Clock, 
  Server, 
  Activity, 
  AlertTriangle, 
  CheckCircle2, 
  ChevronRight,
  Shield,
  Radio
} from 'lucide-react';

export default function Threats({ demoMode }) {
  const { alerts: contextAlerts } = useLiveTelemetry();
  const [fetchedAlerts, setFetchedAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('risk_desc');
  const [selectedThreat, setSelectedThreat] = useState(null);
  
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [aiError, setAiError] = useState(null);

  useEffect(() => {
    const fetchThreats = async () => {
      try {
        setLoading(true);
        const res = await axios.get('/api/alerts');
        setFetchedAlerts(res.data || []);
      } catch (err) {
        console.error("Failed to fetch alerts for threats view:", err);
      } finally {
        setLoading(false);
      }
    };
    fetchThreats();
  }, []);

  const alerts = (contextAlerts && contextAlerts.length > 0) ? contextAlerts : fetchedAlerts;

  const getRiskScore = (threat) => {
    if (threat.risk_score !== undefined) return threat.risk_score;
    const sev = (threat.severity || '').toLowerCase();
    if (sev === 'critical') return 95;
    if (sev === 'high') return 80;
    if (sev === 'medium') return 55;
    return 25;
  };

  const getConfidence = (threat) => {
    if (threat.confidence) return `${threat.confidence}%`;
    const sev = (threat.severity || '').toLowerCase();
    if (sev === 'critical') return '94%';
    if (sev === 'high') return '88%';
    if (sev === 'medium') return '75%';
    return '60%';
  };

  const threatTypes = Array.from(new Set(alerts.map(a => a.event_type || 'Unknown'))).filter(Boolean);

  const filteredThreats = alerts.filter(threat => {
    const query = searchQuery.toLowerCase();
    const matchesSearch = 
      (threat.alert_id || '').toLowerCase().includes(query) ||
      (threat.event_type || '').toLowerCase().includes(query) ||
      (threat.source_ip || '').toLowerCase().includes(query) ||
      (threat.affected_asset || '').toLowerCase().includes(query) ||
      (threat.description || '').toLowerCase().includes(query);

    const matchesSeverity = severityFilter === 'ALL' || (threat.severity || '').toUpperCase() === severityFilter;
    const matchesType = typeFilter === 'ALL' || threat.event_type === typeFilter;

    return matchesSearch && matchesSeverity && matchesType;
  }).sort((a, b) => {
    if (sortBy === 'risk_desc') return getRiskScore(b) - getRiskScore(a);
    if (sortBy === 'risk_asc') return getRiskScore(a) - getRiskScore(b);
    if (sortBy === 'newest') {
      const timeA = new Date(a.timestamp || 0).getTime();
      const timeB = new Date(b.timestamp || 0).getTime();
      return timeB - timeA;
    }
    return 0;
  });

  const handleOpenDetail = (threat) => {
    setSelectedThreat(threat);
    setAiAnalysis(null);
    setAiError(null);
  };

  const handleRunAiAnalysis = async (alertId) => {
    setAnalyzing(true);
    setAiError(null);
    try {
      const res = await axios.post(`/api/alerts/${alertId}/analyze${demoMode ? '?demo=true' : ''}`);
      setAiAnalysis(res.data);
    } catch (err) {
      if (err.response && err.response.status === 429) {
        setAiError("Gemini API rate limit exceeded. Demo mode active.");
      } else if (err.response && err.response.status === 503) {
        setAiError("Gemini AI service unavailable.");
      } else {
        setAiError("AI Analysis request failed.");
      }
    } finally {
      setAnalyzing(false);
    }
  };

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

  const getRiskColor = (score) => {
    if (score >= 90) return 'text-red-500';
    if (score >= 75) return 'text-orange-400';
    if (score >= 50) return 'text-amber-400';
    return 'text-emerald-400';
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10 select-none">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div className="flex items-center space-x-3">
          <div className="p-2 rounded-xl bg-red-500/10 border border-red-500/30 text-red-400">
            <ShieldAlert className="w-6 h-6" />
          </div>
          <div>
            <h1 className="font-heading text-2xl font-extrabold tracking-wide text-slate-100">THREAT INTELLIGENCE</h1>
            <p className="text-xs text-slate-400">Real-time telemetry and risk classification surface</p>
          </div>
        </div>

        <div className="flex items-center space-x-3 text-xs font-mono">
          <div className="glass-panel-3d px-3.5 py-2 rounded-xl border border-slate-800 flex items-center space-x-2">
            <Radio className="w-4 h-4 text-cyan-400 animate-pulse" />
            <span className="text-slate-300">Active Threats: <strong className="text-cyan-400 font-mono">{filteredThreats.length}</strong></span>
          </div>
        </div>
      </div>

      {/* 3D Glass Filter & Control Bar */}
      <div className="glass-panel-3d p-4 rounded-2xl border border-slate-800/80 flex flex-wrap items-center justify-between gap-4 shadow-xl">
        {/* Search */}
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500" />
          <input 
            type="text" 
            placeholder="Search by ID, Threat Type, IP, Asset..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl pl-10 pr-4 py-2 text-sm text-slate-200 focus:outline-none focus:border-cyan-500 transition-colors font-sans"
          />
          {searchQuery && (
            <button onClick={() => setSearchQuery('')} className="absolute right-3.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        {/* Severity Pill Filter */}
        <div className="flex items-center space-x-2">
          <Filter className="w-4 h-4 text-slate-400 hidden sm:block" />
          <span className="text-xs text-slate-400 font-medium hidden sm:inline">Severity:</span>
          <div className="flex rounded-xl bg-slate-900/90 p-1 border border-slate-800 text-xs font-mono">
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => (
              <button
                key={sev}
                onClick={() => setSeverityFilter(sev)}
                className={`px-3 py-1 rounded-lg font-bold transition-all ${
                  severityFilter === sev 
                    ? 'bg-cyan-600 text-white shadow-md shadow-cyan-950' 
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
        </div>

        {/* Threat Type Pill */}
        <div className="flex items-center space-x-2 min-w-[160px]">
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="bg-slate-900/90 border border-slate-700/80 text-xs text-slate-300 rounded-xl px-3 py-2 focus:outline-none focus:border-cyan-500 w-full font-sans"
          >
            <option value="ALL">All Threat Types</option>
            {threatTypes.map(t => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </div>

        {/* Sort by */}
        <div className="flex items-center space-x-2">
          <ArrowUpDown className="w-4 h-4 text-slate-400" />
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="bg-slate-900/90 border border-slate-700/80 text-xs text-slate-300 rounded-xl px-3 py-2 focus:outline-none focus:border-cyan-500 font-sans"
          >
            <option value="risk_desc">Sort: Highest Risk</option>
            <option value="risk_asc">Sort: Lowest Risk</option>
            <option value="newest">Sort: Detection Time</option>
          </select>
        </div>
      </div>

      {/* 3D Glass Threats Table */}
      {loading ? (
        <div className="glass-panel-3d p-12 rounded-2xl border border-slate-800 text-center text-slate-400 space-y-3">
          <Activity className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
          <p className="text-sm">Loading security threat telemetry...</p>
        </div>
      ) : filteredThreats.length === 0 ? (
        <div className="glass-panel-3d p-12 rounded-2xl border border-slate-800 text-center text-slate-500 space-y-3">
          <CheckCircle2 className="w-10 h-10 text-emerald-500/50 mx-auto" />
          <h3 className="text-lg font-semibold text-slate-300 font-heading">No matching threats found</h3>
          <p className="text-sm text-slate-400">Try adjusting your search query or filters.</p>
        </div>
      ) : (
        <div className="glass-panel-3d rounded-2xl border border-slate-800/80 overflow-hidden shadow-2xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm text-slate-300">
              <thead className="bg-slate-900/90 text-xs uppercase tracking-wider text-slate-400 border-b border-slate-800 font-mono">
                <tr>
                  <th className="py-3.5 px-4 font-semibold">Alert ID</th>
                  <th className="py-3.5 px-4 font-semibold">Threat Name / Type</th>
                  <th className="py-3.5 px-4 font-semibold">Severity</th>
                  <th className="py-3.5 px-4 font-semibold">Risk Score</th>
                  <th className="py-3.5 px-4 font-semibold">Confidence</th>
                  <th className="py-3.5 px-4 font-semibold">Source IP</th>
                  <th className="py-3.5 px-4 font-semibold">Affected Asset</th>
                  <th className="py-3.5 px-4 font-semibold">Detection Time</th>
                  <th className="py-3.5 px-4 font-semibold">Status</th>
                  <th className="py-3.5 px-4 text-right font-semibold">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-sans">
                {filteredThreats.map((threat) => {
                  const risk = getRiskScore(threat);
                  const confidence = getConfidence(threat);
                  return (
                    <tr 
                      key={threat.alert_id}
                      onClick={() => handleOpenDetail(threat)}
                      className="hover:bg-slate-800/50 cursor-pointer transition-all group hover:-translate-y-0.5"
                    >
                      <td className="py-3.5 px-4 font-mono text-xs text-cyan-400 font-bold">
                        {threat.alert_id || 'Data unavailable'}
                      </td>
                      <td className="py-3.5 px-4 font-medium text-slate-200">
                        {threat.event_type || 'Security Anomaly'}
                      </td>
                      <td className="py-3.5 px-4">
                        <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-bold border ${getSeverityBadgeClass(threat.severity)}`}>
                          {threat.severity || 'Medium'}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 font-mono font-bold">
                        <div className="flex items-center space-x-2">
                          <span className={`${getRiskColor(risk)} text-sm`}>{risk}</span>
                          <div className="w-12 bg-slate-900 h-1.5 rounded-full overflow-hidden border border-slate-800">
                            <div 
                              className={`h-full rounded-full ${risk >= 90 ? 'bg-red-500' : risk >= 75 ? 'bg-orange-400' : risk >= 50 ? 'bg-amber-400' : 'bg-emerald-400'}`} 
                              style={{ width: `${risk}%` }} 
                            />
                          </div>
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs text-slate-400">
                        {confidence}
                      </td>
                      <td className="py-3.5 px-4 font-mono text-xs text-slate-300">
                        {threat.source_ip || 'Data unavailable'}
                      </td>
                      <td className="py-3.5 px-4 text-slate-300 font-mono text-xs">
                        {threat.affected_asset || 'Data unavailable'}
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-400 font-mono">
                        {threat.timestamp || '2026-09-12 14:30'}
                      </td>
                      <td className="py-3.5 px-4">
                        <span className="inline-flex items-center px-2 py-0.5 rounded-md text-xs font-medium bg-slate-900 text-slate-300 border border-slate-800">
                          {threat.status || 'Active'}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-right">
                        <button 
                          onClick={(e) => {
                            e.stopPropagation();
                            handleOpenDetail(threat);
                          }}
                          className="p-1.5 rounded-lg bg-slate-800/80 hover:bg-cyan-600 text-slate-400 group-hover:text-white transition-colors"
                          title="View Details"
                        >
                          <ChevronRight className="w-4 h-4" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Threat Detail 3D Glass Modal */}
      {selectedThreat && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-4">
          <div className="glass-panel-3d border border-slate-700/50 rounded-2xl max-w-2xl w-full max-h-[90vh] flex flex-col overflow-hidden shadow-2xl animate-in fade-in zoom-in-95 duration-150">
            {/* Modal Header */}
            <div className="p-6 border-b border-slate-800/80 flex items-center justify-between bg-slate-900/60">
              <div className="flex items-center space-x-3">
                <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
                  <Shield className="w-6 h-6" />
                </div>
                <div>
                  <h2 className="text-xl font-bold font-heading text-slate-100 flex items-center space-x-2">
                    <span>{selectedThreat.event_type || 'Threat Detail'}</span>
                    <span className="text-xs font-mono text-cyan-400 bg-cyan-950/80 px-2 py-0.5 rounded border border-cyan-800/60">
                      {selectedThreat.alert_id}
                    </span>
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">Threat Telemetry & Forensic Context</p>
                </div>
              </div>
              <button 
                onClick={() => setSelectedThreat(null)}
                className="p-2 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 overflow-y-auto space-y-6 flex-1 text-sm">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 bg-slate-900/90 p-4 rounded-xl border border-slate-800 font-mono text-xs shadow-inner">
                <div>
                  <span className="text-slate-500 block mb-1">Severity</span>
                  <span className={`px-2 py-0.5 rounded font-bold inline-block border ${getSeverityBadgeClass(selectedThreat.severity)}`}>
                    {selectedThreat.severity || 'Medium'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block mb-1">Risk Score</span>
                  <span className={`font-bold text-sm ${getRiskColor(getRiskScore(selectedThreat))}`}>
                    {getRiskScore(selectedThreat)} / 100
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block mb-1">Confidence</span>
                  <span className="text-slate-200 font-bold text-sm">
                    {getConfidence(selectedThreat)}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block mb-1">Status</span>
                  <span className="text-slate-300 font-bold">
                    {selectedThreat.status || 'Active'}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="bg-slate-900/50 p-4 rounded-xl border border-slate-800 space-y-2">
                  <div className="flex items-center text-slate-400 text-xs font-semibold">
                    <Server className="w-3.5 h-3.5 mr-1.5 text-cyan-400" />
                    NETWORK & INFRASTRUCTURE
                  </div>
                  <div>
                    <p className="text-xs text-slate-500">Source IP Address</p>
                    <p className="font-mono text-slate-200 font-medium">{selectedThreat.source_ip || 'Data unavailable'}</p>
                  </div>
                  <div>
                    <p className="text-xs text-slate-500">Affected Asset</p>
                    <p className="font-mono text-cyan-400 font-medium">{selectedThreat.affected_asset || 'Data unavailable'}</p>
                  </div>
                </div>

                <div className="bg-slate-900/50 p-4 rounded-xl border border-slate-800 space-y-2">
                  <div className="flex items-center text-slate-400 text-xs font-semibold">
                    <Clock className="w-3.5 h-3.5 mr-1.5 text-cyan-400" />
                    TIMESTAMPS & CATEGORY
                  </div>
                  <div>
                    <p className="text-xs text-slate-500">Detection Timestamp</p>
                    <p className="font-mono text-slate-200 font-medium">{selectedThreat.timestamp || '2026-09-12 14:30'}</p>
                  </div>
                  <div>
                    <p className="text-xs text-slate-500">Classification</p>
                    <p className="font-mono text-slate-300 font-medium">{selectedThreat.event_type || 'Security Anomaly'}</p>
                  </div>
                </div>
              </div>

              <div className="bg-slate-900/50 p-4 rounded-xl border border-slate-800 space-y-1">
                <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider font-mono">Event Description</h4>
                <p className="text-slate-300 text-sm leading-relaxed">{selectedThreat.description || 'Data unavailable'}</p>
              </div>

              {/* Gemini AI Integration Section */}
              <div className="bg-gradient-to-br from-slate-900 to-cyan-950/40 p-5 rounded-xl border border-cyan-800/40 space-y-4 shadow-lg">
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <BrainCircuit className="w-5 h-5 text-cyan-400" />
                    <h3 className="font-bold text-cyan-300 font-heading">GEMINI AI THREAT ANALYSIS</h3>
                  </div>
                  <button
                    onClick={() => handleRunAiAnalysis(selectedThreat.alert_id)}
                    disabled={analyzing}
                    className="flex items-center px-4 py-2 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white text-xs font-bold rounded-xl transition-all disabled:opacity-50 shadow-md shadow-cyan-950"
                  >
                    {analyzing ? (
                      <>
                        <Activity className="w-3.5 h-3.5 mr-2 animate-spin" />
                        Analyzing...
                      </>
                    ) : (
                      <>
                        <BrainCircuit className="w-3.5 h-3.5 mr-2" />
                        Run AI Analysis
                      </>
                    )}
                  </button>
                </div>

                {aiError && (
                  <div className="p-3 bg-red-500/10 border border-red-500/40 rounded-lg text-red-400 text-xs flex items-center space-x-2">
                    <AlertTriangle className="w-4 h-4 flex-shrink-0" />
                    <span>{aiError}</span>
                  </div>
                )}

                {aiAnalysis ? (
                  <div className="space-y-3 pt-2 text-xs">
                    <div className="grid grid-cols-2 gap-3">
                      <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800">
                        <span className="text-slate-500 block mb-1">AI Classification</span>
                        <span className={`font-bold text-sm ${aiAnalysis.classification === 'Suspicious' ? 'text-amber-400' : 'text-emerald-400'}`}>
                          {aiAnalysis.classification || 'Data unavailable'}
                        </span>
                      </div>
                      <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800">
                        <span className="text-slate-500 block mb-1">AI Calculated Risk</span>
                        <span className="font-mono font-bold text-sm text-cyan-400">
                          {aiAnalysis.risk_score !== undefined ? `${aiAnalysis.risk_score}/100` : 'Data unavailable'}
                        </span>
                      </div>
                    </div>

                    <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 space-y-1">
                      <span className="text-slate-500 block font-semibold font-mono">AI Threat Explanation</span>
                      <p className="text-slate-300 leading-normal">{aiAnalysis.explanation || 'Data unavailable'}</p>
                    </div>

                    {aiAnalysis.recommended_actions && aiAnalysis.recommended_actions.length > 0 && (
                      <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 space-y-1.5">
                        <span className="text-slate-500 block font-semibold font-mono">Recommended Remediation Steps</span>
                        <ul className="list-disc pl-4 space-y-1 text-slate-300">
                          {aiAnalysis.recommended_actions.map((act, i) => (
                            <li key={i}>{act}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="p-4 bg-slate-900/60 rounded-lg border border-slate-800 text-center text-slate-400 text-xs">
                    Click <strong>Run AI Analysis</strong> to query Gemini for real-time risk assessment and remediation.
                  </div>
                )}
              </div>
            </div>

            {/* Modal Footer */}
            <div className="p-4 border-t border-slate-800 bg-slate-900/60 flex justify-end">
              <button 
                onClick={() => setSelectedThreat(null)}
                className="px-5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold transition-colors"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}