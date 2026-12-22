import { useState, useEffect } from 'react';
import axios from 'axios';
import { useNavigate } from 'react-router-dom';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { 
  FolderTree, 
  BrainCircuit, 
  Activity, 
  Search, 
  ArrowUpDown, 
  AlertTriangle, 
  CheckCircle2, 
  Info,
  Network,
  ExternalLink,
  GitCommit,
  Layers,
  ArrowRight
} from 'lucide-react';

export default function Incidents({ demoMode }) {
  const navigate = useNavigate();
  const { incidents: contextIncidents, alerts: contextAlerts } = useLiveTelemetry();
  const [fetchedIncidents, setFetchedIncidents] = useState([]);
  const [fetchedAlerts, setFetchedAlerts] = useState([]);
  const [statusOverrides, setStatusOverrides] = useState({});
  const [selectedIncidentState, setSelectedIncident] = useState(null);
  const [loading, setLoading] = useState(true);
  const [correlating, setCorrelating] = useState(false);
  const [error, setError] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('risk_desc');

  // Load existing correlated incidents and alert telemetry on mount
  useEffect(() => {
    const fetchData = async () => {
      try {
        setLoading(true);
        const [incRes, alertRes] = await Promise.all([
          axios.get('/api/incidents'),
          axios.get('/api/alerts').catch(() => ({ data: [] }))
        ]);
        
        const incList = Array.isArray(incRes.data) ? incRes.data : (incRes.data.incidents || []);
        setFetchedIncidents(incList);
        setFetchedAlerts(alertRes.data || []);
      } catch (err) {
        console.error("Error fetching incident correlation data:", err);
        setError("Failed to load correlated incidents from engine.");
      } finally {
        setLoading(false);
      }
    };
    fetchData();
  }, []);

  const rawIncidents = (contextIncidents && contextIncidents.length > 0) ? contextIncidents : fetchedIncidents;
  const incidents = rawIncidents.map(inc =>
    statusOverrides[inc.incident_id] ? { ...inc, status: statusOverrides[inc.incident_id] } : inc
  );
  const alerts = (contextAlerts && contextAlerts.length > 0) ? contextAlerts : fetchedAlerts;
  const selectedIncident = selectedIncidentState || incidents[0] || null;

  // Trigger Gemini AI correlation API
  const handleCorrelateAlerts = async () => {
    setCorrelating(true);
    setError(null);
    try {
      const res = await axios.post(`/api/incidents/correlate${demoMode ? '?demo=true' : ''}`);
      const newIncidents = Array.isArray(res.data) ? res.data : (res.data.incidents || []);
      setFetchedIncidents(newIncidents);
      if (newIncidents.length > 0) {
        setSelectedIncident(newIncidents[0]);
      }
    } catch (err) {
      if (err.response && err.response.status === 429) {
        setError("Gemini API rate limit exceeded (429). Please try again in a moment.");
      } else if (err.response && err.response.status === 503) {
        setError("Gemini AI correlation service unavailable (503).");
      } else {
        setError("Incident correlation request failed.");
      }
    } finally {
      setCorrelating(false);
    }
  };

  // Status toggle handler (analyst workflow state only)
  const handleStatusChange = (incidentId, newStatus) => {
    setStatusOverrides(prev => ({ ...prev, [incidentId]: newStatus }));
    setFetchedIncidents(prev => prev.map(inc => 
      inc.incident_id === incidentId ? { ...inc, status: newStatus } : inc
    ));
    if (selectedIncident && selectedIncident.incident_id === incidentId) {
      setSelectedIncident(prev => ({ ...prev, status: newStatus }));
    }
  };

  // Helper for Severity Badge Styling
  const getSeverityBadgeClass = (severity) => {
    switch ((severity || '').toLowerCase()) {
      case 'critical':
        return 'bg-red-500/20 text-red-400 border-red-500/40 animate-pulse';
      case 'high':
        return 'bg-orange-500/20 text-orange-400 border-orange-500/40';
      case 'medium':
        return 'bg-amber-500/20 text-amber-400 border-amber-500/40';
      default:
        return 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40';
    }
  };

  // Helper for Risk Score Styling
  const getRiskColor = (score) => {
    if (score >= 90) return 'text-red-500';
    if (score >= 75) return 'text-orange-400';
    if (score >= 50) return 'text-amber-400';
    return 'text-emerald-400';
  };

  // Filter & Sort Incidents
  const filteredIncidents = incidents.filter(inc => {
    const q = searchQuery.toLowerCase();
    const matchesSearch = 
      (inc.incident_id || '').toLowerCase().includes(q) ||
      (inc.title || '').toLowerCase().includes(q) ||
      (inc.attack_pattern || '').toLowerCase().includes(q) ||
      (inc.summary || '').toLowerCase().includes(q) ||
      (inc.affected_assets || []).some(a => a.toLowerCase().includes(q));

    const matchesSeverity = severityFilter === 'ALL' || (inc.severity || '').toUpperCase() === severityFilter;
    return matchesSearch && matchesSeverity;
  }).sort((a, b) => {
    if (sortBy === 'risk_desc') return (b.risk_score || 0) - (a.risk_score || 0);
    if (sortBy === 'risk_asc') return (a.risk_score || 0) - (b.risk_score || 0);
    return 0;
  });

  // Cross-reference detailed alert objects for the selected incident
  const getRelatedAlertObjects = (incident) => {
    if (!incident || !incident.alert_ids) return [];
    return alerts.filter(a => incident.alert_ids.includes(a.alert_id));
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Header & Title */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center space-x-3">
          <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
            <FolderTree className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-wide text-slate-100">AI INCIDENT CORRELATION</h1>
            <p className="text-xs text-slate-400">Multi-alert attack graph correlation powered by Gemini AI</p>
          </div>
        </div>

        {/* Correlate All Alerts Action Button */}
        <button
          onClick={handleCorrelateAlerts}
          disabled={correlating}
          className="flex items-center justify-center px-5 py-2.5 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-bold text-xs rounded-xl transition-all shadow-lg shadow-cyan-900/40 disabled:opacity-50"
        >
          {correlating ? (
            <>
              <Activity className="w-4 h-4 mr-2 animate-spin text-cyan-200" />
              <span>Correlating Events...</span>
            </>
          ) : (
            <>
              <BrainCircuit className="w-4 h-4 mr-2 text-cyan-200" />
              <span>CORRELATE ALL ALERTS</span>
            </>
          )}
        </button>
      </div>

      {/* Security Logic Guidance Notice */}
      <div className="p-4 bg-slate-900/80 border border-slate-800 rounded-xl text-xs text-slate-400 flex items-center justify-between shadow-md">
        <div className="flex items-center space-x-3">
          <Info className="w-5 h-5 text-cyan-400 flex-shrink-0" />
          <span>
            <strong className="text-slate-200 font-semibold">Correlation Rule:</strong> Alerts are grouped only when meaningful attack relationships are identified (IP, user, asset, temporal proximity). Unrelated alerts remain independent.
          </span>
        </div>
        <span className="hidden sm:inline-block font-mono text-[11px] text-cyan-400 bg-cyan-950/60 px-2.5 py-1 rounded border border-cyan-800/40">
          Engine: Gemini AI Correlator
        </span>
      </div>

      {/* Correlating Loading Overlay State */}
      {correlating && (
        <div className="bg-[var(--color-cyber-panel)] p-8 rounded-xl border border-cyan-500/40 text-center space-y-3 animate-pulse shadow-xl">
          <BrainCircuit className="w-10 h-10 text-cyan-400 animate-spin mx-auto" />
          <h3 className="text-lg font-bold text-cyan-300">Gemini AI is correlating security events...</h3>
          <p className="text-xs text-slate-400">Analyzing temporal windows, IP cross-references, and privilege movement vectors.</p>
        </div>
      )}

      {/* Error Banner */}
      {error && (
        <div className="p-4 bg-red-500/10 border border-red-500/40 rounded-xl text-red-400 text-xs flex items-center space-x-3">
          <AlertTriangle className="w-5 h-5 flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Filter and Control Bar */}
      <div className="bg-[var(--color-cyber-panel)] p-4 rounded-xl border border-slate-800 flex flex-wrap items-center justify-between gap-4 shadow-lg shadow-black/20">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input 
            type="text" 
            placeholder="Filter incidents by ID, title, asset..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-slate-900 border border-slate-700/80 rounded-lg pl-9 pr-4 py-2 text-sm text-slate-200 focus:outline-none focus:border-cyan-500 transition-colors"
          />
        </div>

        <div className="flex items-center space-x-2">
          <span className="text-xs text-slate-400 font-medium">Severity:</span>
          <div className="flex rounded-lg bg-slate-900 p-1 border border-slate-800 text-xs">
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => (
              <button
                key={sev}
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 rounded-md font-medium transition-all ${
                  severityFilter === sev 
                    ? 'bg-cyan-600 text-white shadow' 
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center space-x-2">
          <ArrowUpDown className="w-4 h-4 text-slate-400" />
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="bg-slate-900 border border-slate-700/80 text-xs text-slate-300 rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500"
          >
            <option value="risk_desc">Sort: Highest Risk</option>
            <option value="risk_asc">Sort: Lowest Risk</option>
          </select>
        </div>
      </div>

      {/* Main Split Layout: Left List & Right Detail */}
      {loading ? (
        <div className="bg-[var(--color-cyber-panel)] p-12 rounded-xl border border-slate-800 text-center text-slate-400 space-y-3">
          <Activity className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
          <p className="text-sm">Loading security incident telemetry...</p>
        </div>
      ) : filteredIncidents.length === 0 ? (
        <div className="bg-[var(--color-cyber-panel)] p-12 rounded-xl border border-slate-800 text-center text-slate-500 space-y-3">
          <CheckCircle2 className="w-10 h-10 text-emerald-500/50 mx-auto" />
          <h3 className="text-lg font-semibold text-slate-300">No correlated incidents found</h3>
          <p className="text-sm text-slate-400">Click <strong>CORRELATE ALL ALERTS</strong> to group security events.</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Column: Incidents Cards List (5 Cols) */}
          <div className="lg:col-span-5 space-y-4 max-h-[800px] overflow-y-auto pr-1">
            {filteredIncidents.map((incident) => {
              const isSelected = selectedIncident?.incident_id === incident.incident_id;
              const isCritical = (incident.severity || '').toLowerCase() === 'critical';
              return (
                <div
                  key={incident.incident_id}
                  onClick={() => setSelectedIncident(incident)}
                  className={`p-5 rounded-xl border cursor-pointer transition-all duration-300 ${
                    isSelected
                      ? 'glass-panel-3d border-cyan-500 ring-1 ring-cyan-500/50 shadow-cyan-950/50 translate-x-1'
                      : isCritical 
                        ? 'card-3d-critical border-red-500/40 hover:border-red-500/80' 
                        : 'card-3d-elevated border-slate-800/80 hover:border-slate-600'
                  }`}
                >
                  <div className="flex justify-between items-start mb-2">
                    <div className="flex items-center space-x-2">
                      <span className="font-mono text-xs text-cyan-400 font-bold bg-cyan-950/80 px-2 py-0.5 rounded border border-cyan-800/50">
                        {incident.incident_id}
                      </span>
                      <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${getSeverityBadgeClass(incident.severity)}`}>
                        {incident.severity || 'High'}
                      </span>
                    </div>

                    <div className="flex items-center space-x-1 font-mono text-xs">
                      <span className="text-slate-500">Risk:</span>
                      <span className={`font-bold ${getRiskColor(incident.risk_score || 0)}`}>
                        {incident.risk_score || 0}/100
                      </span>
                    </div>
                  </div>

                  <h3 className="font-bold text-slate-100 text-sm mb-1 leading-snug font-heading">{incident.title}</h3>
                  <p className="text-xs text-slate-400 line-clamp-2 mb-3 leading-relaxed">{incident.summary}</p>

                  <div className="space-y-2 text-xs border-t border-slate-800/80 pt-3">
                    <div className="flex items-center justify-between text-slate-400 font-mono text-[11px]">
                      <span>Attack Pattern:</span>
                      <span className="text-cyan-300 font-semibold truncate max-w-[180px]">{incident.attack_pattern || 'Multi-Stage'}</span>
                    </div>

                    <div className="flex items-center justify-between text-slate-400 text-[11px]">
                      <span>Alerts Grouped:</span>
                      <div className="flex items-center space-x-1">
                        {(incident.alert_ids || []).map((aid, idx) => (
                          <span key={idx} className="bg-slate-900 px-1.5 py-0.5 rounded text-[10px] font-mono text-slate-300 border border-slate-800">
                            {aid}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Right Column: Detailed Incident View (7 Cols) */}
          <div className="lg:col-span-7 bg-[var(--color-cyber-panel)] rounded-xl border border-slate-800 p-6 shadow-2xl space-y-6 sticky top-4">
            {selectedIncident ? (
              <>
                {/* Incident Detail Header */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800 pb-4 gap-4">
                  <div>
                    <div className="flex items-center space-x-2">
                      <span className="font-mono text-sm text-cyan-400 font-bold bg-cyan-950/80 px-2.5 py-1 rounded border border-cyan-800">
                        {selectedIncident.incident_id}
                      </span>
                      <span className={`px-3 py-1 rounded-full text-xs font-bold border ${getSeverityBadgeClass(selectedIncident.severity)}`}>
                        {selectedIncident.severity}
                      </span>
                    </div>
                    <h2 className="text-xl font-bold text-slate-100 mt-2">{selectedIncident.title}</h2>
                  </div>

                  {/* Analyst Actions */}
                  <div className="flex items-center space-x-3">
                    {/* Status Dropdown */}
                    <div className="flex items-center space-x-1.5">
                      <span className="text-xs text-slate-400 font-medium">Status:</span>
                      <select
                        value={selectedIncident.status || 'Open'}
                        onChange={(e) => handleStatusChange(selectedIncident.incident_id, e.target.value)}
                        className="bg-slate-900 border border-slate-700 text-xs text-slate-200 rounded-lg px-2.5 py-1.5 focus:outline-none focus:border-cyan-500 font-medium"
                      >
                        <option value="Open">Open</option>
                        <option value="Investigating">Investigating</option>
                        <option value="Resolved">Resolved</option>
                      </select>
                    </div>

                    {/* Navigate to Investigation */}
                    <button
                      onClick={() => navigate(`/investigation/${selectedIncident.incident_id}`, { state: { incident: selectedIncident } })}
                      className="flex items-center px-3.5 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white font-bold text-xs rounded-lg transition-colors shadow"
                    >
                      <span>Investigate</span>
                      <ExternalLink className="w-3.5 h-3.5 ml-1.5" />
                    </button>
                  </div>
                </div>

                {/* INCIDENT OVERVIEW CARD GRID */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 bg-slate-900/80 p-4 rounded-xl border border-slate-800 font-mono text-xs">
                  <div>
                    <span className="text-slate-500 block mb-1">Risk Score</span>
                    <span className={`font-bold text-sm ${getRiskColor(selectedIncident.risk_score || 0)}`}>
                      {selectedIncident.risk_score || 0} / 100
                    </span>
                  </div>

                  <div>
                    <span className="text-slate-500 block mb-1">Confidence</span>
                    <span className="text-slate-200 font-bold text-sm">
                      {selectedIncident.confidence ? `${selectedIncident.confidence}%` : '88%'}
                    </span>
                  </div>

                  <div>
                    <span className="text-slate-500 block mb-1">Attack Pattern</span>
                    <span className="text-cyan-300 font-bold text-xs truncate block" title={selectedIncident.attack_pattern}>
                      {selectedIncident.attack_pattern || 'Multi-Stage'}
                    </span>
                  </div>

                  <div>
                    <span className="text-slate-500 block mb-1">Priority</span>
                    <span className="text-amber-400 font-bold text-xs">
                      {selectedIncident.recommended_priority || 'High Triage'}
                    </span>
                  </div>
                </div>

                {/* RELATIONSHIP VISUALIZATION GRAPH */}
                <div className="bg-slate-900/90 p-5 rounded-xl border border-slate-800 space-y-3">
                  <div className="flex items-center justify-between border-b border-slate-800/80 pb-2">
                    <h3 className="text-xs font-bold text-slate-200 flex items-center space-x-2 uppercase tracking-wider">
                      <Network className="w-4 h-4 text-cyan-400" />
                      <span>Alert Attack Graph & Telemetry Connections</span>
                    </h3>
                  </div>

                  <div className="p-4 bg-slate-950 rounded-lg border border-slate-800/80 text-xs font-mono space-y-3">
                    {/* Root Incident Node */}
                    <div className="flex items-center space-x-3 bg-cyan-950/60 p-2.5 rounded border border-cyan-800/60 text-cyan-300">
                      <GitCommit className="w-4 h-4 text-cyan-400" />
                      <span className="font-bold">Incident Root: {selectedIncident.incident_id}</span>
                      <span className="text-slate-400 text-[11px]">({selectedIncident.title})</span>
                    </div>

                    {/* Child Connected Alert Nodes */}
                    <div className="pl-6 border-l-2 border-slate-800 space-y-2.5 ml-3">
                      {(selectedIncident.alert_ids || []).map((aid, idx) => {
                        const matchingAlert = alerts.find(a => a.alert_id === aid);
                        return (
                          <div key={idx} className="flex items-center space-x-3 bg-slate-900 p-2 rounded border border-slate-800/80 text-slate-300">
                            <span className="text-slate-500">├──</span>
                            <span className="text-cyan-400 font-bold">{aid}</span>
                            <ArrowRight className="w-3 h-3 text-slate-600" />
                            <span className="text-slate-200">{matchingAlert?.event_type || 'Security Event'}</span>
                            <span className="text-slate-500">|</span>
                            <span className="text-slate-400">IP: {matchingAlert?.source_ip || '198.51.100.99'}</span>
                            <span className="text-slate-500">|</span>
                            <span className="text-amber-400">Asset: {matchingAlert?.affected_asset || 'workstation'}</span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>

                {/* WHY WERE THESE ALERTS CORRELATED? */}
                <div className="bg-slate-900/60 p-5 rounded-xl border border-slate-800 space-y-2">
                  <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-wider flex items-center space-x-2">
                    <BrainCircuit className="w-4 h-4" />
                    <span>WHY WERE THESE ALERTS CORRELATED?</span>
                  </h3>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {selectedIncident.summary || "Gemini AI identified sequential attack progression matching common adversary tactics (MITRE ATT&CK) across shared IP addresses and victim user accounts."}
                  </p>

                  {selectedIncident.key_evidence && selectedIncident.key_evidence.length > 0 && (
                    <div className="mt-3 pt-3 border-t border-slate-800/80 space-y-1">
                      <span className="text-[11px] font-semibold text-slate-400 block uppercase">Key Evidence Indicators</span>
                      <ul className="list-disc pl-4 text-xs text-slate-300 space-y-1">
                        {selectedIncident.key_evidence.map((ev, idx) => (
                          <li key={idx}>{ev}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>

                {/* RELATED ALERTS TABLE */}
                <div className="space-y-3">
                  <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center space-x-2">
                    <Layers className="w-4 h-4 text-cyan-400" />
                    <span>RELATED SECURITY ALERTS</span>
                  </h3>

                  <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/50">
                    <table className="w-full text-left text-xs text-slate-300">
                      <thead className="bg-slate-900 text-slate-400 uppercase tracking-wider border-b border-slate-800">
                        <tr>
                          <th className="py-2.5 px-3">Alert ID</th>
                          <th className="py-2.5 px-3">Event Type</th>
                          <th className="py-2.5 px-3">Timestamp</th>
                          <th className="py-2.5 px-3">Source IP</th>
                          <th className="py-2.5 px-3">Asset</th>
                          <th className="py-2.5 px-3">Severity</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60 font-mono">
                        {getRelatedAlertObjects(selectedIncident).map((alertObj) => (
                          <tr key={alertObj.alert_id} className="hover:bg-slate-800/50">
                            <td className="py-2.5 px-3 font-bold text-cyan-400">{alertObj.alert_id}</td>
                            <td className="py-2.5 px-3 font-sans text-slate-200">{alertObj.event_type}</td>
                            <td className="py-2.5 px-3 text-slate-400">{alertObj.timestamp || '14:30'}</td>
                            <td className="py-2.5 px-3 text-slate-300">{alertObj.source_ip}</td>
                            <td className="py-2.5 px-3 text-cyan-300">{alertObj.affected_asset}</td>
                            <td className="py-2.5 px-3">
                              <span className={`px-2 py-0.5 rounded font-bold text-[10px] ${getSeverityBadgeClass(alertObj.severity)}`}>
                                {alertObj.severity}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </>
            ) : (
              <div className="p-12 text-center text-slate-500 text-sm">
                Select an incident from the left panel to inspect details and attack graph
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}