import { useState, useEffect, useCallback } from 'react';
import { useParams, useLocation, useNavigate } from 'react-router-dom';
import axios from 'axios';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { 
  BrainCircuit, 
  Activity, 
  Clock, 
  Server, 
  User, 
  AlertTriangle, 
  ArrowLeft, 
  ArrowRight, 
  Target, 
  Layers, 
  Info, 
  FileText, 
  ShieldCheck, 
  Terminal, 
  Eye,
  CheckSquare
} from 'lucide-react';

export default function Investigation({ demoMode }) {
  const { id: routeIncidentId } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const { eventStream, liveState } = useLiveTelemetry();

  // State
  const [incidentsList, setIncidentsList] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(location.state?.incident || null);
  const [investigation, setInvestigation] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [status, setStatus] = useState('Open');

  // Trigger POST /api/incidents/{incident_id}/investigate
  const runInvestigation = useCallback(async (incident, forceDemo = false) => {
    setLoading(true);
    setError(null);
    try {
      const incId = incident.incident_id || 'INC-001';
      const isDemoFlag = demoMode || forceDemo;
      const res = await axios.post(
        `/api/incidents/${incId}/investigate${isDemoFlag ? '?demo=true' : ''}`, 
        incident
      );
      setInvestigation(res.data);
    } catch (err) {
      console.error("Investigation request failed:", err);
      if (err.response && err.response.status === 429) {
        setError("Gemini AI API rate limit exceeded (429). You may use Demo Investigation.");
      } else if (err.response && err.response.status === 503) {
        setError("Gemini AI service unavailable (503). You may use Demo Investigation.");
      } else {
        setError("AI Investigation request encountered an error.");
      }
    } finally {
      setLoading(false);
    }
  }, [demoMode]);

  // Load incidents list if no initial incident passed in state
  useEffect(() => {
    const initData = async () => {
      try {
        const res = await axios.get('/api/incidents');
        const list = Array.isArray(res.data) ? res.data : (res.data.incidents || []);
        setIncidentsList(list);

        let targetInc = location.state?.incident || null;
        if (!targetInc) {
          if (routeIncidentId) {
            targetInc = list.find(i => i.incident_id === routeIncidentId) || list[0];
          } else if (list.length > 0) {
            targetInc = list[0];
          }
        }
        
        if (targetInc) {
          setSelectedIncident(targetInc);
          setStatus(targetInc.status || 'Open');
          runInvestigation(targetInc);
        } else {
          setLoading(false);
        }
      } catch (err) {
        console.error("Error initializing investigation page:", err);
        setError("Failed to fetch incident context.");
        setLoading(false);
      }
    };
    initData();
  }, [routeIncidentId, location.state, runInvestigation]);

  const handleSelectIncidentChange = (e) => {
    const targetId = e.target.value;
    const found = incidentsList.find(i => i.incident_id === targetId);
    if (found) {
      setSelectedIncident(found);
      setStatus(found.status || 'Open');
      runInvestigation(found);
    }
  };

  const handleStatusUpdate = (newStatus) => {
    setStatus(newStatus);
    if (selectedIncident) {
      setSelectedIncident(prev => ({ ...prev, status: newStatus }));
    }
  };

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

  const getRiskColor = (score) => {
    if (score >= 90) return 'text-red-500';
    if (score >= 75) return 'text-orange-400';
    if (score >= 50) return 'text-amber-400';
    return 'text-emerald-400';
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Header Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center space-x-3">
          <button 
            onClick={() => navigate('/incidents')}
            className="p-2 rounded-lg bg-slate-900 border border-slate-800 hover:bg-slate-800 text-slate-400 hover:text-slate-200 transition-colors"
            title="Return to Incidents"
          >
            <ArrowLeft className="w-5 h-5" />
          </button>
          <div>
            <div className="flex items-center space-x-2">
              <h1 className="text-2xl font-bold tracking-wide text-slate-100">AI INCIDENT INVESTIGATION</h1>
              <span className="bg-cyan-950/80 text-cyan-400 text-xs font-mono font-bold px-2.5 py-0.5 rounded border border-cyan-800/60 flex items-center space-x-1">
                <BrainCircuit className="w-3.5 h-3.5 mr-1" />
                <span>AI-GENERATED INVESTIGATION</span>
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">Automated attack reconstruction & forensic evidence analysis</p>
          </div>
        </div>

        {/* Incident Selector Dropdown */}
        {incidentsList.length > 0 && (
          <div className="flex items-center space-x-2 text-xs">
            <span className="text-slate-400 font-medium">Active Incident:</span>
            <select
              value={selectedIncident?.incident_id || ''}
              onChange={handleSelectIncidentChange}
              className="bg-slate-900 border border-slate-700 text-xs text-cyan-400 font-mono font-bold rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500"
            >
              {incidentsList.map(inc => (
                <option key={inc.incident_id} value={inc.incident_id}>
                  {inc.incident_id} - {inc.title}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {/* Human-in-the-loop Analyst Verification Banner */}
      <div className="p-4 bg-slate-900/90 border border-cyan-800/40 rounded-xl text-xs text-slate-300 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 shadow-md">
        <div className="flex items-center space-x-3">
          <Info className="w-5 h-5 text-cyan-400 flex-shrink-0" />
          <span>
            <strong className="text-slate-100 uppercase tracking-wider font-semibold">Human Verification Required:</strong> AI provides investigation assistance. The security analyst must verify findings before taking containment actions.
          </span>
        </div>

        {/* Action Buttons */}
        <div className="flex items-center space-x-2 flex-shrink-0">
          <button
            onClick={() => handleStatusUpdate('Investigating')}
            className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all border ${
              status === 'Investigating' 
                ? 'bg-amber-500/20 text-amber-300 border-amber-500/50' 
                : 'bg-slate-800 hover:bg-slate-700 text-slate-300 border-slate-700'
            }`}
          >
            MARK INVESTIGATING
          </button>
          <button
            onClick={() => handleStatusUpdate('Resolved')}
            className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all border ${
              status === 'Resolved' 
                ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/50' 
                : 'bg-slate-800 hover:bg-slate-700 text-slate-300 border-slate-700'
            }`}
          >
            MARK RESOLVED
          </button>
          <button
            onClick={() => navigate('/incidents')}
            className="px-3 py-1.5 rounded-lg text-xs font-bold bg-cyan-600 hover:bg-cyan-500 text-white transition-colors shadow"
          >
            RETURN TO INCIDENTS
          </button>
        </div>
      </div>

      {/* Loading State */}
      {loading && (
        <div className="bg-[var(--color-cyber-panel)] p-12 rounded-xl border border-cyan-500/40 text-center space-y-4 shadow-2xl animate-pulse">
          <BrainCircuit className="w-12 h-12 text-cyan-400 animate-spin mx-auto" />
          <div className="space-y-1">
            <h3 className="text-lg font-bold text-cyan-300 tracking-wide">Gemini AI is reconstructing the incident...</h3>
            <p className="text-xs text-slate-400">Parsing multi-stage event logs, correlating attack vectors, and mapping MITRE ATT&CK techniques.</p>
          </div>
        </div>
      )}

      {/* Error & Fallback Bar */}
      {error && !loading && (
        <div className="p-5 bg-red-500/10 border border-red-500/40 rounded-xl space-y-3">
          <div className="flex items-center space-x-3 text-red-400 text-xs">
            <AlertTriangle className="w-5 h-5 flex-shrink-0" />
            <span className="font-semibold">{error}</span>
          </div>
          {selectedIncident && (
            <button
              onClick={() => runInvestigation(selectedIncident, true)}
              className="px-4 py-2 bg-amber-600 hover:bg-amber-500 text-white text-xs font-bold rounded-lg transition-colors shadow"
            >
              LOAD DEMO INVESTIGATION DATA
            </button>
          )}
        </div>
      )}

      {/* Main Investigation Display */}
      {!loading && (selectedIncident || investigation) && (
        <div className="space-y-6">
          {/* 1. INCIDENT HEADER CARD */}
          <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl shadow-black/20 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center space-x-3">
                  <span className="font-mono text-sm font-bold text-cyan-400 bg-cyan-950/80 px-3 py-1 rounded border border-cyan-800">
                    {selectedIncident?.incident_id || investigation?.incident_id || 'INC-001'}
                  </span>
                  <span className={`px-3 py-1 rounded-full text-xs font-bold border ${getSeverityBadgeClass(selectedIncident?.severity || investigation?.severity || 'Critical')}`}>
                    {selectedIncident?.severity || investigation?.severity || 'Critical'}
                  </span>
                  {investigation?.is_demo && (
                    <span className="bg-amber-500/20 text-amber-400 border border-amber-500/50 px-2.5 py-0.5 rounded text-[11px] font-bold">
                      DEMO DATA
                    </span>
                  )}
                </div>
                <h2 className="text-xl font-bold text-slate-100 mt-2">
                  {selectedIncident?.title || 'Credential Abuse & Malware Execution'}
                </h2>
              </div>

              {/* Status Indicator */}
              <div className="flex items-center space-x-3">
                <div className="bg-slate-900 px-3.5 py-2 rounded-lg border border-slate-800 text-xs font-mono">
                  <span className="text-slate-500 block text-[10px]">Analyst Status</span>
                  <span className="font-bold text-cyan-400">{status}</span>
                </div>
              </div>
            </div>

            {/* Metrics Bar */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 font-mono text-xs">
              <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
                <span className="text-slate-500 block mb-1">Risk Score</span>
                <span className={`text-lg font-bold ${getRiskColor(selectedIncident?.risk_score || 95)}`}>
                  {selectedIncident?.risk_score || 95} / 100
                </span>
              </div>
              <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
                <span className="text-slate-500 block mb-1">Confidence</span>
                <span className="text-lg font-bold text-slate-200">
                  {selectedIncident?.confidence || 92}%
                </span>
              </div>
              <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
                <span className="text-slate-500 block mb-1">Attack Pattern</span>
                <span className="font-bold text-cyan-300 text-xs truncate block" title={selectedIncident?.attack_pattern}>
                  {selectedIncident?.attack_pattern || 'Initial Access -> Malware Payload'}
                </span>
              </div>
              <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
                <span className="text-slate-500 block mb-1">Attack Stage</span>
                <span className="font-bold text-amber-400 text-xs truncate block">
                  {investigation?.attack_stage || 'Execution / Escalation'}
                </span>
              </div>
            </div>
          </div>

          {/* 11. ATTACK STORY ("UNDERSTANDING THE ATTACK") */}
          <div className="glass-panel-3d p-6 rounded-xl border border-cyan-800/60 shadow-2xl space-y-3 relative overflow-hidden">
            <div className="flex items-center space-x-2 text-cyan-400">
              <BrainCircuit className="w-6 h-6 text-cyan-400" />
              <h2 className="text-lg font-bold tracking-wide text-slate-100 font-heading">RECONSTRUCTED ATTACK STORY</h2>
            </div>
            
            <div className="p-4 bg-slate-900/90 rounded-lg border border-slate-800 text-xs text-slate-300 leading-relaxed space-y-2 font-sans shadow-inner">
              <p className="text-slate-200 font-medium text-sm">
                {investigation?.attack_summary || "Incident exhibits signs of multi-stage compromise involving user credentials and automated commands."}
              </p>
              {investigation?.risk_explanation && (
                <p className="text-slate-400 italic pt-2 border-t border-slate-800/80">
                  <strong className="text-cyan-400">Risk Rationale:</strong> {investigation.risk_explanation}
                </p>
              )}
            </div>
          </div>

          {/* 2 & 3. ATTACK SUMMARY & ATTACK STAGE DETAILS */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="card-3d-elevated p-6 rounded-xl border border-slate-800 space-y-3">
              <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2 font-heading">
                <FileText className="w-4 h-4 text-cyan-400" />
                <span>ATTACK SUMMARY</span>
              </h3>
              <p className="text-xs text-slate-300 leading-relaxed bg-slate-900/60 p-4 rounded-lg border border-slate-800/80">
                {investigation?.attack_summary || "Unknown - insufficient evidence"}
              </p>
            </div>

            <div className="card-3d-elevated p-6 rounded-xl border border-slate-800 space-y-3">
              <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2 font-heading">
                <Target className="w-4 h-4 text-amber-400" />
                <span>IDENTIFIED ATTACK STAGE</span>
              </h3>
              <div className="bg-slate-900/60 p-4 rounded-lg border border-slate-800/80 flex items-center justify-between">
                <div>
                  <span className="text-xs text-slate-500 block uppercase font-mono">Current Kill-Chain Phase</span>
                  <span className="text-base font-bold text-amber-400 font-mono">
                    {investigation?.attack_stage || "Execution / Escalation"}
                  </span>
                </div>
                <div className="p-3 bg-amber-500/10 border border-amber-500/30 rounded-lg text-amber-400">
                  <Activity className="w-6 h-6" />
                </div>
              </div>
            </div>
          </div>

          {/* 4. ATTACK TIMELINE */}
          {(() => {
            const activeTimeline = (eventStream.length > 0 && (selectedIncident?.incident_id === 'INC-LIVE-001' || liveState.running))
              ? eventStream.slice().reverse().map(e => ({
                  timestamp: e.timestamp ? (e.timestamp.split(' ')[1] || e.timestamp) : '15:40:00',
                  alert_id: e.event_id || e.alert_id,
                  event: e.event_type,
                  significance: e.stage_name ? `SIMULATED: ${e.stage_name} stage on ${e.affected_asset || e.asset}` : e.description
                }))
              : (investigation?.timeline || []);

            return (
              <div className="glass-panel-3d p-6 rounded-xl border border-slate-800 space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
                  <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2 font-heading">
                    <Clock className="w-4 h-4 text-cyan-400" />
                    <span>FORENSIC TIMELINE & EVENT CHRONOLOGY</span>
                  </h3>
                  <div className="flex items-center space-x-2 text-xs font-mono">
                    <span className="bg-cyan-950/80 text-cyan-400 px-2 py-0.5 rounded border border-cyan-800/60 font-bold">
                      SIMULATED LIVE TELEMETRY
                    </span>
                    <span className="text-slate-400">({activeTimeline.length} Events)</span>
                  </div>
                </div>

                {activeTimeline.length > 0 ? (
                  <div className="relative pl-6 space-y-6 before:absolute before:left-2.5 before:top-2 before:bottom-2 before:w-0.5 before:bg-cyan-500/40">
                    {activeTimeline.map((item, idx) => (
                      <div key={idx} className="relative flex items-start space-x-4 group animate-fade-in">
                        <div className="absolute -left-6 top-1.5 w-3.5 h-3.5 rounded-full bg-cyan-400 border-2 border-slate-950 shadow-md shadow-cyan-500/50 group-hover:scale-125 transition-transform" />
                        <div className="card-3d-elevated p-4 rounded-xl border border-slate-800 flex-1 space-y-1 font-mono text-xs">
                          <div className="flex items-center justify-between text-slate-400">
                            <span className="text-cyan-400 font-bold">{item.timestamp || '00:00:00Z'}</span>
                            <span className="bg-slate-900 px-2 py-0.5 rounded text-[10px] text-slate-300 border border-slate-700">
                              {item.alert_id || 'ALT-1000'}
                            </span>
                          </div>
                          <h4 className="font-sans font-bold text-slate-200 text-sm mt-1">{item.event}</h4>
                          <p className="text-slate-400 text-xs font-sans mt-0.5">{item.significance || 'Security Alert Triggered'}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-slate-500 text-xs p-4 text-center">Unknown - insufficient evidence</p>
                )}
              </div>
            );
          })()}

          {/* 5. ATTACK PROGRESSION */}
          <div className="glass-panel-3d p-6 rounded-xl border border-slate-800 space-y-4">
            <div className="border-b border-slate-800/80 pb-3">
              <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2 uppercase tracking-wider font-heading">
                <Layers className="w-4 h-4 text-cyan-400" />
                <span>ATTACK PROGRESSION STAGES</span>
              </h3>
            </div>

            {investigation?.attack_progression && investigation.attack_progression.length > 0 ? (
              <div className="flex flex-col md:flex-row items-stretch justify-between gap-3">
                {investigation.attack_progression.map((step, idx) => (
                  <div key={idx} className="flex-1 flex flex-col md:flex-row items-center gap-2">
                    <div className="card-3d-elevated p-4 rounded-xl border border-slate-800 flex-1 w-full text-xs font-sans space-y-1 text-slate-300">
                      <span className="text-[10px] font-mono text-cyan-400 font-bold block">PHASE {idx + 1}</span>
                      <p className="font-semibold text-slate-200">{step}</p>
                    </div>
                    {idx < investigation.attack_progression.length - 1 && (
                      <ArrowRight className="w-5 h-5 text-cyan-500/60 hidden md:block flex-shrink-0" />
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-slate-500 text-xs p-4 text-center">Unknown - insufficient evidence</p>
            )}
          </div>

          {/* 6 & 7. AFFECTED ASSETS & AFFECTED USERS */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Affected Assets */}
            <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl space-y-3">
              <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
                <Server className="w-4 h-4 text-cyan-400" />
                <span>AFFECTED INFRASTRUCTURE ASSETS</span>
              </h3>

              {investigation?.affected_assets && investigation.affected_assets.length > 0 ? (
                <div className="space-y-2">
                  {investigation.affected_assets.map((asset, idx) => (
                    <div key={idx} className="bg-slate-900/80 p-3 rounded-lg border border-slate-800 flex items-center justify-between text-xs font-mono">
                      <div className="flex items-center space-x-2">
                        <Server className="w-4 h-4 text-slate-500" />
                        <span className="text-cyan-300 font-bold">{asset}</span>
                      </div>
                      <span className="text-red-400 bg-red-950/60 px-2 py-0.5 rounded text-[10px] border border-red-800/40">
                        Compromised Host
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-slate-500 text-xs p-4 text-center">Unknown - insufficient evidence</p>
              )}
            </div>

            {/* Affected Users */}
            <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl space-y-3">
              <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2">
                <User className="w-4 h-4 text-amber-400" />
                <span>AFFECTED USER ACCOUNTS</span>
              </h3>

              {investigation?.affected_users && investigation.affected_users.length > 0 ? (
                <div className="space-y-2">
                  {investigation.affected_users.map((username, idx) => (
                    <div key={idx} className="bg-slate-900/80 p-3 rounded-lg border border-slate-800 flex items-center justify-between text-xs font-mono">
                      <div className="flex items-center space-x-2">
                        <User className="w-4 h-4 text-slate-500" />
                        <span className="text-slate-200 font-bold">{username}</span>
                      </div>
                      <span className="text-amber-400 bg-amber-950/60 px-2 py-0.5 rounded text-[10px] border border-amber-800/40">
                        Privileged Session
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-slate-500 text-xs p-4 text-center">Unknown - insufficient evidence</p>
              )}
            </div>
          </div>

          {/* 8. MITRE ATT&CK TECHNIQUES */}
          <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl space-y-4">
            <div className="border-b border-slate-800 pb-3 flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2 uppercase tracking-wider">
                <ShieldCheck className="w-4 h-4 text-cyan-400" />
                <span>IDENTIFIED MITRE ATT&CK TECHNIQUES</span>
              </h3>
              <span className="text-xs text-slate-400 font-mono">Adversary Tactics & Techniques</span>
            </div>

            {investigation?.mitre_attack && investigation.mitre_attack.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {investigation.mitre_attack.map((m, idx) => (
                  <div key={idx} className="bg-slate-900/90 p-4 rounded-xl border border-slate-800 space-y-2">
                    <div className="flex justify-between items-start">
                      <span className="font-mono font-bold text-xs text-cyan-400 bg-cyan-950/80 px-2 py-0.5 rounded border border-cyan-800">
                        {m.technique_id}
                      </span>
                      <span className="text-[10px] text-slate-500 uppercase font-mono font-semibold">
                        {m.technique_name}
                      </span>
                    </div>
                    <h4 className="font-bold text-slate-200 text-sm mt-1">{m.technique_name}</h4>
                    <p className="text-xs text-slate-400 leading-normal">{m.reason}</p>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-slate-500 text-xs p-4 text-center">Unknown - insufficient evidence</p>
            )}
          </div>

          {/* 9. KEY FINDINGS */}
          <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl space-y-4">
            <div className="border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2 uppercase tracking-wider">
                <Eye className="w-4 h-4 text-amber-400" />
                <span>KEY FORENSIC FINDINGS</span>
              </h3>
            </div>

            {investigation?.key_findings && investigation.key_findings.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {investigation.key_findings.map((finding, idx) => (
                  <div key={idx} className="bg-slate-900/90 p-4 rounded-xl border border-slate-800 flex items-start space-x-3">
                    <CheckSquare className="w-4 h-4 text-cyan-400 flex-shrink-0 mt-0.5" />
                    <p className="text-xs text-slate-300 leading-normal font-sans">{finding}</p>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-slate-500 text-xs p-4 text-center">Unknown - insufficient evidence</p>
            )}
          </div>

          {/* 10. NEXT INVESTIGATION STEPS */}
          <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl space-y-4">
            <div className="border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2 uppercase tracking-wider">
                <Terminal className="w-4 h-4 text-emerald-400" />
                <span>RECOMMENDED ANALYST INVESTIGATION STEPS</span>
              </h3>
            </div>

            {investigation?.next_investigation_steps && investigation.next_investigation_steps.length > 0 ? (
              <ol className="space-y-2.5">
                {investigation.next_investigation_steps.map((step, idx) => (
                  <li key={idx} className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800 text-xs text-slate-200 flex items-center space-x-3 font-sans">
                    <span className="font-mono font-bold text-cyan-400 bg-cyan-950/80 w-6 h-6 rounded-full flex items-center justify-center border border-cyan-800 flex-shrink-0">
                      {idx + 1}
                    </span>
                    <span>{step}</span>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="text-slate-500 text-xs p-4 text-center">Unknown - insufficient evidence</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}