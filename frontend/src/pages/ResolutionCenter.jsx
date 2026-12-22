import { useState, useEffect, useCallback } from 'react';
import axios from 'axios';
import { 
  Wrench, 
  BrainCircuit, 
  ShieldAlert, 
  CheckCircle2, 
  XCircle, 
  AlertTriangle, 
  Activity, 
  Info, 
  ShieldCheck, 
  Lock, 
  RefreshCw, 
  Eye, 
  BookOpen, 
  Search,
  CheckSquare,
  Layers
} from 'lucide-react';

import { useLiveTelemetry } from '../context/useLiveTelemetry';

export default function ResolutionCenter({ demoMode }) {
  const { auditLogs, executeDryRun, approveAction, rejectAction } = useLiveTelemetry();
  const [incidentsList, setIncidentsList] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [resolutionPlan, setResolutionPlan] = useState(null);
  const [selectedStage, setSelectedStage] = useState('CONTAIN');
  const [incidentStatus, setIncidentStatus] = useState('OPEN');
  const [actionApprovals, setActionApprovals] = useState({});
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState(null);
  const [targetFile, setTargetFile] = useState('FIM_WATCH/suspicious_loader.exe');
  const [targetProcess, setTargetProcess] = useState('powershell.exe');
  const [actionReason, setActionReason] = useState('Analyst defensive containment review');
  const [actionFeedback, setActionFeedback] = useState(null);
  const [actionBusy, setActionBusy] = useState(false);

  const runResponseAction = async (fn, ...args) => {
    setActionBusy(true);
    try {
      const result = await fn(...args);
      setActionFeedback(result);
    } finally {
      setActionBusy(false);
    }
  };

  // Fetch resolution plan from POST /api/incidents/{incident_id}/resolution-plan
  const fetchResolutionPlan = useCallback(async (incident, forceDemo = false) => {
    setGenerating(true);
    setError(null);
    try {
      const incId = incident.incident_id || 'INC-001';
      const isDemoFlag = demoMode || forceDemo;
      const res = await axios.post(
        `/api/incidents/${incId}/resolution-plan${isDemoFlag ? '?demo=true' : ''}`, 
        incident
      );
      setResolutionPlan(res.data);
    } catch (err) {
      console.error("Resolution plan request failed:", err);
      if (err.response && err.response.status === 429) {
        setError("Gemini AI API rate limit exceeded (429). Demo Resolution Plan available.");
      } else if (err.response && err.response.status === 503) {
        setError("Gemini AI resolution service unavailable (503). Demo Resolution Plan available.");
      } else {
        setError("Failed to generate resolution plan.");
      }
    } finally {
      setGenerating(false);
    }
  }, [demoMode]);

  // Fetch incidents list on mount
  useEffect(() => {
    const fetchIncidents = async () => {
      try {
        const res = await axios.get('/api/incidents');
        const list = Array.isArray(res.data) ? res.data : (res.data.incidents || []);
        setIncidentsList(list);
        if (list.length > 0) {
          const initial = list[0];
          setSelectedIncident(initial);
          fetchResolutionPlan(initial);
        }
      } catch (err) {
        console.error("Failed to load incidents list for resolution center:", err);
        setError("Unable to load incident context.");
      }
    };
    fetchIncidents();
  }, [fetchResolutionPlan]);

  const handleIncidentSelect = (e) => {
    const incId = e.target.value;
    const found = incidentsList.find(i => i.incident_id === incId);
    if (found) {
      setSelectedIncident(found);
      fetchResolutionPlan(found);
    }
  };

  const handleActionApprovalChange = (stageKey, statusValue) => {
    setActionApprovals(prev => ({
      ...prev,
      [stageKey]: statusValue
    }));
  };

  // Helper for Severity Badges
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

  // Stage Icons Mapping
  const getStageIcon = (stage) => {
    switch (stage) {
      case 'DETECT': return Search;
      case 'VALIDATE': return CheckSquare;
      case 'CONTAIN': return Lock;
      case 'ERADICATE': return ShieldAlert;
      case 'RECOVER': return RefreshCw;
      case 'MONITOR': return Eye;
      case 'LEARN': return BookOpen;
      default: return Activity;
    }
  };

  const STAGES = [
    { key: 'DETECT', label: 'DETECT', desc: 'Identify threat telemetry' },
    { key: 'VALIDATE', label: 'VALIDATE', desc: 'Verify scope & evidence' },
    { key: 'CONTAIN', label: 'CONTAIN', desc: 'Block lateral movement' },
    { key: 'ERADICATE', label: 'ERADICATE', desc: 'Remove malicious payloads' },
    { key: 'RECOVER', label: 'RECOVER', desc: 'Restore clean systems' },
    { key: 'MONITOR', label: 'MONITOR', desc: 'Observe recurrence' },
    { key: 'LEARN', label: 'LEARN', desc: 'Update SOC playbooks' }
  ];

  const currentStageDetails = (resolutionPlan?.workflow_stages || []).find(
    s => s.stage === selectedStage
  ) || (resolutionPlan?.workflow_stages || [])[0];

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Header Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center space-x-3">
          <div className="p-2 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
            <Wrench className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-wide text-slate-100">AI RESOLUTION CENTER</h1>
            <p className="text-xs text-slate-400">Guided Incident Response & Human-Approved Remediation</p>
          </div>
        </div>

        {/* Generate Plan Button */}
        {selectedIncident && (
          <button
            onClick={() => fetchResolutionPlan(selectedIncident)}
            disabled={generating}
            className="flex items-center px-4 py-2 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-bold text-xs rounded-xl shadow-lg shadow-cyan-900/40 transition-all disabled:opacity-50"
          >
            {generating ? (
              <>
                <Activity className="w-4 h-4 mr-2 animate-spin" />
                <span>Generating Plan...</span>
              </>
            ) : (
              <>
                <BrainCircuit className="w-4 h-4 mr-2 text-cyan-200" />
                <span>GENERATE RESOLUTION PLAN</span>
              </>
            )}
          </button>
        )}
      </div>

      {/* Safety Notice & Human Approval Reminder */}
      <div className="p-4 bg-slate-900/90 border border-cyan-800/40 rounded-xl text-xs text-slate-300 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 shadow-md">
        <div className="flex items-center space-x-3">
          <Info className="w-5 h-5 text-amber-400 flex-shrink-0" />
          <span>
            <strong className="text-amber-300 uppercase tracking-wider font-semibold">Human-In-The-Loop Control:</strong> Recommended actions are decision-support guidance only. All actions require explicit analyst approval before execution. No automated destructive commands are performed.
          </span>
        </div>
      </div>

      {/* 1. INCIDENT SELECTOR CARD */}
      <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-xl space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3">
            <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Target Incident:</span>
            {incidentsList.length > 0 ? (
              <select
                value={selectedIncident?.incident_id || ''}
                onChange={handleIncidentSelect}
                className="bg-slate-900 border border-slate-700 text-xs text-cyan-400 font-mono font-bold rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500"
              >
                {incidentsList.map(inc => (
                  <option key={inc.incident_id} value={inc.incident_id}>
                    {inc.incident_id} - {inc.title}
                  </option>
                ))}
              </select>
            ) : (
              <span className="text-xs text-slate-500 font-mono">No incidents available</span>
            )}
          </div>

          {/* Incident Status Workflow Bar */}
          <div className="flex items-center space-x-2 text-xs font-mono">
            <span className="text-slate-400 font-sans">Workflow Status:</span>
            <div className="flex rounded-lg bg-slate-900 p-1 border border-slate-800">
              {['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED'].map(st => (
                <button
                  key={st}
                  onClick={() => setIncidentStatus(st)}
                  className={`px-2.5 py-1 rounded-md font-bold text-[10px] transition-all ${
                    incidentStatus === st 
                      ? 'bg-cyan-600 text-white shadow' 
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Selected Incident Telemetry Metrics */}
        {selectedIncident ? (
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 font-mono text-xs">
            <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800">
              <span className="text-slate-500 block mb-1">Incident ID</span>
              <span className="font-bold text-cyan-400">{selectedIncident.incident_id}</span>
            </div>
            <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800">
              <span className="text-slate-500 block mb-1">Severity</span>
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold border inline-block ${getSeverityBadgeClass(selectedIncident.severity)}`}>
                {selectedIncident.severity}
              </span>
            </div>
            <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800">
              <span className="text-slate-500 block mb-1">Risk Score</span>
              <span className="font-bold text-red-400">{selectedIncident.risk_score || 95}/100</span>
            </div>
            <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800">
              <span className="text-slate-500 block mb-1">Confidence</span>
              <span className="font-bold text-slate-200">{selectedIncident.confidence || 90}%</span>
            </div>
            <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800 col-span-2 sm:col-span-1">
              <span className="text-slate-500 block mb-1">Attack Vector</span>
              <span className="font-bold text-amber-400 truncate block text-[11px]">{selectedIncident.attack_pattern || 'Multi-Stage'}</span>
            </div>
          </div>
        ) : (
          <p className="text-slate-500 text-xs">Select an incident to review guidance.</p>
        )}
      </div>

      {/* Loading Overlay */}
      {generating && (
        <div className="bg-[var(--color-cyber-panel)] p-10 rounded-xl border border-cyan-500/40 text-center space-y-3 shadow-2xl animate-pulse">
          <BrainCircuit className="w-10 h-10 text-cyan-400 animate-spin mx-auto" />
          <h3 className="text-lg font-bold text-cyan-300">Gemini AI is constructing the resolution plan...</h3>
          <p className="text-xs text-slate-400">Synthesizing containment steps, evidence verification tasks, and post-remediation playbooks.</p>
        </div>
      )}

      {/* Error & Fallback Banner */}
      {error && !generating && (
        <div className="p-4 bg-red-500/10 border border-red-500/40 rounded-xl text-xs flex items-center justify-between">
          <div className="flex items-center space-x-3 text-red-400">
            <AlertTriangle className="w-5 h-5 flex-shrink-0" />
            <span>{error}</span>
          </div>
          {selectedIncident && (
            <button
              onClick={() => fetchResolutionPlan(selectedIncident, true)}
              className="px-3 py-1.5 bg-amber-600 hover:bg-amber-500 text-white font-bold text-xs rounded-lg transition-colors shadow"
            >
              LOAD DEMO RESOLUTION PLAN
            </button>
          )}
        </div>
      )}

      {/* 2. RESOLUTION FLOW STAGES BAR (7 Clickable Raised 3D Stage Cards) */}
      <div className="glass-panel-3d p-6 rounded-xl border border-slate-800 shadow-2xl space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
          <h3 className="text-sm font-bold text-slate-200 flex items-center space-x-2 uppercase tracking-wider font-heading">
            <Layers className="w-4 h-4 text-cyan-400" />
            <span>7-STAGE RESPONSE PIPELINE</span>
          </h3>
          <span className="text-xs text-slate-400 font-mono">Select Stage to Inspect Action Plan</span>
        </div>

        {/* 7 Stage Step Flow Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
          {STAGES.map((stg) => {
            const isSelected = selectedStage === stg.key;
            const StageIconComponent = getStageIcon(stg.key);
            const approvalState = actionApprovals[stg.key];
            return (
              <div
                key={stg.key}
                onClick={() => setSelectedStage(stg.key)}
                className={`p-3.5 rounded-xl border cursor-pointer transition-all duration-300 flex flex-col justify-between space-y-2 ${
                  isSelected 
                    ? 'glass-panel-3d border-cyan-500 ring-2 ring-cyan-500/40 shadow-cyan-950/60 translate-y-[-2px]' 
                    : 'card-3d-elevated border-slate-800/80 hover:border-slate-600'
                }`}
              >
                <div className="flex items-center justify-between">
                  <StageIconComponent className={`w-4 h-4 ${isSelected ? 'text-cyan-400' : 'text-slate-400'}`} />
                  {approvalState && (
                    <span className={`text-[9px] font-bold font-mono px-1.5 py-0.5 rounded ${
                      approvalState === 'APPROVED' ? 'bg-emerald-500/20 text-emerald-400' :
                      approvalState === 'REJECTED' ? 'bg-red-500/20 text-red-400' : 'bg-amber-500/20 text-amber-400'
                    }`}>
                      {approvalState}
                    </span>
                  )}
                </div>

                <div>
                  <span className={`font-mono font-bold text-xs block ${isSelected ? 'text-cyan-300' : 'text-slate-200'}`}>
                    {stg.label}
                  </span>
                  <span className="text-[10px] text-slate-400 line-clamp-1">{stg.desc}</span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* SELECTED STAGE DETAILED GUIDANCE & HUMAN APPROVAL CARD */}
      {currentStageDetails && (
        <div className="bg-[var(--color-cyber-panel)] p-6 rounded-xl border border-slate-800 shadow-2xl space-y-6">
          {/* Stage Header */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800 pb-4 gap-4">
            <div className="flex items-center space-x-3">
              <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
                {(() => {
                  const IconCmp = getStageIcon(currentStageDetails.stage);
                  return <IconCmp className="w-6 h-6" />;
                })()}
              </div>
              <div>
                <div className="flex items-center space-x-2">
                  <span className="font-mono text-xs font-bold text-cyan-400 bg-cyan-950/80 px-2 py-0.5 rounded border border-cyan-800">
                    STAGE: {currentStageDetails.stage}
                  </span>
                  <h2 className="text-xl font-bold text-slate-100">{currentStageDetails.title}</h2>
                </div>
                <p className="text-xs text-slate-400 mt-0.5">{currentStageDetails.what_happened}</p>
              </div>
            </div>

            {/* HUMAN APPROVAL REQUIRED CONTROL BADGE */}
            <div className="flex items-center space-x-2 bg-amber-500/10 border border-amber-500/30 px-3 py-2 rounded-xl text-amber-300 text-xs font-bold font-mono">
              <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0" />
              <span>ANALYST APPROVAL REQUIRED</span>
            </div>
          </div>

          {/* Guidance Columns Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* 1. WHAT TO VERIFY & ANALYST CHECKLIST */}
            <div className="bg-slate-900/80 p-5 rounded-xl border border-slate-800 space-y-3">
              <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-wider flex items-center space-x-2">
                <CheckSquare className="w-4 h-4" />
                <span>WHAT SHOULD THE ANALYST VERIFY?</span>
              </h3>
              <p className="text-xs text-slate-300 leading-relaxed font-sans">
                {currentStageDetails.what_to_verify || "Verify source IP history, active user sessions, and endpoint telemetry."}
              </p>

              <div className="pt-3 border-t border-slate-800/80 space-y-2">
                <span className="text-[11px] font-semibold text-slate-400 block uppercase">EVIDENCE REQUIRED</span>
                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-xs text-slate-300 font-mono">
                  {currentStageDetails.evidence_needed || "Authentication success/failure logs, VPN connection history."}
                </div>
              </div>
            </div>

            {/* 2. RECOMMENDED ACTION & EXPECTED RESULT */}
            <div className="bg-slate-900/80 p-5 rounded-xl border border-slate-800 space-y-3">
              <h3 className="text-xs font-bold text-amber-400 uppercase tracking-wider flex items-center space-x-2">
                <ShieldCheck className="w-4 h-4" />
                <span>RECOMMENDED REMEDIATION ACTION</span>
              </h3>
              <p className="text-xs text-slate-200 font-medium leading-relaxed font-sans bg-slate-950 p-3.5 rounded-lg border border-slate-800">
                {currentStageDetails.recommended_action || "Consider temporary user account restriction or host network isolation."}
              </p>

              <div className="pt-2 space-y-1 text-xs">
                <span className="text-[11px] font-semibold text-slate-400 block uppercase">EXPECTED RESULT</span>
                <p className="text-slate-300 font-mono text-[11px]">
                  {currentStageDetails.expected_result || "Threat isolated; lateral movement completely blocked."}
                </p>
              </div>
            </div>
          </div>

          {/* HUMAN APPROVAL ACTION CONTROLS */}
          <div className="bg-slate-900/90 p-5 rounded-xl border border-slate-800 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
            <div className="space-y-0.5">
              <span className="text-xs font-bold text-slate-200 block">ANALYST DECISION CONTROL</span>
              <p className="text-[11px] text-slate-400">Record your administrative sign-off for the <strong>{currentStageDetails.stage}</strong> stage.</p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => handleActionApprovalChange(currentStageDetails.stage, 'APPROVED')}
                className={`flex items-center px-4 py-2 rounded-lg font-bold text-xs transition-all border ${
                  actionApprovals[currentStageDetails.stage] === 'APPROVED'
                    ? 'bg-emerald-600 text-white border-emerald-500 shadow-lg shadow-emerald-950'
                    : 'bg-slate-800 hover:bg-emerald-950 text-emerald-400 border-slate-700'
                }`}
              >
                <CheckCircle2 className="w-4 h-4 mr-1.5" />
                <span>APPROVE</span>
              </button>

              <button
                onClick={() => handleActionApprovalChange(currentStageDetails.stage, 'REJECTED')}
                className={`flex items-center px-4 py-2 rounded-lg font-bold text-xs transition-all border ${
                  actionApprovals[currentStageDetails.stage] === 'REJECTED'
                    ? 'bg-red-600 text-white border-red-500 shadow-lg shadow-red-950'
                    : 'bg-slate-800 hover:bg-red-950 text-red-400 border-slate-700'
                }`}
              >
                <XCircle className="w-4 h-4 mr-1.5" />
                <span>REJECT</span>
              </button>

              <button
                onClick={() => handleActionApprovalChange(currentStageDetails.stage, 'INVESTIGATING')}
                className={`flex items-center px-4 py-2 rounded-lg font-bold text-xs transition-all border ${
                  actionApprovals[currentStageDetails.stage] === 'INVESTIGATING'
                    ? 'bg-amber-600 text-white border-amber-500 shadow-lg shadow-amber-950'
                    : 'bg-slate-800 hover:bg-amber-950 text-amber-400 border-slate-700'
                }`}
              >
                <Activity className="w-4 h-4 mr-1.5" />
                <span>MARK INVESTIGATING</span>
              </button>

              <button
                onClick={() => handleActionApprovalChange(currentStageDetails.stage, 'COMPLETED')}
                className={`flex items-center px-4 py-2 rounded-lg font-bold text-xs transition-all border ${
                  actionApprovals[currentStageDetails.stage] === 'COMPLETED'
                    ? 'bg-cyan-600 text-white border-cyan-500 shadow-lg shadow-cyan-950'
                    : 'bg-slate-800 hover:bg-cyan-950 text-cyan-400 border-slate-700'
                }`}
              >
                <ShieldCheck className="w-4 h-4 mr-1.5" />
                <span>MARK COMPLETED</span>
              </button>
            </div>
          </div>

          {/* INTERACTIVE DEFENSIVE RESPONSE CONTROLS & AUDIT TRAIL */}
          <div className="bg-slate-900/90 p-5 rounded-xl border border-cyan-900/60 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-bold text-slate-100 font-heading uppercase">
                  CONTROLLED DEFENSIVE RESPONSE ENGINE
                </h3>
                <p className="text-xs text-slate-400 font-mono mt-0.5">
                  Execute controlled defensive containment actions (Defaults to DRY RUN simulation; requires explicit human approval).
                </p>
              </div>
              <span className="bg-cyan-950 text-cyan-400 text-[10px] font-mono font-bold px-2 py-1 rounded border border-cyan-800 uppercase">
                HUMAN-IN-THE-LOOP CONTROL
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
              <div className="space-y-1">
                <label className="text-[10px] text-slate-400 uppercase block">Target File Path</label>
                <input
                  type="text"
                  value={targetFile}
                  onChange={(e) => setTargetFile(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-cyan-300 focus:outline-none focus:border-cyan-500"
                  placeholder="FIM_WATCH/suspicious_loader.exe"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] text-slate-400 uppercase block">Target Process Name / PID</label>
                <input
                  type="text"
                  value={targetProcess}
                  onChange={(e) => setTargetProcess(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-amber-300 focus:outline-none focus:border-cyan-500"
                  placeholder="powershell.exe"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] text-slate-400 uppercase block">Analyst Reason</label>
                <input
                  type="text"
                  value={actionReason}
                  onChange={(e) => setActionReason(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-slate-200 focus:outline-none focus:border-cyan-500"
                  placeholder="Reason for containment decision"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-xs">
              <button
                onClick={() => runResponseAction(executeDryRun, 'QUARANTINE_FILE', targetFile.trim(), actionReason.trim() || 'Dry run malware containment', 'DET-005', selectedIncident?.incident_id)}
                disabled={!targetFile.trim() || actionBusy}
                className="p-3 bg-slate-950 hover:bg-slate-900 border border-slate-800 rounded-xl text-left space-y-1 transition-all group disabled:opacity-40"
              >
                <span className="text-amber-400 font-bold block group-hover:text-amber-300">DRY RUN QUARANTINE</span>
                <span className="text-slate-400 text-[11px] block">Default safe simulation — no files moved</span>
              </button>

              <button
                onClick={() => runResponseAction(approveAction, 'QUARANTINE_FILE', targetFile.trim(), actionReason.trim() || 'Analyst approved quarantine', 'DET-005', selectedIncident?.incident_id)}
                disabled={!targetFile.trim() || actionBusy}
                className="p-3 bg-slate-950 hover:bg-emerald-950/40 border border-emerald-800/60 rounded-xl text-left space-y-1 transition-all group disabled:opacity-40"
              >
                <span className="text-emerald-400 font-bold block group-hover:text-emerald-300">APPROVE FILE QUARANTINE</span>
                <span className="text-slate-400 text-[11px] block">Operational (FIM_WATCH only, SHA-256 verified)</span>
              </button>

              <button
                onClick={() => runResponseAction(rejectAction, 'TERMINATE_PROCESS', targetProcess.trim(), actionReason.trim() || 'Analyst rejected process termination', 'DET-007', selectedIncident?.incident_id)}
                disabled={!targetProcess.trim() || actionBusy}
                className="p-3 bg-slate-950 hover:bg-red-950/40 border border-red-800/60 rounded-xl text-left space-y-1 transition-all group disabled:opacity-40"
              >
                <span className="text-red-400 font-bold block group-hover:text-red-300">REJECT RESPONSE ACTION</span>
                <span className="text-slate-400 text-[11px] block">Log explicit analyst rejection in audit trail</span>
              </button>
            </div>

            {actionFeedback && (
              <div className={`p-3 rounded-lg border font-mono text-xs ${
                actionFeedback.status === 'DRY_RUN_SUCCESS' || actionFeedback.status === 'QUARANTINED' || actionFeedback.status === 'RECOMMENDED'
                  ? 'bg-emerald-950/40 border-emerald-700/60 text-emerald-300'
                  : actionFeedback.status === 'REJECTED'
                    ? 'bg-amber-950/40 border-amber-700/60 text-amber-300'
                    : 'bg-red-950/40 border-red-700/60 text-red-300'
              }`}>
                <strong className="uppercase">{actionFeedback.status}</strong>
                {actionFeedback.execution_mode ? ` [${actionFeedback.execution_mode}]` : ''}
                {': '}
                {actionFeedback.message || actionFeedback.expected_impact || actionFeedback.error || actionFeedback.reason || 'Recorded in audit trail.'}
              </div>
            )}

            {/* AUDIT LOG TABLE */}
            <div className="pt-3 border-t border-slate-800 space-y-2">
              <span className="text-xs font-mono font-bold text-slate-300 uppercase block">
                PERSISTENT AUDIT TRAIL ({auditLogs.length} Records)
              </span>
              {auditLogs.length > 0 ? (
                <div className="overflow-x-auto rounded-lg border border-slate-800 max-h-[220px]">
                  <table className="w-full text-left font-mono text-[11px]">
                    <thead className="bg-slate-950 text-slate-400 uppercase border-b border-slate-800 sticky top-0">
                      <tr>
                        <th className="py-2 px-3">Audit ID</th>
                        <th className="py-2 px-3">Time</th>
                        <th className="py-2 px-3">Action</th>
                        <th className="py-2 px-3">Target</th>
                        <th className="py-2 px-3">Approval</th>
                        <th className="py-2 px-3">Result</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60 text-slate-300">
                      {auditLogs.map((log) => (
                        <tr key={log.id} className="hover:bg-slate-900/60">
                          <td className="py-2 px-3 text-cyan-400 font-bold">{log.id}</td>
                          <td className="py-2 px-3 text-slate-400">{log.timestamp ? log.timestamp.split('T')[1].split('.')[0] : 'Just now'}</td>
                          <td className="py-2 px-3 font-semibold text-slate-200">{log.action}</td>
                          <td className="py-2 px-3 text-cyan-300 truncate max-w-[180px]" title={log.target}>{log.target}</td>
                          <td className="py-2 px-3">
                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${
                              log.analyst_approval === 'APPROVED' ? 'bg-emerald-950 text-emerald-300 border-emerald-800' :
                              log.analyst_approval === 'REJECTED' ? 'bg-red-950 text-red-300 border-red-800' :
                              'bg-amber-950 text-amber-300 border-amber-800'
                            }`}>
                              {log.analyst_approval}
                            </span>
                          </td>
                          <td className="py-2 px-3 font-bold text-slate-200">{log.result}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-xs text-slate-500 font-mono py-2 text-center">No defensive response actions logged in database yet.</p>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}