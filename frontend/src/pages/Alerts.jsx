import { useState, useEffect } from 'react';
import axios from 'axios';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { BrainCircuit, ShieldAlert } from 'lucide-react';

export default function Alerts({ demoMode }) {
  const { alerts: contextAlerts } = useLiveTelemetry();
  const [fetchedAlerts, setFetchedAlerts] = useState([]);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    const fetchAlerts = async () => {
      try {
        const res = await axios.get('/api/alerts');
        setFetchedAlerts(res.data || []);
      } catch (err) {
        console.error(err);
      }
    };
    fetchAlerts();
  }, []);

  const alerts = (contextAlerts && contextAlerts.length > 0) ? contextAlerts : fetchedAlerts;

  const handleAnalyze = async (alertId) => {
    setLoading(true);
    setAiAnalysis(null);
    setError(null);
    try {
      const res = await axios.post(`/api/alerts/${alertId}/analyze${demoMode ? '?demo=true' : ''}`);
      setAiAnalysis(res.data);
    } catch (err) {
      if (err.response && err.response.status === 429) {
          setError("Rate limit exceeded. Please try again later.");
      } else if (err.response && err.response.status === 503) {
          setError("Gemini AI is currently unavailable.");
      } else {
          setError("Analysis failed.");
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex flex-col lg:flex-row h-full gap-6 max-w-7xl mx-auto pb-10">
      {/* Left Column: Alert Feed & Controls */}
      <div className="w-full lg:w-1/2 flex flex-col space-y-4">
        <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
          <div className="flex items-center space-x-2">
            <ShieldAlert className="w-5 h-5 text-cyan-400" />
            <h1 className="text-xl font-bold tracking-wide text-slate-100 font-heading">SECURITY ALERTS FEED</h1>
          </div>
          <span className="text-xs font-mono text-cyan-400 bg-cyan-950/60 px-2.5 py-1 rounded-full border border-cyan-800/50">
            {alerts.length} Events Logged
          </span>
        </div>

        <div className="flex-1 overflow-y-auto space-y-3 pr-1 max-h-[750px]">
          {alerts.map(a => {
            const isSelected = selectedAlert?.alert_id === a.alert_id;
            const isCritical = a.severity === 'Critical';
            return (
              <div 
                key={a.alert_id} 
                onClick={() => setSelectedAlert(a)}
                className={`p-4 rounded-xl border cursor-pointer transition-all duration-300 ${
                  isSelected 
                    ? 'glass-panel-3d border-cyan-500 ring-1 ring-cyan-500/50 shadow-cyan-950/40 translate-x-1' 
                    : isCritical
                      ? 'card-3d-critical border-red-500/40 hover:border-red-500/80'
                      : 'card-3d-elevated border-slate-800/80 hover:border-slate-600'
                }`}
              >
                <div className="flex justify-between items-start mb-2">
                  <div className="flex items-center space-x-2">
                    <span className="font-mono text-xs font-bold text-cyan-400 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800/40">
                      {a.alert_id}
                    </span>
                    <span className={`px-2.5 py-0.5 text-[11px] rounded-full font-bold border ${
                      a.severity === 'Critical' ? 'bg-red-500/20 text-red-400 border-red-500/40 animate-pulse' : 
                      a.severity === 'High' ? 'bg-orange-500/20 text-orange-400 border-orange-500/40' : 
                      'bg-amber-500/20 text-amber-400 border-amber-500/40'
                    }`}>
                      {a.severity}
                    </span>
                    {a.is_simulated && (
                      <span className="bg-cyan-950/80 text-cyan-400 text-[10px] font-mono font-bold px-2 py-0.5 rounded border border-cyan-800/60 uppercase">
                        SIMULATED LIVE TELEMETRY
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] font-mono text-slate-500">{a.timestamp || '14:30'}</span>
                </div>
                <h3 className="font-bold text-slate-100 text-sm">{a.event_type}</h3>
                <p className="text-xs text-slate-400 mt-1 line-clamp-2">{a.description}</p>
                <div className="mt-3 pt-2 border-t border-slate-800/60 flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span>Asset: <strong className="text-cyan-300">{a.affected_asset}</strong></span>
                  <span>IP: <strong className="text-slate-300">{a.source_ip}</strong></span>
                </div>
              </div>
            );
          })}
        </div>
      </div>
      
      {/* Right Column: Alert Investigation Surface */}
      <div className="w-full lg:w-1/2 glass-panel-3d rounded-xl border border-slate-800 p-6 flex flex-col h-full overflow-y-auto min-h-[600px] shadow-2xl">
        {selectedAlert ? (
          <div className="space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800/80 pb-4 gap-3">
              <div>
                <div className="flex items-center space-x-2">
                  <span className="font-mono text-xs font-bold text-cyan-400 bg-cyan-950/60 px-2 py-0.5 rounded border border-cyan-800">
                    {selectedAlert.alert_id}
                  </span>
                  <span className="text-xs font-bold text-slate-400">ALERT INVESTIGATION</span>
                </div>
                <h2 className="text-lg font-bold text-slate-100 mt-1">{selectedAlert.event_type}</h2>
              </div>

              <button 
                onClick={() => handleAnalyze(selectedAlert.alert_id)}
                disabled={loading}
                className="flex items-center justify-center px-4 py-2 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-bold text-xs rounded-xl transition-all shadow-lg shadow-cyan-900/40 disabled:opacity-50"
              >
                <BrainCircuit className="w-4 h-4 mr-2 text-cyan-200" />
                {loading ? 'Analyzing with Gemini...' : 'Analyze with Gemini AI'}
              </button>
            </div>
            
            {/* Raw Telemetry Card */}
            <div className="card-3d-elevated p-4 rounded-xl border border-slate-800 space-y-3">
              <span className="text-xs font-bold text-slate-400 uppercase tracking-wider block font-mono">RAW ALERT TELEMETRY</span>
              <div className="grid grid-cols-2 gap-4 text-xs font-mono">
                <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800">
                  <p className="text-slate-500 mb-1 text-[10px]">SOURCE IP</p>
                  <p className="text-cyan-300 font-bold">{selectedAlert.source_ip}</p>
                </div>
                <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800">
                  <p className="text-slate-500 mb-1 text-[10px]">AFFECTED ASSET</p>
                  <p className="text-cyan-300 font-bold">{selectedAlert.affected_asset}</p>
                </div>
              </div>
              <div className="bg-slate-900/80 p-3 rounded-lg border border-slate-800 text-xs text-slate-300">
                <p className="text-slate-500 mb-1 font-mono text-[10px]">EVENT DESCRIPTION</p>
                <p>{selectedAlert.description}</p>
              </div>
            </div>

            {error && (
              <div className="p-4 bg-red-500/10 border border-red-500/50 rounded-xl text-red-400 flex items-start space-x-3">
                <ShieldAlert className="w-5 h-5 flex-shrink-0 mt-0.5" />
                <div className="text-xs">
                  <h4 className="font-bold mb-0.5">AI Analysis Error</h4>
                  <p>{error}</p>
                </div>
              </div>
            )}

            {/* AI Analysis Findings Panel */}
            {aiAnalysis && (
              <div className="glass-panel-3d p-5 rounded-xl border border-cyan-800/60 space-y-4">
                <div className="flex items-center space-x-2 border-b border-slate-800/80 pb-2">
                  <BrainCircuit className="w-5 h-5 text-cyan-400" />
                  <h3 className="text-sm font-bold text-cyan-300 uppercase tracking-wider font-heading">GEMINI AI TRIAGE FINDINGS</h3>
                </div>
                
                <div className="grid grid-cols-2 gap-3 font-mono text-xs">
                  <div className="bg-slate-900/90 p-3.5 rounded-lg border border-slate-800">
                    <p className="text-[10px] text-slate-500 mb-1">CLASSIFICATION</p>
                    <p className={`font-bold ${aiAnalysis.classification === 'Suspicious' ? 'text-amber-400' : 'text-emerald-400'}`}>
                      {aiAnalysis.classification}
                    </p>
                  </div>
                  <div className="bg-slate-900/90 p-3.5 rounded-lg border border-slate-800">
                    <p className="text-[10px] text-slate-500 mb-1">AI RISK SCORE</p>
                    <p className="font-bold text-red-400">{aiAnalysis.risk_score}/100</p>
                  </div>
                </div>

                <div className="bg-slate-900/90 p-4 rounded-lg border border-slate-800 text-xs space-y-1">
                  <p className="text-[10px] font-mono text-cyan-400 font-bold uppercase">EXPLANATION</p>
                  <p className="text-slate-300 leading-relaxed font-sans">{aiAnalysis.explanation}</p>
                </div>
                
                <div className="bg-slate-900/90 p-4 rounded-lg border border-slate-800 text-xs space-y-2">
                  <p className="text-[10px] font-mono text-emerald-400 font-bold uppercase">RECOMMENDED ACTIONS</p>
                  <ul className="list-disc pl-4 text-slate-300 space-y-1 font-sans">
                    {aiAnalysis.recommended_actions.map((act, i) => (
                      <li key={i}>{act}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}

            {!aiAnalysis && !loading && (
              <div className="p-6 text-center text-slate-500 text-xs border border-dashed border-slate-800 rounded-xl">
                Click <strong>Analyze with Gemini AI</strong> to perform automated threat triage and risk assessment.
              </div>
            )}
          </div>
        ) : (
          <div className="flex-1 flex flex-col items-center justify-center text-slate-500 space-y-2">
            <ShieldAlert className="w-10 h-10 text-slate-700" />
            <p className="text-xs">Select an alert from the feed to view raw telemetry & AI findings</p>
          </div>
        )}
      </div>
    </div>
  );
}