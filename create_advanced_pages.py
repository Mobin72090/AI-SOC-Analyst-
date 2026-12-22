import os

def write_file(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content.strip())

base = 'frontend/src/pages'

alerts_jsx = """
import { useState, useEffect } from 'react';
import axios from 'axios';
import { BrainCircuit, ShieldAlert } from 'lucide-react';

export default function Alerts({ demoMode }) {
  const [alerts, setAlerts] = useState([]);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [aiAnalysis, setAiAnalysis] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    const fetchAlerts = async () => {
      try {
        const res = await axios.get('/api/alerts');
        setAlerts(res.data);
      } catch (err) {
        console.error(err);
      }
    };
    fetchAlerts();
  }, []);

  const handleAnalyze = async (alertId) => {
    setLoading(true);
    setAiAnalysis(null);
    setError(null);
    try {
      const res = await axios.post(`/api/alerts/${alertId}/analyze`);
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
    <div className="flex h-full gap-6">
      <div className="w-1/2 flex flex-col space-y-4">
        <h1 className="text-2xl font-bold">Security Alerts</h1>
        <div className="flex-1 overflow-y-auto space-y-2">
          {alerts.map(a => (
            <div 
              key={a.alert_id} 
              onClick={() => setSelectedAlert(a)}
              className={`p-4 rounded-lg border cursor-pointer transition-colors ${selectedAlert?.alert_id === a.alert_id ? 'bg-slate-800 border-cyan-500' : 'bg-[var(--color-cyber-panel)] border-slate-800 hover:border-slate-600'}`}
            >
              <div className="flex justify-between items-start mb-2">
                <span className="font-mono text-sm text-cyan-400">{a.alert_id}</span>
                <span className={`px-2 py-1 text-xs rounded font-bold ${a.severity === 'Critical' ? 'bg-red-500/20 text-red-500' : a.severity === 'High' ? 'bg-orange-500/20 text-orange-500' : 'bg-yellow-500/20 text-yellow-500'}`}>{a.severity}</span>
              </div>
              <h3 className="font-semibold text-slate-200">{a.event_type}</h3>
              <p className="text-sm text-slate-400 mt-1">{a.description}</p>
            </div>
          ))}
        </div>
      </div>
      
      <div className="w-1/2 bg-[var(--color-cyber-panel)] rounded-lg border border-slate-800 p-6 flex flex-col h-full overflow-y-auto">
        {selectedAlert ? (
          <div className="space-y-6">
            <div className="flex justify-between items-center border-b border-slate-800 pb-4">
              <h2 className="text-xl font-bold text-slate-200">{selectedAlert.alert_id} Details</h2>
              <button 
                onClick={() => handleAnalyze(selectedAlert.alert_id)}
                disabled={loading}
                className="flex items-center px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-medium disabled:opacity-50"
              >
                <BrainCircuit className="w-4 h-4 mr-2" />
                {loading ? 'Analyzing...' : 'Analyze with Gemini AI'}
              </button>
            </div>
            
            <div className="grid grid-cols-2 gap-4 text-sm">
              <div>
                <p className="text-slate-500 mb-1">Source IP</p>
                <p className="font-mono text-slate-300">{selectedAlert.source_ip}</p>
              </div>
              <div>
                <p className="text-slate-500 mb-1">Affected Asset</p>
                <p className="font-mono text-slate-300">{selectedAlert.affected_asset}</p>
              </div>
            </div>

            {error && (
              <div className="p-4 bg-red-500/10 border border-red-500/50 rounded-lg text-red-400 flex items-start">
                <ShieldAlert className="w-5 h-5 mr-3 flex-shrink-0 mt-0.5" />
                <div>
                  <h4 className="font-bold mb-1">AI Analysis Failed</h4>
                  <p className="text-sm">{error}</p>
                </div>
              </div>
            )}

            {aiAnalysis && (
              <div className="space-y-4">
                <h3 className="text-lg font-bold text-cyan-400 border-b border-slate-800 pb-2">AI Findings</h3>
                
                <div className="grid grid-cols-2 gap-4">
                  <div className="bg-slate-900 p-4 rounded border border-slate-800">
                    <p className="text-xs text-slate-500 mb-1">Classification</p>
                    <p className={`font-bold ${aiAnalysis.classification === 'Suspicious' ? 'text-amber-500' : 'text-green-500'}`}>{aiAnalysis.classification}</p>
                  </div>
                  <div className="bg-slate-900 p-4 rounded border border-slate-800">
                    <p className="text-xs text-slate-500 mb-1">Risk Score</p>
                    <p className="font-bold text-slate-200">{aiAnalysis.risk_score}/100</p>
                  </div>
                </div>

                <div className="bg-slate-900 p-4 rounded border border-slate-800">
                  <p className="text-xs text-slate-500 mb-2">Explanation</p>
                  <p className="text-sm text-slate-300">{aiAnalysis.explanation}</p>
                </div>
                
                <div className="bg-slate-900 p-4 rounded border border-slate-800">
                  <p className="text-xs text-slate-500 mb-2">Recommended Actions</p>
                  <ul className="list-disc pl-5 text-sm text-slate-300 space-y-1">
                    {aiAnalysis.recommended_actions.map((act, i) => (
                      <li key={i}>{act}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="flex-1 flex items-center justify-center text-slate-500">
            Select an alert to view details
          </div>
        )}
      </div>
    </div>
  );
}
"""

write_file(f'{base}/Alerts.jsx', alerts_jsx)

print("Advanced pages generated.")
