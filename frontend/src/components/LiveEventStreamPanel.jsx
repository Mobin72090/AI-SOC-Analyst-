import React from 'react';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { Radio, Activity } from 'lucide-react';

export default function LiveEventStreamPanel() {
  const { eventStream, mode } = useLiveTelemetry();
  const isRealMode = mode === 'REAL_ENDPOINT';

  return (
    <div className="glass-panel-3d p-6 rounded-xl border border-slate-800 shadow-2xl space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
        <div className="flex items-center space-x-2">
          <Radio className={`w-5 h-5 ${isRealMode ? 'text-emerald-400' : 'text-amber-400'} animate-pulse`} />
          <h2 className="text-sm font-bold tracking-wide text-slate-100 font-heading uppercase">
            {isRealMode ? 'REAL LOCAL ENDPOINT TELEMETRY STREAM' : 'LIVE SECURITY EVENT STREAM'}
          </h2>
        </div>
        <div className="flex items-center space-x-2 font-mono text-xs">
          <span className={`px-2.5 py-0.5 rounded border font-bold ${
            isRealMode ? 'bg-emerald-950/80 text-emerald-300 border-emerald-800/60' : 'bg-amber-950/80 text-amber-300 border-amber-800/60'
          }`}>
            {isRealMode ? '🟢 REAL LOCAL ENDPOINT' : '🟡 SIMULATED TELEMETRY'}
          </span>
          <span className="text-slate-400">({eventStream.length} Events)</span>
        </div>
      </div>

      {/* Events Table / Stream List */}
      {eventStream.length > 0 ? (
        <div className="overflow-x-auto rounded-lg border border-slate-800/80 bg-slate-950/60 max-h-[350px]">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-900/90 text-slate-400 uppercase tracking-wider text-[11px] border-b border-slate-800 sticky top-0">
              <tr>
                <th className="py-2.5 px-3">Time</th>
                <th className="py-2.5 px-3">Event Type</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Target Asset</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Source Type</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {eventStream.map((ev, idx) => {
                const isReal = ev.is_real || ev.source === 'REAL_ENDPOINT';
                return (
                  <tr 
                    key={`${ev.event_id || ev.id || 'evt'}-${idx}`} 
                    className={`hover:bg-slate-900/60 transition-colors ${
                      idx === 0 ? (isReal ? 'bg-emerald-950/20 font-bold text-slate-100' : 'bg-cyan-950/30 font-bold text-slate-100') : ''
                    }`}
                  >
                    <td className="py-2 px-3 text-cyan-400">
                      {ev.timestamp ? (ev.timestamp.includes('T') ? ev.timestamp.split('T')[1].split('.')[0] : (ev.timestamp.split(' ')[1] || ev.timestamp)) : '15:37:00'}
                    </td>
                    <td className="py-2 px-3 font-sans font-semibold text-slate-200">{ev.event_type}</td>
                    <td className="py-2 px-3">
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                        ev.severity === 'Critical' ? 'bg-red-500/20 text-red-400 border-red-500/40 animate-pulse' :
                        ev.severity === 'High' ? 'bg-orange-500/20 text-orange-400 border-orange-500/40' :
                        ev.severity === 'Medium' ? 'bg-amber-500/20 text-amber-400 border-amber-500/40' :
                        'bg-slate-500/20 text-slate-400 border-slate-500/40'
                      }`}>
                        {ev.severity}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-cyan-300">{ev.hostname || ev.affected_asset || ev.asset || 'workstation'}</td>
                    <td className="py-2 px-3 text-slate-400">{ev.source_ip || '127.0.0.1'}</td>
                    <td className="py-2 px-3">
                      <span className={`text-[10px] px-1.5 py-0.5 rounded border font-bold ${
                        isReal 
                          ? 'text-emerald-300 bg-emerald-950/80 border-emerald-700/60' 
                          : 'text-amber-300 bg-amber-950/80 border-amber-700/60'
                      }`}>
                        {isReal ? '🟢 REAL' : '🟡 SIMULATED'}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="p-8 text-center text-slate-500 text-xs border border-dashed border-slate-800/80 rounded-xl space-y-2">
          <Activity className="w-8 h-8 text-slate-700 mx-auto" />
          <p>No live events streaming. Click <strong>▶ SIMULATE ATTACK</strong> above to begin predefined security telemetry sequence.</p>
        </div>
      )}
    </div>
  );
}
