import React from 'react';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { Bell, Zap } from 'lucide-react';

export default function LiveEventToast() {
  const { toastNotification, connectionLost } = useLiveTelemetry();

  return (
    <>
      {/* Live Connection Lost Banner */}
      {connectionLost && (
        <div className="bg-red-950/90 border-b border-red-500/60 px-4 py-2 text-center text-xs font-mono font-bold text-red-300 shadow-xl sticky top-0 z-50 animate-pulse flex items-center justify-center space-x-2">
          <Zap className="w-4 h-4 text-red-400" />
          <span>LIVE CONNECTION LOST - Attempting WebSocket reconnection...</span>
        </div>
      )}

      {/* Real-Time Security Event Toast Notification */}
      {toastNotification && (
        <div className="fixed bottom-6 right-6 z-50 glass-panel-3d p-4 rounded-xl border border-cyan-500/60 shadow-2xl shadow-cyan-950/80 max-w-sm w-full space-y-2">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2">
            <div className="flex items-center space-x-2 text-cyan-400 font-mono text-xs font-bold">
              <Bell className="w-4 h-4 text-cyan-400" />
              <span>NEW SECURITY EVENT</span>
            </div>
            <span className="text-[10px] font-mono text-slate-400 bg-cyan-950/80 px-2 py-0.5 rounded border border-cyan-800">
              SIMULATED TELEMETRY
            </span>
          </div>

          <div className="space-y-1 font-mono text-xs">
            <div className="flex justify-between items-center">
              <span className="text-cyan-300 font-bold">{toastNotification.event_id}</span>
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                toastNotification.severity === 'Critical' ? 'bg-red-500/20 text-red-400 border-red-500/40' :
                toastNotification.severity === 'High' ? 'bg-orange-500/20 text-orange-400 border-orange-500/40' :
                'bg-amber-500/20 text-amber-400 border-amber-500/40'
              }`}>
                {toastNotification.severity}
              </span>
            </div>

            <p className="font-sans font-bold text-slate-100 text-sm">{toastNotification.event_type}</p>
            <p className="text-[11px] text-slate-400 font-sans line-clamp-2">{toastNotification.description}</p>
            
            <div className="pt-1 flex items-center justify-between text-[10px] text-slate-400">
              <span>Asset: <strong className="text-cyan-300">{toastNotification.affected_asset || toastNotification.asset}</strong></span>
              <span>IP: <strong className="text-slate-300">{toastNotification.source_ip}</strong></span>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
