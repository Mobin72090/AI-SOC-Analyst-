import React from 'react';
import { useLiveTelemetry } from '../context/useLiveTelemetry';
import { Play, Pause, RotateCcw } from 'lucide-react';

export default function LiveControlBar() {
  const { liveState, mode, setOperatingMode, startLive, pauseLive, resetLive, wsConnected, connectionLost } = useLiveTelemetry();

  const isRunning = liveState.running;
  const isPaused = liveState.paused;
  const isRealMode = mode === 'REAL_ENDPOINT';

  return (
    <div className="glass-panel-3d p-4 rounded-xl border border-cyan-800/50 shadow-2xl space-y-3 relative overflow-hidden">
      {/* Operating Mode Selector Bar */}
      <div className="flex items-center justify-between bg-slate-950/80 p-2 rounded-lg border border-slate-800/80 mb-2">
        <div className="flex items-center space-x-2">
          <span className="text-xs font-mono text-slate-400 font-semibold uppercase">Operating Mode:</span>
          <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border uppercase ${
            isRealMode ? 'bg-emerald-950 text-emerald-300 border-emerald-700/60' : 'bg-amber-950 text-amber-300 border-amber-700/60'
          }`}>
            {isRealMode ? 'REAL LOCAL ENDPOINT MONITORING' : 'SIMULATED ATTACK TELEMETRY'}
          </span>
          <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border uppercase ${
            wsConnected
              ? 'bg-emerald-950/70 text-emerald-300 border-emerald-700/50'
              : connectionLost
                ? 'bg-red-950/70 text-red-300 border-red-700/50'
                : 'bg-slate-900 text-slate-400 border-slate-700'
          }`}>
            {wsConnected ? 'WS CONNECTED' : connectionLost ? 'WS RECONNECTING' : 'WS CONNECTING'}
          </span>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={() => setOperatingMode('SIMULATION')}
            className={`px-3 py-1 rounded-lg text-xs font-mono font-bold transition-all border ${
              !isRealMode
                ? 'bg-amber-500/20 text-amber-300 border-amber-500/60 shadow-lg shadow-amber-950/40 ring-1 ring-amber-500/40'
                : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
            }`}
          >
            🟡 SIMULATION MODE
          </button>
          <button
            onClick={() => setOperatingMode('REAL_ENDPOINT')}
            className={`px-3 py-1 rounded-lg text-xs font-mono font-bold transition-all border ${
              isRealMode
                ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/60 shadow-lg shadow-emerald-950/40 ring-1 ring-emerald-500/40'
                : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
            }`}
          >
            🟢 REAL ENDPOINT MODE
          </button>
        </div>
      </div>

      {/* Top Header & Simulation Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800/80 pb-3">
        {/* Live Indicator */}
        <div className="flex items-center space-x-3">
          <div className="relative flex items-center justify-center">
            <span className={`w-2.5 h-2.5 rounded-full ${isRealMode ? 'bg-emerald-400' : (isRunning && !isPaused ? 'bg-amber-400' : 'bg-slate-500')}`} />
          </div>

          <div>
            <div className="flex items-center space-x-2">
              <span className="font-heading font-bold text-sm tracking-wider text-slate-100 uppercase">
                {isRealMode ? 'LOCAL ENDPOINT TELEMETRY ENGINE' : 'LIVE SOC TELEMETRY CONTROLLER'}
              </span>
            </div>
            <p className="text-xs text-slate-400 font-mono mt-0.5">
              {isRealMode ? 'Monitoring: ' : 'Scenario: '}
              <strong className={isRealMode ? 'text-emerald-300' : 'text-amber-300'}>
                {isRealMode ? 'LOCAL HOST TELEMETRY (5s Interval)' : (liveState.current_scenario || 'Idle')}
              </strong>
            </p>
          </div>
        </div>

        {/* Action Buttons */}
        <div className="flex items-center space-x-2">
          {/* SIMULATE ATTACK / START LIVE BUTTON */}
          <button
            onClick={startLive}
            disabled={isRunning && !isPaused}
            className={`flex items-center px-4 py-2 rounded-xl text-xs font-bold font-mono transition-all shadow-lg ${
              isRunning && !isPaused
                ? 'bg-cyan-950/60 text-cyan-400 border border-cyan-800/50 opacity-60 cursor-not-allowed'
                : 'bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white shadow-cyan-950/50 hover:scale-105'
            }`}
          >
            <Play className="w-3.5 h-3.5 mr-1.5 fill-current" />
            <span>{isPaused ? 'RESUME SIMULATION' : '▶ SIMULATE ATTACK'}</span>
          </button>

          {/* PAUSE BUTTON */}
          <button
            onClick={pauseLive}
            disabled={!isRunning}
            className={`flex items-center px-3 py-2 rounded-xl text-xs font-bold font-mono transition-all border ${
              isPaused 
                ? 'bg-amber-500/20 text-amber-300 border-amber-500/40 animate-pulse' 
                : 'bg-slate-900/90 hover:bg-slate-800 text-slate-300 border-slate-700 disabled:opacity-40'
            }`}
          >
            <Pause className="w-3.5 h-3.5 mr-1.5" />
            <span>{isPaused ? 'PAUSED' : 'PAUSE'}</span>
          </button>

          {/* RESET BUTTON */}
          <button
            onClick={resetLive}
            className="flex items-center px-3 py-2 rounded-xl text-xs font-bold font-mono bg-slate-900/90 hover:bg-red-950 text-slate-300 hover:text-red-300 border border-slate-700 transition-colors"
            title="Reset simulation telemetry"
          >
            <RotateCcw className="w-3.5 h-3.5 mr-1.5" />
            <span>RESET</span>
          </button>
        </div>
      </div>

      {/* Controller Telemetry Metrics Bar */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs">
        <div className="bg-slate-900/80 p-2.5 rounded-lg border border-slate-800/80 flex items-center justify-between">
          <span className="text-slate-500">Events Processed:</span>
          <span className="text-cyan-400 font-bold text-sm">{liveState.event_count || 0}</span>
        </div>

        <div className="bg-slate-900/80 p-2.5 rounded-lg border border-slate-800/80 flex items-center justify-between">
          <span className="text-slate-500">Events / sec:</span>
          <span className="text-emerald-400 font-bold text-sm">
            {isRunning && !isPaused ? '0.4 ev/s' : '0.0 ev/s'}
          </span>
        </div>

        <div className="bg-slate-900/80 p-2.5 rounded-lg border border-slate-800/80 flex items-center justify-between">
          <span className="text-slate-500">Critical Threats:</span>
          <span className="text-red-400 font-bold text-sm">{liveState.critical_count || 0}</span>
        </div>

        <div className="bg-slate-900/80 p-2.5 rounded-lg border border-slate-800/80 flex items-center justify-between">
          <span className="text-slate-500">Engine State:</span>
          <span className={`font-bold text-xs uppercase ${
            isPaused ? 'text-amber-400' : isRunning ? 'text-emerald-400' : 'text-slate-400'
          }`}>
            {isPaused ? 'PAUSED' : isRunning ? 'STREAMING' : 'IDLE'}
          </span>
        </div>
      </div>
    </div>
  );
}
