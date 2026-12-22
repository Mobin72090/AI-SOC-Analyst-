import { NavLink } from 'react-router-dom';
import { 
  LayoutDashboard, 
  ShieldAlert, 
  Bell, 
  FolderTree, 
  Activity, 
  Lock, 
  Search, 
  Wrench, 
  HeartPulse, 
  BrainCircuit, 
  Server, 
  ToggleLeft, 
  ToggleRight,
  Boxes
} from 'lucide-react';

export default function Sidebar({ demoMode, setDemoMode }) {
  const navItems = [
    { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
    { name: 'Threats', path: '/threats', icon: ShieldAlert },
    { name: 'Alerts', path: '/alerts', icon: Bell },
    { name: 'Incidents', path: '/incidents', icon: FolderTree },
    { name: 'Risk Analysis', path: '/risk', icon: Activity },
    { name: 'CIA Security Posture', path: '/posture', icon: Lock },
    { name: 'Investigation', path: '/investigation', icon: Search },
    { name: 'Resolution Center', path: '/resolution', icon: Wrench },
    { name: 'System Health', path: '/health', icon: HeartPulse },
  ];

  return (
    <aside className="w-64 bg-[var(--color-cyber-bg)]/90 backdrop-blur-xl border-r border-slate-800/80 flex flex-col h-full z-20 shadow-2xl shadow-slate-950/80 select-none">
      {/* 3D Glass Logo Header */}
      <div className="h-20 flex items-center px-6 border-b border-slate-800/80 bg-slate-900/40">
        <div className="flex items-center space-x-3">
          <div className="relative p-2.5 rounded-xl bg-gradient-to-br from-cyan-500/20 to-blue-600/30 border border-cyan-500/40 shadow-lg shadow-cyan-950/50 backdrop-blur-md group">
            <Boxes className="w-6 h-6 text-cyan-400 transform group-hover:rotate-12 transition-transform duration-300" />
            <div className="absolute inset-0 rounded-xl bg-cyan-400/10 blur-sm pointer-events-none" />
          </div>
          <div>
            <div className="font-heading font-extrabold text-base tracking-wider text-slate-100 flex items-center">
              <span>AI</span>
              <span className="text-cyan-400 ml-1">SOC</span>
            </div>
            <span className="text-[10px] font-mono tracking-widest text-slate-400 uppercase font-semibold block">
              ANALYST HQ
            </span>
          </div>
        </div>
      </div>
      
      {/* Navigation Links */}
      <div className="flex-1 overflow-y-auto py-6 px-3 space-y-1.5">
        <nav className="space-y-1.5">
          {navItems.map((item) => (
            <NavLink
              key={item.name}
              to={item.path}
              className={({ isActive }) =>
                `flex items-center px-3.5 py-2.5 text-xs font-semibold rounded-xl transition-all duration-200 group ${
                  isActive 
                    ? 'bg-gradient-to-r from-cyan-950/80 via-slate-800 to-cyan-950/40 text-cyan-400 border border-cyan-500/40 shadow-lg shadow-cyan-950/50 translate-x-1' 
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 hover:translate-x-1 hover:border-slate-700/50 border border-transparent'
                }`
              }
            >
              <item.icon className="mr-3 h-4 w-4 flex-shrink-0 transition-transform duration-200 group-hover:scale-110" />
              <span className="truncate">{item.name}</span>
            </NavLink>
          ))}
        </nav>
      </div>

      {/* Footer System Telemetry Status Cards */}
      <div className="p-4 border-t border-slate-800/80 bg-slate-900/50 space-y-2.5 text-xs font-mono">
        <div className="flex items-center justify-between p-2 rounded-lg bg-slate-950/60 border border-slate-800/80">
          <div className="flex items-center text-slate-400">
            <Server className="w-3.5 h-3.5 mr-2 text-cyan-400" />
            <span className="text-[11px]">SYSTEM</span>
          </div>
          <span className="flex items-center text-[10px] font-bold text-emerald-400">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-ping mr-1" />
            ONLINE
          </span>
        </div>

        <div className="flex items-center justify-between p-2 rounded-lg bg-slate-950/60 border border-slate-800/80">
          <div className="flex items-center text-slate-400">
            <BrainCircuit className="w-3.5 h-3.5 mr-2 text-purple-400" />
            <span className="text-[11px]">GEMINI AI</span>
          </div>
          <span className="flex items-center text-[10px] font-bold text-purple-400">
            <span className="w-1.5 h-1.5 rounded-full bg-purple-500 mr-1" />
            CONNECTED
          </span>
        </div>
        
        {/* Demo Mode Switch */}
        <div 
          onClick={() => setDemoMode(!demoMode)}
          className="pt-2 border-t border-slate-800/80 flex items-center justify-between cursor-pointer hover:opacity-90 transition-opacity"
        >
          <span className="text-[11px] font-sans font-medium text-slate-400">Demo Data Mode</span>
          {demoMode ? (
            <ToggleRight className="w-5 h-5 text-cyan-400" />
          ) : (
            <ToggleLeft className="w-5 h-5 text-slate-600" />
          )}
        </div>
      </div>
    </aside>
  );
}