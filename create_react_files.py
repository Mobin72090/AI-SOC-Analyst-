import os

def write_file(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content.strip())

# 1. Main App
app_jsx = """
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import Sidebar from './components/Sidebar';
import Topbar from './components/Topbar';
import Dashboard from './pages/Dashboard';
import Threats from './pages/Threats';
import Alerts from './pages/Alerts';
import Incidents from './pages/Incidents';
import RiskAnalysis from './pages/RiskAnalysis';
import SecurityPosture from './pages/SecurityPosture';
import Investigation from './pages/Investigation';
import ResolutionCenter from './pages/ResolutionCenter';
import SystemHealth from './pages/SystemHealth';
import { useState } from 'react';

function App() {
  const [demoMode, setDemoMode] = useState(false);

  return (
    <Router>
      <div className="flex h-screen overflow-hidden bg-[var(--color-cyber-bg)] text-slate-200">
        <Sidebar demoMode={demoMode} setDemoMode={setDemoMode} />
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          <Topbar demoMode={demoMode} />
          <main className="flex-1 overflow-y-auto p-4 sm:p-6 lg:p-8">
            <Routes>
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<Dashboard demoMode={demoMode} />} />
              <Route path="/threats" element={<Threats demoMode={demoMode} />} />
              <Route path="/alerts" element={<Alerts demoMode={demoMode} />} />
              <Route path="/incidents" element={<Incidents demoMode={demoMode} />} />
              <Route path="/risk" element={<RiskAnalysis demoMode={demoMode} />} />
              <Route path="/posture" element={<SecurityPosture demoMode={demoMode} />} />
              <Route path="/investigation/:id?" element={<Investigation demoMode={demoMode} />} />
              <Route path="/resolution/:id?" element={<ResolutionCenter demoMode={demoMode} />} />
              <Route path="/health" element={<SystemHealth />} />
            </Routes>
          </main>
        </div>
      </div>
    </Router>
  );
}

export default App;
"""

# 2. Sidebar Component
sidebar_jsx = """
import { NavLink } from 'react-router-dom';
import { LayoutDashboard, ShieldAlert, Bell, FolderTree, Activity, Lock, Search, Wrench, HeartPulse, BrainCircuit, Server, ToggleLeft, ToggleRight } from 'lucide-react';

export default function Sidebar({ demoMode, setDemoMode }) {
  const navItems = [
    { name: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
    { name: 'Threats', path: '/threats', icon: ShieldAlert },
    { name: 'Alerts', path: '/alerts', icon: Bell },
    { name: 'Incidents', path: '/incidents', icon: FolderTree },
    { name: 'Risk Analysis', path: '/risk', icon: Activity },
    { name: 'CIA Integrity', path: '/posture', icon: Lock },
    { name: 'Investigation', path: '/investigation', icon: Search },
    { name: 'Resolution Center', path: '/resolution', icon: Wrench },
    { name: 'System Health', path: '/health', icon: HeartPulse },
  ];

  return (
    <div className="w-64 bg-[var(--color-cyber-panel)] border-r border-slate-800 flex flex-col">
      <div className="h-16 flex items-center px-6 border-b border-slate-800">
        <ShieldAlert className="w-6 h-6 text-cyan-400 mr-2" />
        <span className="font-bold text-lg tracking-wider text-cyan-400">AI SOC ANALYST</span>
      </div>
      
      <div className="flex-1 overflow-y-auto py-4">
        <nav className="space-y-1 px-3">
          {navItems.map((item) => (
            <NavLink
              key={item.name}
              to={item.path}
              className={({ isActive }) =>
                `flex items-center px-3 py-2 text-sm font-medium rounded-md transition-colors ${
                  isActive 
                    ? 'bg-cyan-900/30 text-cyan-400 border border-cyan-800/50' 
                    : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`
              }
            >
              <item.icon className="mr-3 h-5 w-5 flex-shrink-0" />
              {item.name}
            </NavLink>
          ))}
        </nav>
      </div>

      <div className="p-4 border-t border-slate-800 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center text-sm text-slate-400">
            <BrainCircuit className="w-4 h-4 mr-2" />
            Gemini AI
          </div>
          <div className="w-2 h-2 rounded-full bg-green-500"></div>
        </div>
        <div className="flex items-center justify-between">
          <div className="flex items-center text-sm text-slate-400">
            <Server className="w-4 h-4 mr-2" />
            Backend
          </div>
          <div className="w-2 h-2 rounded-full bg-green-500"></div>
        </div>
        
        <div className="pt-2 mt-2 border-t border-slate-800 flex items-center justify-between cursor-pointer" onClick={() => setDemoMode(!demoMode)}>
          <span className="text-sm font-medium text-slate-300">Demo Mode</span>
          {demoMode ? (
            <ToggleRight className="w-6 h-6 text-cyan-400" />
          ) : (
            <ToggleLeft className="w-6 h-6 text-slate-500" />
          )}
        </div>
      </div>
    </div>
  );
}
"""

topbar_jsx = """
import { Bell, Search, UserCircle } from 'lucide-react';

export default function Topbar({ demoMode }) {
  return (
    <header className="h-16 bg-[var(--color-cyber-panel)]/50 backdrop-blur-md border-b border-slate-800 flex items-center justify-between px-6 sticky top-0 z-10">
      <div className="flex items-center">
        {demoMode && (
          <span className="px-3 py-1 text-xs font-bold bg-amber-500/20 text-amber-500 border border-amber-500/50 rounded-full mr-4">
            DEMO DATA MODE
          </span>
        )}
      </div>
      
      <div className="flex items-center space-x-4 text-slate-400">
        <div className="relative">
          <Search className="w-5 h-5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input 
            type="text" 
            placeholder="Search alerts, IPs..." 
            className="bg-slate-900 border border-slate-700 text-slate-200 text-sm rounded-full pl-10 pr-4 py-1.5 focus:outline-none focus:border-cyan-500 w-64"
          />
        </div>
        <button className="p-2 hover:bg-slate-800 rounded-full relative">
          <Bell className="w-5 h-5" />
          <span className="absolute top-1.5 right-1.5 w-2 h-2 bg-red-500 rounded-full"></span>
        </button>
        <button className="p-2 hover:bg-slate-800 rounded-full">
          <UserCircle className="w-6 h-6" />
        </button>
      </div>
    </header>
  );
}
"""

dashboard_jsx = """
import { useState, useEffect } from 'react';
import axios from 'axios';
import { Activity, AlertTriangle, ShieldAlert, Target } from 'lucide-react';

export default function Dashboard({ demoMode }) {
  const [stats, setStats] = useState({
    total: 0, critical: 0, open: 0, avgRisk: 0
  });

  useEffect(() => {
    // Fetch dashboard stats from alerts API
    const fetchData = async () => {
      try {
        const res = await axios.get('/api/alerts');
        const alerts = res.data;
        setStats({
          total: alerts.length,
          critical: alerts.filter(a => a.severity === 'Critical').length,
          open: 8, // mock for open incidents
          avgRisk: 72 // mock for avg risk
        });
      } catch (err) {
        console.error(err);
      }
    };
    fetchData();
  }, []);

  const kpis = [
    { title: 'TOTAL ALERTS', value: stats.total, icon: Activity, color: 'text-cyan-400' },
    { title: 'CRITICAL THREATS', value: stats.critical, icon: ShieldAlert, color: 'text-red-500' },
    { title: 'OPEN INCIDENTS', value: stats.open, icon: Target, color: 'text-amber-500' },
    { title: 'AVG RISK', value: `${stats.avgRisk}/100`, icon: AlertTriangle, color: 'text-orange-500' },
  ];

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold tracking-wide">SOC COMMAND CENTER</h1>
      
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {kpis.map((k, i) => (
          <div key={i} className="bg-[var(--color-cyber-panel)] p-5 rounded-lg border border-slate-800 flex items-center justify-between shadow-lg shadow-black/20">
            <div>
              <p className="text-xs text-slate-400 font-semibold mb-1">{k.title}</p>
              <p className={`text-3xl font-bold ${k.color}`}>{k.value}</p>
            </div>
            <div className={`p-3 rounded-md bg-slate-900 ${k.color}`}>
              <k.icon className="w-6 h-6" />
            </div>
          </div>
        ))}
      </div>
      
      {/* Add more dashboard elements here */}
      <div className="bg-[var(--color-cyber-panel)] p-6 rounded-lg border border-slate-800 min-h-64 flex items-center justify-center text-slate-500">
        Charts and Recent Activity Tables Placeholder
      </div>
    </div>
  );
}
"""

# Write files
base = 'frontend/src'
write_file(f'{base}/App.jsx', app_jsx)
write_file(f'{base}/components/Sidebar.jsx', sidebar_jsx)
write_file(f'{base}/components/Topbar.jsx', topbar_jsx)

pages = ['Dashboard', 'Threats', 'Alerts', 'Incidents', 'RiskAnalysis', 'SecurityPosture', 'Investigation', 'ResolutionCenter', 'SystemHealth']
for page in pages:
    if page == 'Dashboard':
        write_file(f'{base}/pages/{page}.jsx', dashboard_jsx)
    else:
        write_file(f'{base}/pages/{page}.jsx', f"""
export default function {page}({{ demoMode }}) {{
  return (
    <div className="p-6">
      <h1 className="text-2xl font-bold mb-4">{page}</h1>
      <div className="bg-[var(--color-cyber-panel)] p-6 rounded-lg border border-slate-800 text-slate-400">
        Work in progress. Implementation for {page} will be added soon.
      </div>
    </div>
  );
}}
""")

# Edit main.jsx to not use index.css since it's already imported or maybe it is.
# Vite default is main.jsx importing index.css and App.jsx. We don't need to change it much.
print("React scaffolding completed.")
