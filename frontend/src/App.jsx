import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import Sidebar from './components/Sidebar';
import Topbar from './components/Topbar';
import MalwareBanner from './components/MalwareBanner';
import LiveEventToast from './components/LiveEventToast';
import { LiveTelemetryProvider } from './context/LiveTelemetryContext';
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
    <LiveTelemetryProvider>
      <Router>
        <div className="flex h-screen overflow-hidden bg-[var(--color-cyber-bg)] text-slate-200 flex-col">
          <MalwareBanner />
          <LiveEventToast />
          <div className="flex flex-1 overflow-hidden">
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
        </div>
      </Router>
    </LiveTelemetryProvider>
  );
}

export default App;