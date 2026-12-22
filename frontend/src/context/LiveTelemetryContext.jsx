import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import axios from 'axios';
import { LiveTelemetryContext } from './useLiveTelemetry';

export function LiveTelemetryProvider({ children }) {
  const [wsConnected, setWsConnected] = useState(false);
  const [connectionLost, setConnectionLost] = useState(false);
  
  const [mode, setModeState] = useState('SIMULATION'); // 'SIMULATION' or 'REAL_ENDPOINT'
  const [endpointStatus, setEndpointStatus] = useState(null);
  const [realEvents, setRealEvents] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);

  const [liveState, setLiveState] = useState({
    running: false,
    paused: false,
    event_count: 0,
    critical_count: 0,
    current_scenario: 'Idle',
    last_event: null
  });

  const [alerts, setAlerts] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [riskData, setRiskData] = useState(null);
  const [postureData, setPostureData] = useState(null);
  const [eventStream, setEventStream] = useState([]);
  const [toastNotification, setToastNotification] = useState(null);
  const [criticalMalwareAlert, setCriticalMalwareAlert] = useState(null);

  const wsRef = useRef(null);
  const reconnectTimeoutRef = useRef(null);
  const toastTimeoutRef = useRef(null);
  const playedSoundEventIdsRef = useRef(new Set());

  // Sound playback for critical malware alerts (deduplicated per event_id)
  const triggerMalwareSound = useCallback((eventId) => {
    if (eventId && playedSoundEventIdsRef.current.has(eventId)) {
      return; // Already played for this event
    }
    if (eventId) {
      playedSoundEventIdsRef.current.add(eventId);
    }
    try {
      const AudioContext = window.AudioContext || window.webkitAudioContext;
      if (AudioContext) {
        const audioCtx = new AudioContext();
        const playBeep = (freq, startTime, duration) => {
          const osc = audioCtx.createOscillator();
          const gain = audioCtx.createGain();
          osc.type = 'sawtooth';
          osc.frequency.setValueAtTime(freq, audioCtx.currentTime + startTime);
          gain.gain.setValueAtTime(0.08, audioCtx.currentTime + startTime);
          gain.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + startTime + duration);
          osc.connect(gain);
          gain.connect(audioCtx.destination);
          osc.start(audioCtx.currentTime + startTime);
          osc.stop(audioCtx.currentTime + startTime + duration);
        };
        playBeep(880, 0, 0.15);
        playBeep(660, 0.18, 0.2);
      }
    } catch (e) {
      console.log('Audio playback prevented or unsupported:', e);
    }
  }, []);

  // Handle incoming WebSocket messages
  const handleMessage = useCallback((data) => {
    if (!data) return;

    if (data.status) {
      setLiveState(prev => (JSON.stringify(prev) === JSON.stringify(data.status) ? prev : data.status));
      if (data.status.mode) {
        setModeState(prev => (prev === data.status.mode ? prev : data.status.mode));
      }
    }
    if (data.endpoint_status) {
      setEndpointStatus(prev => (JSON.stringify(prev) === JSON.stringify(data.endpoint_status) ? prev : data.endpoint_status));
    }
    if (data.audit_logs) {
      setAuditLogs(prev => (JSON.stringify(prev) === JSON.stringify(data.audit_logs) ? prev : data.audit_logs));
    }
    if (data.alerts) {
      setAlerts(prev => (JSON.stringify(prev) === JSON.stringify(data.alerts) ? prev : data.alerts));
    }
    if (data.incidents) {
      setIncidents(prev => (JSON.stringify(prev) === JSON.stringify(data.incidents) ? prev : data.incidents));
    }
    if (data.risk) {
      setRiskData(prev => (JSON.stringify(prev) === JSON.stringify(data.risk) ? prev : data.risk));
    }
    if (data.posture) {
      setPostureData(prev => (JSON.stringify(prev) === JSON.stringify(data.posture) ? prev : data.posture));
    }

    if (data.type === 'REAL_ENDPOINT_EVENT' && data.events && data.events.length > 0) {
      setRealEvents(prev => {
        const uniqueNew = data.events.filter(e => !prev.some(p => (p.event_id || p.id) === (e.event_id || e.id)));
        if (uniqueNew.length === 0) return prev;
        return [...uniqueNew, ...prev].slice(0, 50);
      });
      setEventStream(prev => {
        const uniqueNew = data.events.filter(e => !prev.some(p => (p.event_id || p.id) === (e.event_id || e.id)));
        if (uniqueNew.length === 0) return prev;
        return [...uniqueNew, ...prev].slice(0, 50);
      });
    }

    if (data.type === 'LIVE_EVENT' && data.event) {
      const ev = data.event;
      setEventStream(prev => {
        if (prev.some(e => e.event_id === ev.event_id)) return prev;
        return [ev, ...prev].slice(0, 50);
      });
      setToastNotification(ev);

      // Dismiss toast after 4 seconds
      if (toastTimeoutRef.current) clearTimeout(toastTimeoutRef.current);
      toastTimeoutRef.current = setTimeout(() => {
        setToastNotification(prev => (prev?.event_id === ev.event_id ? null : prev));
      }, 4000);

      // Critical Malware Alert trigger
      if (ev.event_type === 'MALWARE_DETECTED' || (ev.severity === 'Critical' && (ev.description || '').toLowerCase().includes('malware'))) {
        setCriticalMalwareAlert(ev);
        triggerMalwareSound(ev.event_id);
      }
    }
  }, [triggerMalwareSound]);

  // WebSocket Connection Lifecycle
  useEffect(() => {
    let unmounted = false;

    const connectWebSocket = () => {
      if (unmounted) return;
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = import.meta.env.VITE_WS_URL || `${protocol}//${window.location.host}/ws/live`;

      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
        reconnectTimeoutRef.current = null;
      }

      // Do not reconnect if already open or connecting
      if (wsRef.current && (wsRef.current.readyState === WebSocket.OPEN || wsRef.current.readyState === WebSocket.CONNECTING)) {
        return;
      }

      const scheduleReconnect = () => {
        if (!unmounted && !reconnectTimeoutRef.current) {
          reconnectTimeoutRef.current = setTimeout(() => {
            reconnectTimeoutRef.current = null;
            connectWebSocket();
          }, 3000);
        }
      };

      try {
        const socket = new WebSocket(wsUrl);
        wsRef.current = socket;

        socket.onopen = () => {
          if (wsRef.current !== socket) return;
          console.log('⚡ Connected to Live Telemetry WebSocket');
          setWsConnected(true);
          setConnectionLost(false);
        };

        socket.onmessage = (event) => {
          if (wsRef.current !== socket) return;
          try {
            const parsed = JSON.parse(event.data);
            handleMessage(parsed);
          } catch (err) {
            console.error('WebSocket parse error:', err);
          }
        };

        socket.onerror = (err) => {
          if (wsRef.current !== socket) return;
          console.error('WebSocket error:', err);
          setWsConnected(false);
        };

        socket.onclose = () => {
          if (wsRef.current !== socket) return;
          console.log('WebSocket connection closed. Retrying in 3s...');
          setWsConnected(false);
          setConnectionLost(true);
          wsRef.current = null;
          scheduleReconnect();
        };
      } catch (e) {
        console.error('WebSocket creation error:', e);
        setConnectionLost(true);
        scheduleReconnect();
      }
    };

    connectWebSocket();
    return () => {
      unmounted = true;
      if (wsRef.current) {
        const s = wsRef.current;
        wsRef.current = null;
        s.close();
      }
      if (reconnectTimeoutRef.current) clearTimeout(reconnectTimeoutRef.current);
      if (toastTimeoutRef.current) clearTimeout(toastTimeoutRef.current);
    };
  }, [handleMessage]);

  // Control Functions
  const sendControlAction = useCallback(async (action, extraData = {}) => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ action, ...extraData }));
    } else {
      // REST Fallback
      try {
        if (action === 'SET_MODE') {
          const res = await axios.post('/api/endpoint/mode', { mode: extraData.mode });
          if (res.data && res.data.operating_mode) {
            setModeState(res.data.operating_mode);
          }
        } else {
          const endpoint = action === 'START' ? '/api/live/start' : action === 'PAUSE' ? '/api/live/pause' : '/api/live/reset';
          const res = await axios.post(endpoint);
          if (res.data && res.data.live_state) {
            setLiveState(res.data.live_state);
          }
        }
      } catch (err) {
        console.error(`Failed REST action ${action}:`, err);
      }
    }
  }, []);

  // Refresh audit logs from persistent SQLite backend
  const refreshAuditLogs = useCallback(async () => {
    try {
      const res = await axios.get('/api/audit-log?limit=50');
      if (res.data && Array.isArray(res.data.audit_logs)) {
        setAuditLogs(res.data.audit_logs);
      }
    } catch (e) {
      console.error('Failed to refresh audit logs:', e);
    }
  }, []);

  // Response execution APIs
  const executeDryRun = useCallback(async (action, target, reason, detection_id, incident_id) => {
    try {
      const res = await axios.post('/api/response/dry-run', { action, target, reason, detection_id, incident_id });
      await refreshAuditLogs();
      return res.data;
    } catch (e) {
      console.error('Dry run error:', e);
      return { status: 'ERROR', error: String(e) };
    }
  }, [refreshAuditLogs]);

  const approveAction = useCallback(async (action, target, reason, detection_id, incident_id) => {
    try {
      const res = await axios.post('/api/response/approve', { action, target, reason, detection_id, incident_id });
      await refreshAuditLogs();
      return res.data;
    } catch (e) {
      console.error('Approve action error:', e);
      return { status: 'ERROR', error: String(e) };
    }
  }, [refreshAuditLogs]);

  const rejectAction = useCallback(async (action, target, reason, detection_id, incident_id) => {
    try {
      const res = await axios.post('/api/response/reject', { action, target, reason, detection_id, incident_id });
      await refreshAuditLogs();
      return res.data;
    } catch (e) {
      console.error('Reject action error:', e);
      return { status: 'ERROR', error: String(e) };
    }
  }, [refreshAuditLogs]);

  const setOperatingMode = useCallback((newMode) => {
    setModeState(newMode);
    sendControlAction('SET_MODE', { mode: newMode });
  }, [sendControlAction]);

  const startLive = useCallback(() => sendControlAction('START'), [sendControlAction]);
  const pauseLive = useCallback(() => sendControlAction('PAUSE'), [sendControlAction]);
  const resetLive = useCallback(() => {
    sendControlAction('RESET');
    setEventStream([]);
    setToastNotification(null);
    setCriticalMalwareAlert(null);
  }, [sendControlAction]);

  const dismissCriticalMalware = useCallback(() => {
    setCriticalMalwareAlert(null);
  }, []);

  const contextValue = useMemo(() => ({
    wsConnected,
    connectionLost,
    liveState,
    mode,
    endpointStatus,
    realEvents,
    auditLogs,
    alerts,
    incidents,
    riskData,
    postureData,
    eventStream,
    toastNotification,
    criticalMalwareAlert,
    dismissCriticalMalware,
    setOperatingMode,
    startLive,
    pauseLive,
    resetLive,
    executeDryRun,
    approveAction,
    rejectAction
  }), [
    wsConnected,
    connectionLost,
    liveState,
    mode,
    endpointStatus,
    realEvents,
    auditLogs,
    alerts,
    incidents,
    riskData,
    postureData,
    eventStream,
    toastNotification,
    criticalMalwareAlert,
    dismissCriticalMalware,
    setOperatingMode,
    startLive,
    pauseLive,
    resetLive,
    executeDryRun,
    approveAction,
    rejectAction
  ]);

  return (
    <LiveTelemetryContext.Provider value={contextValue}>
      {children}
    </LiveTelemetryContext.Provider>
  );
}
