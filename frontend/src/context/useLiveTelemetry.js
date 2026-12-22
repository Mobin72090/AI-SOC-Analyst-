import { createContext, useContext } from 'react';

export const LiveTelemetryContext = createContext(null);

export function useLiveTelemetry() {
  const context = useContext(LiveTelemetryContext);
  if (!context) {
    throw new Error('useLiveTelemetry must be used within a LiveTelemetryProvider');
  }
  return context;
}
