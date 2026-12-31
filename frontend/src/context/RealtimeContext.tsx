import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { TOKEN_KEY } from '../api/client';
import { useAuth } from './AuthContext';

export interface LiveEvent {
  type: string;
  timestamp: string;
  data: Record<string, any>;
}

export interface LiveCounts {
  cases: number;
  evidence: number;
  verified: number;
  tampered: number;
  custody_events: number;
  iocs: number;
  subscribers: number;
  server_time_utc: string;
}

interface RealtimeContextValue {
  status: 'connected' | 'reconnecting' | 'paused' | 'offline';
  paused: boolean;
  togglePaused: () => void;
  lastHeartbeat: string | null;
  liveCounts: LiveCounts | null;
  events: LiveEvent[];
  eventTick: number;
  clearEvents: () => void;
}

const RealtimeContext = createContext<RealtimeContextValue | null>(null);

export const RealtimeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user } = useAuth();
  const [status, setStatus] = useState<'connected' | 'reconnecting' | 'paused' | 'offline'>('offline');
  const [paused, setPaused] = useState(false);
  const [lastHeartbeat, setLastHeartbeat] = useState<string | null>(null);
  const [liveCounts, setLiveCounts] = useState<LiveCounts | null>(null);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [eventTick, setEventTick] = useState(0);
  const retryRef = useRef<number | null>(null);

  const togglePaused = useCallback(() => {
    setPaused((prev) => !prev);
  }, []);

  const clearEvents = useCallback(() => setEvents([]), []);

  useEffect(() => {
    if (!user) {
      setStatus('offline');
      return;
    }
    if (paused) {
      setStatus('paused');
      return;
    }

    const token = localStorage.getItem(TOKEN_KEY);
    if (!token) {
      setStatus('offline');
      return;
    }

    let es: EventSource | null = null;
    let cancelled = false;

    const connect = () => {
      if (cancelled) return;
      setStatus('reconnecting');
      es = new EventSource(`/api/stream?token=${encodeURIComponent(token)}`);

      es.addEventListener('connected', (evt: MessageEvent) => {
        try {
          const parsed = JSON.parse(evt.data);
          if (parsed.counts) setLiveCounts(parsed.counts);
          setLastHeartbeat(new Date().toISOString());
        } catch {
          // ignore
        }
        setStatus('connected');
      });

      es.addEventListener('heartbeat', (evt: MessageEvent) => {
        try {
          const parsed = JSON.parse(evt.data);
          if (parsed.counts) setLiveCounts(parsed.counts);
          setLastHeartbeat(new Date().toISOString());
        } catch {
          // ignore
        }
        setStatus('connected');
      });

      const handleLiveEvent = (evt: MessageEvent) => {
        try {
          const parsed = JSON.parse(evt.data) as LiveEvent;
          setEvents((prev) => [parsed, ...prev].slice(0, 30));
          setEventTick((t) => t + 1);
          setLastHeartbeat(new Date().toISOString());
        } catch {
          // ignore
        }
      };

      es.addEventListener('activity', handleLiveEvent);
      es.addEventListener('custody', handleLiveEvent);

      es.onerror = () => {
        if (es) {
          es.close();
          es = null;
        }
        if (!cancelled) {
          setStatus('reconnecting');
          retryRef.current = window.setTimeout(connect, 3000);
        }
      };
    };

    connect();

    return () => {
      cancelled = true;
      if (retryRef.current) window.clearTimeout(retryRef.current);
      if (es) es.close();
    };
  }, [user, paused]);

  return (
    <RealtimeContext.Provider
      value={{ status, paused, togglePaused, lastHeartbeat, liveCounts, events, eventTick, clearEvents }}
    >
      {children}
    </RealtimeContext.Provider>
  );
};

export function useRealtime() {
  const ctx = useContext(RealtimeContext);
  if (!ctx) throw new Error('useRealtime must be used inside RealtimeProvider');
  return ctx;
}
