import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  FolderKanban,
  HardDrive,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api, formatBytes, formatTimestamp } from '../api/client';
import { useRealtime } from '../context/RealtimeContext';
import {
  Avatar,
  LoadingBlock,
  PageHeader,
  SeverityBadge,
  StatCard,
  StatusBadge,
  TerminalPanel,
} from '../components/UI';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#FF493D',
  high: '#E6A23C',
  medium: '#39FF14',
  low: '#168B36',
};

export const DashboardPage: React.FC = () => {
  const { status: liveStatus, eventTick, lastHeartbeat, events: liveEvents } = useRealtime();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [lastSynced, setLastSynced] = useState<string | null>(null);

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    setError('');
    try {
      const res = await api.get('/dashboard');
      setData(res.data);
      setLastSynced(new Date().toISOString().slice(11, 19));
    } catch {
      if (!silent) setError('Failed to load dashboard metrics from backend.');
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load(false);
  }, []);

  // Re-fetch silently whenever a live SSE activity/custody event arrives
  useEffect(() => {
    if (eventTick > 0) load(true);
  }, [eventTick]);

  // Periodic background sync when live stream is active
  useEffect(() => {
    if (liveStatus !== 'connected') return;
    const id = window.setInterval(() => load(true), 15000);
    return () => window.clearInterval(id);
  }, [liveStatus]);

  if (loading) return <LoadingBlock label="Querying live forensic command center..." />;
  if (error || !data) {
    return (
      <div className="panel p-6 text-danger text-sm font-mono flex items-center justify-between">
        <span>{error || 'No dashboard data returned.'}</span>
        <button onClick={() => load(false)} className="btn-secondary">Retry</button>
      </div>
    );
  }

  const m = data.metrics;
  const integrity = data.integrity_summary;
  const liveTerminalLines = [
    ...(liveEvents.slice(0, 8).map((evt) => {
      const ts = evt.timestamp ? evt.timestamp.slice(11, 19) : '';
      if (evt.type === 'custody') {
        return `[${ts}] CUSTODY ${String(evt.data.action || '').toUpperCase()} :: ${evt.data.evidence_uid || ''} — ${evt.data.notes || ''}`;
      }
      return `[${ts}] ${String(evt.data.action || 'event').toUpperCase()} — ${evt.data.description || ''}`;
    })),
    ...(data.latest_engine_logs || []),
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        kicker={`COMMAND CENTER :: ${liveStatus === 'connected' ? 'REAL-TIME SSE STREAM ACTIVE' : 'LIVE DB TELEMETRY'}${lastSynced ? ` · SYNCED ${lastSynced} UTC` : ''}`}
        title="Investigation Overview"
        subtitle="Real-time posture across active cases, evidence integrity, forensic findings, and investigator custody events."
        actions={
          <>
            <button onClick={() => load(false)} className="btn-secondary">
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
            <Link to="/cases/new" className="btn-primary">
              <Plus className="w-3.5 h-3.5" /> New Case
            </Link>
          </>
        }
      />

      {/* Primary KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-3">
        <StatCard
          label="Active Cases"
          value={m.active_cases}
          sublabel={`${m.total_cases} total / ${m.completed_cases} completed`}
          accent="neon"
          icon={<FolderKanban className="w-4 h-4" />}
        />
        <StatCard
          label="Total Evidence"
          value={m.total_evidence}
          sublabel={formatBytes(m.total_storage_bytes) + ' preserved'}
          accent="green"
          icon={<HardDrive className="w-4 h-4" />}
        />
        <StatCard
          label="Verified Evidence"
          value={m.verified_evidence}
          sublabel={`${integrity.percent_verified}% SHA-256 matched`}
          accent={m.tampered_evidence > 0 ? 'warn' : 'neon'}
          icon={<ShieldCheck className="w-4 h-4" />}
        />
        <StatCard
          label="Pending Review"
          value={m.pending_investigations}
          sublabel={`${m.total_iocs} linked IOCs`}
          accent="warn"
          icon={<Clock className="w-4 h-4" />}
        />
        <StatCard
          label="Critical Findings"
          value={m.critical_findings}
          sublabel={`${m.high_findings} high / ${m.total_findings} total`}
          accent={m.critical_findings > 0 ? 'danger' : 'green'}
          icon={<ShieldAlert className="w-4 h-4" />}
        />
      </div>

      {/* Integrity Banner if tampered exists */}
      {m.tampered_evidence > 0 && (
        <div className="panel border-danger/60 bg-danger/10 px-4 py-3 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-danger text-xs font-mono">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>INTEGRITY ALERT: {m.tampered_evidence} evidence artifact(s) failed SHA-256 hash verification.</span>
          </div>
          <Link to="/evidence?integrity=tampered" className="btn-danger !py-1">Inspect</Link>
        </div>
      )}

      {/* Charts Row */}
      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 panel p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Case Severity Distribution</h2>
            <span className="text-[10px] font-mono text-muted">{m.total_cases} cases</span>
          </div>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.case_by_severity} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid stroke="#263326" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#899589', fontSize: 11, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#263326' }} />
                <YAxis allowDecimals={false} tick={{ fill: '#899589', fontSize: 11, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#263326' }} />
                <Tooltip
                  cursor={{ fill: '#171E17' }}
                  contentStyle={{ background: '#0D120E', border: '1px solid #263326', fontSize: '12px', fontFamily: 'JetBrains Mono', color: '#E6EEE6' }}
                />
                <Bar dataKey="count" radius={[2, 2, 0, 0]}>
                  {data.case_by_severity.map((entry: any) => (
                    <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key] || '#168B36'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-7 panel p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Cases by Category</h2>
            <span className="text-[10px] font-mono text-muted">Active + Historical</span>
          </div>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.case_by_category} layout="vertical" margin={{ top: 4, right: 16, left: 20, bottom: 0 }}>
                <CartesianGrid stroke="#263326" strokeDasharray="3 3" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: '#899589', fontSize: 11, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#263326' }} />
                <YAxis type="category" dataKey="name" width={170} tick={{ fill: '#E6EEE6', fontSize: 10.5 }} axisLine={{ stroke: '#263326' }} />
                <Tooltip
                  cursor={{ fill: '#171E17' }}
                  contentStyle={{ background: '#0D120E', border: '1px solid #263326', fontSize: '12px', fontFamily: 'JetBrains Mono', color: '#E6EEE6' }}
                />
                <Bar dataKey="count" fill="#168B36" radius={[0, 2, 2, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Priority Cases + Terminal Engine Panel */}
      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 panel overflow-hidden">
          <div className="px-4 py-3 border-b border-edge flex items-center justify-between">
            <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Priority Active Investigations</h2>
            <Link to="/cases" className="text-[11px] font-mono text-muted hover:text-neon flex items-center gap-1">
              View All <ArrowRight className="w-3 h-3" />
            </Link>
          </div>
          <div className="divide-y divide-edge">
            {data.high_priority_cases.length === 0 ? (
              <div className="p-6 text-xs text-muted">No active investigations found.</div>
            ) : (
              data.high_priority_cases.map((c: any) => (
                <Link
                  key={c.id}
                  to={`/cases/${c.id}`}
                  className="px-4 py-3 flex items-center justify-between gap-3 hover:bg-elevated/60 transition-colors"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 mb-0.5">
                      <span className="font-mono text-[11px] text-neon">{c.case_number}</span>
                      <SeverityBadge level={c.severity} />
                      <StatusBadge status={c.status} />
                    </div>
                    <div className="text-sm font-medium text-ink truncate">{c.title}</div>
                    <div className="text-[11px] text-muted">{c.category} · {c.evidence_count} evidence item(s)</div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <Avatar src={c.owner_avatar} name={c.owner_name} size="xs" />
                    <span className="text-[11px] text-muted hidden sm:inline">{c.owner_name}</span>
                  </div>
                </Link>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-5 flex flex-col gap-4">
          <TerminalPanel
            title={`LIVE EVENT & ENGINE STREAM${lastHeartbeat ? ' :: CONNECTED' : ''}`}
            lines={liveTerminalLines}
            active={liveStatus === 'connected'}
            maxHeight="215px"
          />
          <div className="panel p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase tracking-wider text-softgreen">Processing Stats</span>
              <span className="text-[10px] font-mono text-muted">{m.total_analyses} runs</span>
            </div>
            <div className="space-y-1.5">
              {(data.analysis_by_type || []).map((a: any) => {
                const pct = m.total_analyses ? Math.round((a.count / m.total_analyses) * 100) : 0;
                return (
                  <div key={a.key} className="space-y-1">
                    <div className="flex justify-between text-[11px]">
                      <span className="text-ink">{a.name}</span>
                      <span className="font-mono text-muted">{a.count} ({pct}%)</span>
                    </div>
                    <div className="h-1.5 bg-void border border-edge rounded-sm overflow-hidden">
                      <div className="h-full bg-forest" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {/* Findings + Recent Activity + Timeline */}
      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6 panel overflow-hidden">
          <div className="px-4 py-3 border-b border-edge flex items-center justify-between">
            <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Recent Forensic Findings</h2>
            <Link to="/analysis" className="text-[11px] font-mono text-muted hover:text-neon">Open Analyzer</Link>
          </div>
          <div className="divide-y divide-edge max-h-80 overflow-y-auto">
            {data.recent_findings.map((f: any, idx: number) => (
              <Link
                key={idx}
                to={`/evidence/${f.evidence_id}`}
                className="px-4 py-3 block hover:bg-elevated/60 transition-colors"
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <div className="flex items-center gap-2 min-w-0">
                    <SeverityBadge level={f.severity} />
                    <span className="text-xs font-medium text-ink truncate">{f.title}</span>
                  </div>
                  <span className="font-mono text-[10px] text-muted shrink-0">{f.evidence_uid}</span>
                </div>
                <div className="text-[11px] text-muted font-mono truncate">
                  {f.case_number} · {f.analyzer_type} · {f.evidence_detail || f.evidence_filename}
                </div>
              </Link>
            ))}
          </div>
        </div>

        <div className="lg:col-span-6 panel overflow-hidden">
          <div className="px-4 py-3 border-b border-edge flex items-center justify-between">
            <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Recent Investigator Activity</h2>
            <Link to="/audit" className="text-[11px] font-mono text-muted hover:text-neon">Audit Logs</Link>
          </div>
          <div className="divide-y divide-edge max-h-80 overflow-y-auto">
            {data.recent_activity.map((act: any) => (
              <div key={act.id} className="px-4 py-3 flex items-start gap-3">
                <Avatar src={act.user_avatar} name={act.user_name} size="xs" />
                <div className="min-w-0 flex-1">
                  <div className="text-xs text-ink leading-snug">{act.description}</div>
                  <div className="text-[10px] font-mono text-muted mt-0.5 flex flex-wrap items-center gap-2">
                    <span className="text-softgreen">{act.user_name}</span>
                    <span>·</span>
                    <span>{act.action}</span>
                    <span>·</span>
                    <span>{formatTimestamp(act.created_at)}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Chain of Custody Recent Timeline */}
      <div className="panel p-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Investigation &amp; Custody Timeline</h2>
          <Link to="/custody" className="text-[11px] font-mono text-muted hover:text-neon">Verify Chain →</Link>
        </div>
        <div className="grid md:grid-cols-2 lg:grid-cols-5 gap-3">
          {(data.investigation_timeline || []).slice(0, 5).map((ev: any) => (
            <div key={ev.id} className="p-3 bg-void border border-edge rounded-sm space-y-1">
              <div className="flex items-center justify-between text-[10px] font-mono">
                <span className="text-neon uppercase">{ev.action}</span>
                <span className="text-muted">{ev.evidence_uid}</span>
              </div>
              <div className="text-[11px] text-ink line-clamp-2">{ev.notes}</div>
              <div className="text-[10px] font-mono text-muted pt-1">
                {ev.actor_name} · #{ev.hash_prefix}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
