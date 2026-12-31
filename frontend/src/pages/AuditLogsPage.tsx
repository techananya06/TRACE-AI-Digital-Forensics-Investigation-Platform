import React, { useEffect, useState } from 'react';
import { Download, Search } from 'lucide-react';
import { api, formatTimestamp, TOKEN_KEY } from '../api/client';
import { useRealtime } from '../context/RealtimeContext';
import { useToast } from '../context/ToastContext';
import type { ActivityLog } from '../types';
import { Avatar, LoadingBlock, PageHeader } from '../components/UI';

export const AuditLogsPage: React.FC = () => {
  const { notify } = useToast();
  const { eventTick } = useRealtime();
  const [logs, setLogs] = useState<ActivityLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('all');

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const { data } = await api.get<ActivityLog[]>('/audit', {
        params: { search: search || undefined, severity },
      });
      setLogs(data);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    const t = setTimeout(() => load(false), 180);
    return () => clearTimeout(t);
  }, [search, severity]);

  useEffect(() => {
    if (eventTick > 0) load(true);
  }, [eventTick]);

  const exportCsv = async () => {
    const token = localStorage.getItem(TOKEN_KEY);
    const resp = await fetch('/api/audit/export', { headers: token ? { Authorization: `Bearer ${token}` } : {} });
    if (resp.ok) {
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'trace_audit_logs.csv';
      a.click();
      URL.revokeObjectURL(url);
      notify('Audit log CSV exported.', 'success');
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="SYSTEM ACCOUNTABILITY"
        title="Activity & Audit Logs"
        subtitle="Chronological audit trail of authentication events, case mutations, evidence actions, analysis runs, and administrative updates."
        actions={
          <button onClick={exportCsv} className="btn-secondary">
            <Download className="w-3.5 h-3.5" /> Export CSV
          </button>
        }
      />

      <div className="panel p-3.5 grid sm:grid-cols-3 gap-3">
        <div className="sm:col-span-2 relative">
          <Search className="w-3.5 h-3.5 text-muted absolute left-3 top-1/2 -translate-y-1/2" />
          <input className="input-field pl-8 font-mono text-xs" placeholder="Filter by action, description, entity ID..." value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <select className="input-field text-xs" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="all">All Severities</option>
          <option value="info">Info</option>
          <option value="warning">Warning</option>
          <option value="critical">Critical</option>
        </select>
      </div>

      {loading ? (
        <LoadingBlock label="Fetching audit records..." />
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left text-xs min-w-[840px]">
            <thead className="border-b border-edge bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-muted">
              <tr>
                <th className="py-2.5 px-4">Timestamp (UTC)</th>
                <th className="py-2.5 px-4">Level</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-4">Investigator</th>
                <th className="py-2.5 px-4">Description</th>
                <th className="py-2.5 px-4">IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge">
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-elevated/40">
                  <td className="py-2.5 px-4 font-mono text-[10px] text-muted whitespace-nowrap">
                    {formatTimestamp(l.created_at)}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-[10px] uppercase">
                    <span className={l.severity === 'critical' ? 'text-danger' : l.severity === 'warning' ? 'text-warn' : 'text-softgreen'}>
                      {l.severity}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 font-mono text-[11px] text-neon whitespace-nowrap">{l.action}</td>
                  <td className="py-2.5 px-4">
                    <div className="flex items-center gap-2 whitespace-nowrap">
                      <Avatar src={l.user?.avatar_url} name={l.user?.full_name || 'System'} size="xs" />
                      <span>{l.user?.full_name || 'System'}</span>
                    </div>
                  </td>
                  <td className="py-2.5 px-4 text-ink/90">{l.description}</td>
                  <td className="py-2.5 px-4 font-mono text-[10px] text-muted whitespace-nowrap">{l.ip_address || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
