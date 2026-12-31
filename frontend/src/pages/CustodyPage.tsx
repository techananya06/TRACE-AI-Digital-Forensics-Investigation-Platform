import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api, extractErrorMessage, formatTimestamp, TOKEN_KEY } from '../api/client';
import { useRealtime } from '../context/RealtimeContext';
import { useToast } from '../context/ToastContext';
import type { CustodyEvent } from '../types';
import { Avatar, LoadingBlock, PageHeader, TerminalPanel } from '../components/UI';

export const CustodyPage: React.FC = () => {
  const { notify } = useToast();
  const { eventTick } = useRealtime();
  const [events, setEvents] = useState<CustodyEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [actionFilter, setActionFilter] = useState('all');
  const [verifying, setVerifying] = useState(false);
  const [verifyReport, setVerifyReport] = useState<any>(null);
  const [verifyLogs, setVerifyLogs] = useState<string[]>([]);

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const { data } = await api.get<CustodyEvent[]>('/custody', {
        params: { action: actionFilter },
      });
      setEvents(data);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load(false);
  }, [actionFilter]);

  useEffect(() => {
    if (eventTick > 0) load(true);
  }, [eventTick]);

  const verifyAllChains = async () => {
    setVerifying(true);
    setVerifyLogs(['[TRACE CUSTODY CHAIN VERIFIER]', '> Recomputing SHA-256 hash links across all evidence ledgers...']);
    try {
      const { data } = await api.post('/custody/verify-all');
      setVerifyReport(data);
      const lines = [
        '[TRACE CUSTODY CHAIN VERIFIER]',
        `> Evidence chains inspected: ${data.evidence_checked}`,
        `> Total custody events verified: ${data.total_events_checked}`,
        ...data.results.map((r: any) =>
          r.valid
            ? `> [OK] ${r.evidence_uid} (${r.checked_events} events) — chain intact`
            : `> [CRITICAL] ${r.evidence_uid} — ${r.message}`
        ),
        data.all_valid
          ? '> Result: ALL CHAIN-OF-CUSTODY LEDGERS CRYPTOGRAPHICALLY VERIFIED.'
          : `> [ALERT] ${data.broken_chains} BROKEN CHAIN(S) DETECTED.`,
      ];
      setVerifyLogs(lines);
      notify(
        data.all_valid ? 'All custody chains verified intact.' : `${data.broken_chains} broken custody chain(s) detected!`,
        data.all_valid ? 'success' : 'error'
      );
    } catch (err) {
      notify(extractErrorMessage(err, 'Chain verification failed.'), 'error');
    } finally {
      setVerifying(false);
    }
  };

  const exportCsv = async () => {
    const token = localStorage.getItem(TOKEN_KEY);
    const resp = await fetch('/api/custody/export', { headers: token ? { Authorization: `Bearer ${token}` } : {} });
    if (resp.ok) {
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'trace_chain_of_custody.csv';
      a.click();
      URL.revokeObjectURL(url);
      notify('Chain-of-custody CSV exported.', 'success');
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="TAMPER-EVIDENT AUDIT LEDGER"
        title="Chain of Custody"
        subtitle="Append-only ledger chaining every evidence action via SHA-256 event hashes. Supports disciplined investigative recordkeeping."
        actions={
          <>
            <button onClick={exportCsv} className="btn-secondary">
              <Download className="w-3.5 h-3.5" /> Export CSV
            </button>
            <button onClick={verifyAllChains} disabled={verifying} className="btn-primary">
              <ShieldCheck className="w-3.5 h-3.5" />
              {verifying ? 'Verifying...' : 'Verify Entire Hash Chain'}
            </button>
          </>
        }
      />

      {verifyReport && (
        <div className="space-y-3">
          <div className={`panel p-3.5 flex items-center gap-3 ${verifyReport.all_valid ? 'border-forest bg-forest/10' : 'border-danger bg-danger/10'}`}>
            {verifyReport.all_valid ? <ShieldCheck className="w-5 h-5 text-neon" /> : <ShieldAlert className="w-5 h-5 text-danger" />}
            <div className="text-xs font-mono">
              <span className={verifyReport.all_valid ? 'text-neon' : 'text-danger'}>
                {verifyReport.all_valid ? 'CHAIN INTEGRITY INTACT' : 'TAMPERING DETECTED'}
              </span>
              <span className="text-muted ml-2">
                {verifyReport.evidence_checked} artifact(s) · {verifyReport.total_events_checked} chained event(s)
              </span>
            </div>
          </div>
          <TerminalPanel title="HASH-CHAIN VERIFICATION LOG" lines={verifyLogs} active={verifying} maxHeight="320px" />
        </div>
      )}

      <div className="panel p-3 flex flex-wrap items-center justify-between gap-3">
        <div className="text-[11px] font-mono text-muted">
          Showing {events.length} custody event(s) — newest first
        </div>
        <select className="input-field !w-auto text-xs font-mono py-1.5" value={actionFilter} onChange={(e) => setActionFilter(e.target.value)}>
          <option value="all">All Actions</option>
          <option value="collected">Collected</option>
          <option value="uploaded">Uploaded</option>
          <option value="analyzed">Analyzed</option>
          <option value="verified">Verified</option>
          <option value="downloaded">Downloaded</option>
          <option value="transferred">Transferred</option>
          <option value="integrity_failed">Integrity Failed</option>
        </select>
      </div>

      {loading ? (
        <LoadingBlock label="Loading custody ledger..." />
      ) : (
        <div className="panel divide-y divide-edge">
          {events.map((ev) => (
            <div key={ev.id} className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3 hover:bg-elevated/30 transition-colors">
              <div className="flex items-start gap-3 min-w-0">
                <div className={`mt-1 w-2 h-2 rounded-full shrink-0 ${ev.action === 'integrity_failed' ? 'bg-danger' : ev.action === 'verified' ? 'bg-neon' : 'bg-forest'}`} />
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                    <span className={`uppercase font-semibold ${ev.action === 'integrity_failed' ? 'text-danger' : 'text-neon'}`}>
                      {ev.action}
                    </span>
                    <Link to={`/evidence/${ev.evidence_id}`} className="text-softgreen hover:underline">
                      {ev.evidence_uid}
                    </Link>
                    <span className="text-muted">({ev.evidence_filename})</span>
                    <Link to={`/cases/${ev.case_id}`} className="text-muted hover:text-ink">
                      [{ev.case_number}]
                    </Link>
                  </div>
                  <p className="text-xs text-ink/90">{ev.notes}</p>
                  <div className="flex flex-wrap items-center gap-3 text-[10px] font-mono text-muted">
                    <span className="inline-flex items-center gap-1.5">
                      <Avatar src={ev.actor?.avatar_url} name={ev.actor?.full_name || '-'} size="xs" />
                      {ev.actor?.full_name}
                    </span>
                    <span>sha256: {ev.evidence_hash_snapshot.slice(0, 16)}…</span>
                    <span>event: {ev.event_hash.slice(0, 16)}…</span>
                  </div>
                </div>
              </div>
              <div className="font-mono text-[10px] text-muted shrink-0">{formatTimestamp(ev.created_at)}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
