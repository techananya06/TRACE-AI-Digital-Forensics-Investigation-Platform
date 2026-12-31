import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowRightLeft,
  Download,
  FileSearch,
  ShieldCheck,
} from 'lucide-react';
import { api, extractErrorMessage, formatBytes, formatTimestamp, TOKEN_KEY } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { User } from '../types';
import {
  Avatar,
  HashCopy,
  IntegrityBadge,
  LoadingBlock,
  SeverityBadge,
  TerminalPanel,
} from '../components/UI';

export const EvidenceDetailPage: React.FC = () => {
  const { id } = useParams();
  const navigate = useNavigate();
  const { canWrite } = useAuth();
  const { notify } = useToast();
  const [data, setData] = useState<any>(null);
  const [team, setTeam] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [analyzerType, setAnalyzerType] = useState('auto');
  const [terminalLogs, setTerminalLogs] = useState<string[]>([]);
  const [preview, setPreview] = useState<any>(null);
  const [transferUserId, setTransferUserId] = useState('');
  const [transferNotes, setTransferNotes] = useState('');
  const [showTransfer, setShowTransfer] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const [detailRes, teamRes] = await Promise.all([
        api.get(`/evidence/${id}`),
        api.get<User[]>('/team'),
      ]);
      setData(detailRes.data);
      setTeam(teamRes.data);
      if (detailRes.data.analyses?.length > 0 && terminalLogs.length === 0) {
        setTerminalLogs(detailRes.data.analyses[0].execution_logs || []);
      }
      if (detailRes.data.preview_supported) {
        const ext = detailRes.data.evidence.file_extension;
        if (['.png', '.jpg', '.jpeg'].includes(ext)) {
          const token = localStorage.getItem(TOKEN_KEY);
          const resp = await fetch(`/api/evidence/${id}/preview`, {
            headers: token ? { Authorization: `Bearer ${token}` } : {},
          });
          if (resp.ok) {
            const blob = await resp.blob();
            setPreview({ type: 'image', url: URL.createObjectURL(blob) });
          }
        } else {
          const p = await api.get(`/evidence/${id}/preview`);
          setPreview(p.data);
        }
      }
    } catch (err) {
      notify(extractErrorMessage(err, 'Evidence not found.'), 'error');
      navigate('/evidence');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [id]);

  const handleVerify = async () => {
    setBusy(true);
    try {
      const { data: res } = await api.post(`/evidence/${id}/verify`);
      setTerminalLogs(res.terminal_logs || []);
      notify(res.verified ? 'Evidence integrity verified.' : 'INTEGRITY FAILURE DETECTED!', res.verified ? 'success' : 'error');
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Verification failed.'), 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleAnalyze = async () => {
    setBusy(true);
    setTerminalLogs(['[TRACE FORENSIC ENGINE]', `> Running analyzer '${analyzerType}' (read-only)...`]);
    try {
      const { data: res } = await api.post(`/analysis/evidence/${id}/run`, { analyzer_type: analyzerType });
      setTerminalLogs(res.execution_logs || []);
      notify(`Analysis complete (${res.findings.length} findings, risk=${res.risk_level}).`, 'success');
      load();
    } catch (err) {
      const msg = extractErrorMessage(err, 'Analysis failed.');
      setTerminalLogs((prev) => [...prev, `> [ERROR] ${msg}`]);
      notify(msg, 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleDownload = async () => {
    try {
      const token = localStorage.getItem(TOKEN_KEY);
      const resp = await fetch(`/api/evidence/${id}/download`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!resp.ok) throw new Error('Download unauthorized or missing');
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = data.evidence.original_filename;
      a.click();
      URL.revokeObjectURL(url);
      notify('Download started (custody access recorded).', 'info');
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Download failed.'), 'error');
    }
  };

  const handleTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!transferUserId || !transferNotes.trim()) return;
    try {
      await api.post(`/evidence/${id}/transfer`, {
        new_custodian_id: Number(transferUserId),
        notes: transferNotes.trim(),
      });
      notify('Custody transferred and logged.', 'success');
      setShowTransfer(false);
      setTransferNotes('');
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Transfer failed.'), 'error');
    }
  };

  if (loading || !data) return <LoadingBlock label="Opening forensic evidence workspace..." />;
  const ev = data.evidence;
  const latestAnalysis = data.analyses?.[0];

  return (
    <div className="space-y-5">
      <div className="pb-4 border-b border-edge space-y-2.5">
        <Link to="/evidence" className="inline-flex items-center gap-1.5 text-xs font-mono text-muted hover:text-neon">
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Evidence Vault
        </Link>
        <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-neon font-semibold">{ev.evidence_uid}</span>
              <IntegrityBadge status={ev.integrity_status} />
              <Link to={`/cases/${ev.case_id}`} className="font-mono text-[11px] px-2 py-0.5 border border-edge bg-elevated text-softgreen rounded-sm hover:border-forest">
                {ev.case_number}
              </Link>
              {data.duplicate_of && (
                <Link to={`/evidence/${data.duplicate_of.id}`} className="font-mono text-[10px] px-2 py-0.5 border border-warn/50 text-warn bg-warn/10 rounded-sm">
                  DUPLICATE OF {data.duplicate_of.evidence_uid}
                </Link>
              )}
            </div>
            <h1 className="text-xl font-semibold text-ink break-all">{ev.original_filename}</h1>
            <p className="text-xs text-muted">{ev.description || ev.collection_source}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button onClick={handleVerify} disabled={busy} className="btn-secondary">
              <ShieldCheck className="w-3.5 h-3.5 text-neon" /> Verify Hash
            </button>
            <button onClick={handleDownload} className="btn-secondary">
              <Download className="w-3.5 h-3.5" /> Download
            </button>
            {canWrite && (
              <button onClick={() => setShowTransfer((v) => !v)} className="btn-secondary">
                <ArrowRightLeft className="w-3.5 h-3.5" /> Transfer Custody
              </button>
            )}
          </div>
        </div>
      </div>

      {showTransfer && (
        <form onSubmit={handleTransfer} className="panel p-4 grid sm:grid-cols-12 gap-3 items-end border-forest">
          <div className="sm:col-span-4">
            <label className="block text-[10px] font-mono text-muted mb-1">New Custodian</label>
            <select className="input-field text-xs" value={transferUserId} onChange={(e) => setTransferUserId(e.target.value)} required>
              <option value="">Select investigator...</option>
              {team.map((u) => <option key={u.id} value={u.id}>{u.full_name} ({u.role})</option>)}
            </select>
          </div>
          <div className="sm:col-span-6">
            <label className="block text-[10px] font-mono text-muted mb-1">Transfer Justification</label>
            <input className="input-field text-xs" placeholder="Reason for chain-of-custody handoff..." value={transferNotes} onChange={(e) => setTransferNotes(e.target.value)} required />
          </div>
          <div className="sm:col-span-2">
            <button type="submit" className="btn-primary w-full">Confirm</button>
          </div>
        </form>
      )}

      {/* Cryptographic Hashes + Metadata */}
      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 panel p-4 space-y-3">
          <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Cryptographic Identity &amp; File Telemetry</h2>
          <div className="space-y-2 text-xs">
            <div className="p-2.5 bg-void border border-edge rounded-sm">
              <div className="text-[10px] font-mono text-muted mb-0.5">SHA-256 BASELINE</div>
              <HashCopy hash={ev.sha256_hash} />
            </div>
            <div className="p-2.5 bg-void border border-edge rounded-sm">
              <div className="text-[10px] font-mono text-muted mb-0.5">MD5 COMPATIBILITY</div>
              <HashCopy hash={ev.md5_hash} />
            </div>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-1 text-xs">
            <div className="p-2.5 bg-void border border-edge rounded-sm">
              <div className="text-[10px] font-mono text-muted">SIZE</div>
              <div className="font-mono text-ink mt-0.5">{formatBytes(ev.file_size)}</div>
            </div>
            <div className="p-2.5 bg-void border border-edge rounded-sm">
              <div className="text-[10px] font-mono text-muted">ENTROPY</div>
              <div className={`font-mono mt-0.5 ${(ev.entropy || 0) >= 7.5 ? 'text-warn' : 'text-softgreen'}`}>
                {ev.entropy != null ? ev.entropy.toFixed(4) : '—'}
              </div>
            </div>
            <div className="p-2.5 bg-void border border-edge rounded-sm">
              <div className="text-[10px] font-mono text-muted">EXT</div>
              <div className="font-mono text-ink mt-0.5">{ev.file_extension || 'bin'}</div>
            </div>
            <div className="p-2.5 bg-void border border-edge rounded-sm">
              <div className="text-[10px] font-mono text-muted">CHAIN STATUS</div>
              <div className={`font-mono mt-0.5 ${data.chain_integrity?.valid ? 'text-neon' : 'text-danger'}`}>
                {data.chain_integrity?.valid ? 'VALID' : 'BROKEN'}
              </div>
            </div>
          </div>
          <div className="grid sm:grid-cols-2 gap-3 pt-2 border-t border-edge text-xs">
            <div className="flex items-center gap-2.5">
              <Avatar src={ev.uploaded_by?.avatar_url} name={ev.uploaded_by?.full_name || '-'} size="sm" />
              <div>
                <div className="text-[10px] font-mono text-muted">ACQUIRED BY</div>
                <div className="text-ink font-medium">{ev.uploaded_by?.full_name}</div>
              </div>
            </div>
            <div className="flex items-center gap-2.5">
              <Avatar src={ev.custodian?.avatar_url} name={ev.custodian?.full_name || '-'} size="sm" />
              <div>
                <div className="text-[10px] font-mono text-muted">CURRENT CUSTODIAN</div>
                <div className="text-ink font-medium">{ev.custodian?.full_name || ev.uploaded_by?.full_name}</div>
              </div>
            </div>
          </div>
        </div>

        {/* Run Analysis + Terminal */}
        <div className="lg:col-span-5 flex flex-col gap-3">
          {canWrite && (
            <div className="panel p-3.5 flex items-center gap-2">
              <select className="input-field text-xs font-mono flex-1" value={analyzerType} onChange={(e) => setAnalyzerType(e.target.value)}>
                <option value="auto">Auto-Detect Analyzer</option>
                <option value="file">File Forensics (Static/Strings)</option>
                <option value="image">Image Forensics (EXIF)</option>
                <option value="document">Document Forensics (PDF/DOCX/EML)</option>
                <option value="log">Log Forensics (Auth/Timeline)</option>
                <option value="network">Network Forensics (PCAP)</option>
                <option value="memory_disk">Memory / Disk (Vol3 / TSK)</option>
              </select>
              <button onClick={handleAnalyze} disabled={busy} className="btn-primary shrink-0">
                <FileSearch className="w-3.5 h-3.5" /> Run
              </button>
            </div>
          )}
          <TerminalPanel
            title="EVIDENCE ANALYSIS & VERIFICATION CONSOLE"
            lines={terminalLogs}
            active={busy}
            maxHeight="250px"
          />
        </div>
      </div>

      {/* Preview + Latest Analysis Findings */}
      <div className="grid lg:grid-cols-12 gap-4">
        {preview && (
          <div className="lg:col-span-5 panel p-4 space-y-2.5">
            <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Safe Evidence Preview (Non-Executing)</h2>
            {preview.type === 'image' ? (
              <img src={preview.url} alt={ev.original_filename} className="w-full rounded-sm border border-edge bg-void" />
            ) : preview.type === 'text' ? (
              <pre className="p-3 bg-void border border-edge rounded-sm text-[11px] font-mono text-softgreen/90 max-h-80 overflow-auto whitespace-pre-wrap break-all">
                {preview.content}
              </pre>
            ) : (
              <div className="text-xs text-muted">{preview.message}</div>
            )}
          </div>
        )}

        <div className={`${preview ? 'lg:col-span-7' : 'lg:col-span-12'} panel p-4 space-y-3`}>
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">
              Analysis Findings {latestAnalysis ? `(${latestAnalysis.analyzer_type} · ${latestAnalysis.duration_ms} ms)` : ''}
            </h2>
            {latestAnalysis && <SeverityBadge level={latestAnalysis.risk_level} />}
          </div>
          {!latestAnalysis ? (
            <p className="text-xs text-muted">No analysis runs recorded yet. Use the analyzer controls above to inspect this artifact safely.</p>
          ) : (
            <div className="space-y-3">
              <p className="text-xs text-ink/90 leading-relaxed">{latestAnalysis.summary}</p>
              {latestAnalysis.findings?.length > 0 ? (
                <div className="space-y-2">
                  {latestAnalysis.findings.map((f: any, idx: number) => (
                    <div key={idx} className="p-3 bg-void border border-edge rounded-sm space-y-1">
                      <div className="flex items-center gap-2">
                        <SeverityBadge level={f.severity} />
                        <span className="text-xs font-medium text-ink">{f.title}</span>
                      </div>
                      <p className="text-[11px] text-muted">{f.description}</p>
                      {f.evidence_detail && (
                        <div className="font-mono text-[10.5px] text-softgreen break-all">{f.evidence_detail}</div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-softgreen font-mono">No suspicious indicators triggered.</div>
              )}
              {latestAnalysis.metadata_json && (
                <details className="pt-2 border-t border-edge">
                  <summary className="text-[11px] font-mono text-muted cursor-pointer hover:text-softgreen">
                    Inspect Raw Extracted Metadata (JSON)
                  </summary>
                  <pre className="mt-2 p-3 bg-void border border-edge rounded-sm text-[10px] font-mono text-softgreen/85 overflow-auto max-h-64">
                    {JSON.stringify(latestAnalysis.metadata_json, null, 2)}
                  </pre>
                </details>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Chain of Custody History */}
      <div className="panel p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Chain-of-Custody History (SHA-256 Linked)</h2>
          <span className={`font-mono text-[10px] ${data.chain_integrity?.valid ? 'text-neon' : 'text-danger'}`}>
            {data.chain_integrity?.message}
          </span>
        </div>
        <div className="divide-y divide-edge">
          {data.custody_events.map((c: any) => (
            <div key={c.id} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
              <div className="flex items-start gap-3 min-w-0">
                <Avatar src={c.actor_avatar} name={c.actor_name} size="xs" />
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                    <span className="text-neon uppercase">{c.action}</span>
                    <span className="text-ink">{c.actor_name}</span>
                    <span className="text-muted">({c.actor_role})</span>
                  </div>
                  <div className="text-muted text-xs">{c.notes}</div>
                  <div className="font-mono text-[10px] text-muted/80 break-all">
                    prev={c.prev_event_hash.slice(0, 16)}… → event={c.event_hash.slice(0, 24)}…
                  </div>
                </div>
              </div>
              <div className="font-mono text-[10px] text-muted shrink-0">{formatTimestamp(c.created_at)}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
