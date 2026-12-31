import React, { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { CheckCircle2, HardDrive, Search, ShieldCheck, Upload } from 'lucide-react';
import { api, extractErrorMessage, formatBytes, formatTimestamp } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { CaseItem, EvidenceItem } from '../types';
import {
  Avatar,
  EmptyState,
  HashCopy,
  IntegrityBadge,
  LoadingBlock,
  PageHeader,
  TerminalPanel,
} from '../components/UI';

const ALLOWED_EXT = '.pdf, .docx, .txt, .csv, .jpg, .jpeg, .png, .zip, .pcap, .pcapng, .evtx, .log, .json, .eml';

export const EvidenceListPage: React.FC = () => {
  const { canWrite } = useAuth();
  const { notify } = useToast();
  const [searchParams] = useSearchParams();
  const [items, setItems] = useState<EvidenceItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [integrityFilter, setIntegrityFilter] = useState(searchParams.get('integrity') || 'all');
  const [verifyingId, setVerifyingId] = useState<number | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<EvidenceItem[]>('/evidence', {
        params: {
          search: search || undefined,
          integrity_status: integrityFilter,
        },
      });
      setItems(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const t = setTimeout(load, 180);
    return () => clearTimeout(t);
  }, [search, integrityFilter]);

  const quickVerify = async (ev: EvidenceItem) => {
    setVerifyingId(ev.id);
    try {
      const { data } = await api.post(`/evidence/${ev.id}/verify`);
      notify(
        data.verified ? `${ev.evidence_uid} SHA-256 verified intact.` : `ALERT: ${ev.evidence_uid} failed integrity check!`,
        data.verified ? 'success' : 'error'
      );
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Verification failed.'), 'error');
    } finally {
      setVerifyingId(null);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="EVIDENCE VAULT :: READ-ONLY STORAGE"
        title="Digital Evidence Repository"
        subtitle="Cryptographically fingerprinted artifacts stored separately from derived outputs. Original files are never altered or executed."
        actions={
          canWrite && (
            <Link to="/evidence/upload" className="btn-primary">
              <Upload className="w-3.5 h-3.5" /> Upload Evidence
            </Link>
          )
        }
      />

      <div className="panel p-3.5 grid sm:grid-cols-3 gap-3">
        <div className="sm:col-span-2 relative">
          <Search className="w-3.5 h-3.5 text-muted absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            className="input-field pl-8 font-mono text-xs"
            placeholder="Search EVD ID, filename, SHA-256, MD5, source..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select className="input-field text-xs" value={integrityFilter} onChange={(e) => setIntegrityFilter(e.target.value)}>
          <option value="all">All Integrity States</option>
          <option value="verified">Verified</option>
          <option value="tampered">Tampered</option>
          <option value="missing">Missing</option>
          <option value="pending">Pending</option>
        </select>
      </div>

      {loading ? (
        <LoadingBlock label="Indexing evidence vault..." />
      ) : items.length === 0 ? (
        <EmptyState
          icon={<HardDrive className="w-5 h-5" />}
          title="No evidence found"
          description="Upload digital evidence (logs, PCAPs, documents, images, EML, ZIP) to calculate SHA-256/MD5 hashes and initiate custody tracking."
          action={canWrite ? <Link to="/evidence/upload" className="btn-primary">Acquire Evidence</Link> : undefined}
        />
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left border-collapse min-w-[960px]">
            <thead>
              <tr className="border-b border-edge bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-muted">
                <th className="py-2.5 px-4">UID</th>
                <th className="py-2.5 px-4">Original Filename</th>
                <th className="py-2.5 px-4">Case</th>
                <th className="py-2.5 px-4">SHA-256 Baseline</th>
                <th className="py-2.5 px-4">Size</th>
                <th className="py-2.5 px-4">Integrity</th>
                <th className="py-2.5 px-4">Investigator</th>
                <th className="py-2.5 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge text-xs">
              {items.map((ev) => (
                <tr key={ev.id} className="hover:bg-elevated/40 transition-colors">
                  <td className="py-3 px-4 font-mono text-neon whitespace-nowrap">
                    <Link to={`/evidence/${ev.id}`} className="hover:underline">{ev.evidence_uid}</Link>
                  </td>
                  <td className="py-3 px-4 max-w-xs">
                    <Link to={`/evidence/${ev.id}`} className="font-medium text-ink hover:text-softgreen block truncate">
                      {ev.original_filename}
                    </Link>
                    <div className="flex items-center gap-2 text-[10px] font-mono text-muted">
                      <span>{ev.file_extension || 'bin'}</span>
                      {ev.is_duplicate_of_id && <span className="text-warn">[DUPLICATE]</span>}
                      <span>· {ev.analysis_count} run(s)</span>
                    </div>
                  </td>
                  <td className="py-3 px-4 font-mono text-[11px] text-softgreen whitespace-nowrap">
                    <Link to={`/cases/${ev.case_id}`} className="hover:underline">{ev.case_number}</Link>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap"><HashCopy hash={ev.sha256_hash} truncate={16} /></td>
                  <td className="py-3 px-4 font-mono text-muted whitespace-nowrap">{formatBytes(ev.file_size)}</td>
                  <td className="py-3 px-4"><IntegrityBadge status={ev.integrity_status} /></td>
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2">
                      <Avatar src={ev.uploaded_by?.avatar_url} name={ev.uploaded_by?.full_name || '-'} size="xs" />
                      <span className="text-ink whitespace-nowrap text-[11px]">{ev.uploaded_by?.full_name}</span>
                    </div>
                    <div className="text-[9.5px] font-mono text-muted">{formatTimestamp(ev.created_at).slice(0, 10)}</div>
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap">
                    <button
                      onClick={() => quickVerify(ev)}
                      disabled={verifyingId === ev.id}
                      className="btn-secondary !py-1 !px-2.5 text-[10px] font-mono"
                    >
                      <ShieldCheck className="w-3 h-3 text-neon" />
                      {verifyingId === ev.id ? 'Checking...' : 'Verify'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export const UploadEvidencePage: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { notify } = useToast();
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [caseId, setCaseId] = useState(searchParams.get('case_id') || '');
  const [file, setFile] = useState<File | null>(null);
  const [source, setSource] = useState('');
  const [method, setMethod] = useState('Direct Digital Acquisition');
  const [description, setDescription] = useState('');
  const [progress, setProgress] = useState(0);
  const [uploading, setUploading] = useState(false);
  const [uploadedEvidence, setUploadedEvidence] = useState<EvidenceItem | null>(null);
  const [consoleLines, setConsoleLines] = useState<string[]>([
    '[TRACE EVIDENCE INGESTION CONSOLE]',
    '> Ready for artifact acquisition.',
    `> Allowed extensions: ${ALLOWED_EXT}`,
  ]);

  useEffect(() => {
    api.get<CaseItem[]>('/cases').then((res) => {
      setCases(res.data);
      if (!caseId && res.data.length > 0) setCaseId(String(res.data[0].id));
    });
  }, []);

  const handleFilePick = (f: File | null) => {
    setFile(f);
    setUploadedEvidence(null);
    if (f) {
      setConsoleLines([
        '[TRACE EVIDENCE INGESTION CONSOLE]',
        `> Selected artifact: ${f.name}`,
        `> Declared size: ${formatBytes(f.size)} (${f.size} bytes)`,
        '> Waiting for upload & server-side streaming SHA-256/MD5 hashing...',
      ]);
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file || !caseId) return;
    setUploading(true);
    setProgress(0);
    setConsoleLines([
      '[TRACE FORENSIC ENGINE :: ACQUISITION]',
      `> Uploading '${file.name}' to vault (read-only isolation)...`,
    ]);

    const fd = new FormData();
    fd.append('file', file);
    fd.append('case_id', caseId);
    fd.append('collection_source', source || 'Direct Submission');
    fd.append('collection_method', method);
    fd.append('description', description);

    try {
      const { data } = await api.post<EvidenceItem>('/evidence/upload', fd, {
        onUploadProgress: (evt) => {
          if (evt.total) setProgress(Math.round((evt.loaded / evt.total) * 100));
        },
      });
      setUploadedEvidence(data);
      setConsoleLines([
        '[TRACE FORENSIC ENGINE :: ACQUISITION]',
        `> Artifact stored as Evidence UID: ${data.evidence_uid}`,
        `> Original filename preserved: ${data.original_filename}`,
        `> Streaming SHA-256: ${data.sha256_hash}`,
        `> Streaming MD5:     ${data.md5_hash}`,
        `> Sampled entropy:   ${data.entropy?.toFixed(4) ?? 'n/a'} / 8.0000`,
        data.is_duplicate_of_id
          ? '> [WARN] Duplicate SHA-256 detected against existing vault artifact.'
          : '> Duplicate check: unique artifact signature.',
        '> Initial chain-of-custody event appended (SHA-256 chained).',
        '> Evidence integrity verified.',
      ]);
      notify(`Evidence ${data.evidence_uid} ingested and hashed.`, 'success');
    } catch (err) {
      const msg = extractErrorMessage(err, 'Upload failed.');
      setConsoleLines((prev) => [...prev, `> [ERROR] ${msg}`]);
      notify(msg, 'error');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="EVIDENCE ACQUISITION"
        title="Upload Digital Evidence"
        subtitle="Files are streamed safely to isolated vault storage, hashed with SHA-256 and MD5, checked for duplicates, and logged to the chain of custody."
        actions={<Link to="/evidence" className="btn-secondary">Back to Vault</Link>}
      />

      <div className="grid lg:grid-cols-12 gap-5">
        <form onSubmit={handleUpload} className="lg:col-span-7 panel p-5 space-y-4">
          <div>
            <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Target Investigation Case</label>
            <select className="input-field text-xs font-mono" value={caseId} onChange={(e) => setCaseId(e.target.value)} required>
              {cases.map((c) => (
                <option key={c.id} value={c.id}>{c.case_number} — {c.title}</option>
              ))}
            </select>
          </div>

          <div
            onClick={() => fileRef.current?.click()}
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              handleFilePick(e.dataTransfer.files?.[0] || null);
            }}
            className="border border-dashed border-forest/70 bg-void hover:bg-elevated/40 rounded-sm p-8 text-center cursor-pointer transition-colors"
          >
            <Upload className="w-6 h-6 text-neon mx-auto mb-2" />
            <div className="text-sm font-medium text-ink">
              {file ? file.name : 'Click or drop digital evidence file here'}
            </div>
            <div className="text-[11px] font-mono text-muted mt-1">
              {file ? formatBytes(file.size) : `Supported: ${ALLOWED_EXT}`}
            </div>
            <input
              ref={fileRef}
              type="file"
              className="hidden"
              onChange={(e) => handleFilePick(e.target.files?.[0] || null)}
            />
          </div>

          {uploading && (
            <div className="space-y-1">
              <div className="flex justify-between text-[10px] font-mono text-softgreen">
                <span>Streaming upload &amp; hashing...</span>
                <span>{progress}%</span>
              </div>
              <div className="h-1.5 bg-void border border-edge rounded-sm overflow-hidden">
                <div className="h-full bg-neon transition-all" style={{ width: `${progress}%` }} />
              </div>
            </div>
          )}

          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Collection Source</label>
              <input
                className="input-field text-xs"
                placeholder="e.g. prod-web-01:/var/log/auth.log"
                value={source}
                onChange={(e) => setSource(e.target.value)}
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Acquisition Method</label>
              <select className="input-field text-xs" value={method} onChange={(e) => setMethod(e.target.value)}>
                <option>Direct Digital Acquisition</option>
                <option>Network SPAN / Packet Capture</option>
                <option>Live Endpoint Triage Export</option>
                <option>Mail Gateway Quarantine Export</option>
                <option>Cloud Audit API Export</option>
                <option>Forensic Disk / Memory Image</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Chain-of-Custody Notes / Description</label>
            <textarea
              rows={3}
              className="input-field text-xs"
              placeholder="Document collection context, host timezone, operator notes..."
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>

          <button type="submit" disabled={!file || uploading} className="btn-primary w-full py-2.5">
            <ShieldCheck className="w-4 h-4" />
            {uploading ? 'Acquiring & Hashing...' : 'Acquire Evidence & Compute Hashes'}
          </button>
        </form>

        <div className="lg:col-span-5 space-y-4">
          <TerminalPanel
            title="EVIDENCE HASHING CONSOLE"
            lines={consoleLines}
            active={uploading}
            maxHeight="340px"
          />
          {uploadedEvidence && (
            <div className="panel p-4 border-forest bg-forest/10 space-y-3">
              <div className="flex items-center gap-2 text-softgreen text-xs font-mono">
                <CheckCircle2 className="w-4 h-4 text-neon" />
                <span>ACQUISITION COMPLETE :: {uploadedEvidence.evidence_uid}</span>
              </div>
              <div className="flex gap-2">
                <button onClick={() => navigate(`/evidence/${uploadedEvidence.id}`)} className="btn-primary flex-1">
                  Open Evidence Workspace
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
