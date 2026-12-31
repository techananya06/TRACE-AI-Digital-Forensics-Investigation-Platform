import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  Archive,
  ArrowLeft,
  Bot,
  FileBarChart2,
  HardDrive,
  MessageSquarePlus,
  Upload,
} from 'lucide-react';
import { api, extractErrorMessage, formatBytes, formatTimestamp } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import {
  Avatar,
  HashCopy,
  IntegrityBadge,
  LoadingBlock,
  SeverityBadge,
  StatusBadge,
} from '../components/UI';

type Tab = 'overview' | 'evidence' | 'findings' | 'notes' | 'custody' | 'iocs';

export const CaseDetailPage: React.FC = () => {
  const { id } = useParams();
  const navigate = useNavigate();
  const { canWrite, isLeadOrAdmin } = useAuth();
  const { notify } = useToast();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<Tab>('overview');
  const [noteContent, setNoteContent] = useState('');
  const [noteType, setNoteType] = useState<'note' | 'finding' | 'comment' | 'decision'>('note');
  const [postingNote, setPostingNote] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.get(`/cases/${id}`);
      setData(res.data);
    } catch (err) {
      notify(extractErrorMessage(err, 'Case not found.'), 'error');
      navigate('/cases');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [id]);

  const updateField = async (patch: Record<string, any>) => {
    try {
      await api.patch(`/cases/${id}`, patch);
      notify('Case updated.', 'success');
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Update failed.'), 'error');
    }
  };

  const archiveCase = async () => {
    try {
      await api.post(`/cases/${id}/archive`);
      notify('Case archived.', 'info');
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Archive failed.'), 'error');
    }
  };

  const addNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteContent.trim()) return;
    setPostingNote(true);
    try {
      await api.post(`/cases/${id}/notes`, { content: noteContent.trim(), note_type: noteType });
      setNoteContent('');
      notify('Investigation note recorded.', 'success');
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Failed to post note.'), 'error');
    } finally {
      setPostingNote(false);
    }
  };

  if (loading || !data) return <LoadingBlock label="Opening investigation workspace..." />;
  const c = data.case;

  const tabs: { key: Tab; label: string; count?: number }[] = [
    { key: 'overview', label: 'Overview' },
    { key: 'evidence', label: 'Evidence', count: data.evidence.length },
    { key: 'findings', label: 'Findings', count: data.findings.length },
    { key: 'notes', label: 'Notes & Comments', count: data.notes.length },
    { key: 'custody', label: 'Chain of Custody', count: data.custody_events.length },
    { key: 'iocs', label: 'IOCs', count: data.iocs.length },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 pb-4 border-b border-edge">
        <Link to="/cases" className="inline-flex items-center gap-1.5 text-xs font-mono text-muted hover:text-neon w-fit">
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Investigations
        </Link>
        <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-neon font-semibold">{c.case_number}</span>
              <StatusBadge status={c.status} />
              <SeverityBadge level={c.severity} />
              <span className="text-[10px] font-mono px-2 py-0.5 border border-edge bg-elevated rounded-sm text-muted">
                {c.category}
              </span>
            </div>
            <h1 className="text-xl lg:text-2xl font-semibold text-ink tracking-tight">{c.title}</h1>
            <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-muted">
              <span>Lead: <span className="text-softgreen">{c.owner?.full_name}</span></span>
              <span>·</span>
              <span>Created {formatTimestamp(c.created_at).slice(0, 16)} UTC</span>
              <span>·</span>
              <span>{data.members.length} team member(s)</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {canWrite && (
              <Link to={`/evidence/upload?case_id=${c.id}`} className="btn-primary">
                <Upload className="w-3.5 h-3.5" /> Upload Evidence
              </Link>
            )}
            <Link to={`/assistant?case_id=${c.id}`} className="btn-secondary">
              <Bot className="w-3.5 h-3.5 text-neon" /> AI Summary
            </Link>
            <Link to={`/reports?case_id=${c.id}`} className="btn-secondary">
              <FileBarChart2 className="w-3.5 h-3.5" /> Report
            </Link>
            {isLeadOrAdmin && c.status !== 'archived' && (
              <button onClick={archiveCase} className="btn-secondary" title="Archive case">
                <Archive className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-1 overflow-x-auto border-b border-edge pb-0">
        {tabs.map((t) => (
          <button
            key={t.key}
            onClick={() => setTab(t.key)}
            className={`px-3.5 py-2 text-xs font-medium whitespace-nowrap border-b-2 transition-colors ${
              tab === t.key
                ? 'border-neon text-ink bg-elevated/40'
                : 'border-transparent text-muted hover:text-softgreen'
            }`}
          >
            {t.label}
            {typeof t.count === 'number' && (
              <span className="ml-1.5 font-mono text-[10px] text-softgreen">[{t.count}]</span>
            )}
          </button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="grid lg:grid-cols-12 gap-4">
          <div className="lg:col-span-8 space-y-4">
            <div className="panel p-5 space-y-3">
              <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Incident Description</h2>
              <p className="text-sm text-ink leading-relaxed">{c.description || 'No description provided.'}</p>
              <div className="pt-2 border-t border-edge">
                <h3 className="text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Investigation Objective</h3>
                <p className="text-xs text-muted leading-relaxed">{c.objective || 'Preserve and inspect digital evidence.'}</p>
              </div>
              {c.tags?.length > 0 && (
                <div className="flex flex-wrap gap-1.5 pt-2">
                  {c.tags.map((tag: string) => (
                    <span key={tag} className="px-2 py-0.5 text-[10px] font-mono bg-void border border-edge rounded-sm text-softgreen">
                      #{tag}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="panel p-5 space-y-3">
              <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Top Findings</h2>
              {data.findings.length === 0 ? (
                <p className="text-xs text-muted">No technical findings generated yet. Run the analyzer on attached evidence.</p>
              ) : (
                <div className="space-y-2">
                  {data.findings.slice(0, 6).map((f: any, idx: number) => (
                    <div key={idx} className="p-3 bg-void border border-edge rounded-sm space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <SeverityBadge level={f.severity} />
                          <span className="text-xs font-medium text-ink">{f.title}</span>
                        </div>
                        <Link to={`/evidence/${f.evidence_id}`} className="font-mono text-[10px] text-neon hover:underline">
                          {f.evidence_uid}
                        </Link>
                      </div>
                      <p className="text-[11px] text-muted">{f.description}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="lg:col-span-4 space-y-4">
            {canWrite && (
              <div className="panel p-4 space-y-3">
                <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Case Controls</h2>
                <div>
                  <label className="block text-[10px] font-mono text-muted mb-1">Status</label>
                  <select className="input-field text-xs" value={c.status} onChange={(e) => updateField({ status: e.target.value })}>
                    <option value="open">Open</option>
                    <option value="in_progress">In Progress</option>
                    <option value="under_review">Under Review</option>
                    <option value="closed">Closed</option>
                    <option value="archived">Archived</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[10px] font-mono text-muted mb-1">Priority</label>
                  <select className="input-field text-xs" value={c.priority} onChange={(e) => updateField({ priority: e.target.value })}>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>
              </div>
            )}

            <div className="panel p-4 space-y-3">
              <h2 className="text-xs font-mono uppercase tracking-wider text-softgreen">Assigned Team</h2>
              <div className="space-y-2.5">
                {data.members.map((m: any) => (
                  <div key={m.id} className="flex items-center gap-2.5">
                    <Avatar src={m.user?.avatar_url} name={m.user?.full_name || '-'} size="sm" status={m.user?.status} />
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-medium text-ink truncate">{m.user?.full_name}</div>
                      <div className="text-[10px] font-mono text-muted truncate">{m.assigned_role} · {m.user?.title || m.user?.role}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {tab === 'evidence' && (
        <div className="panel overflow-x-auto">
          {data.evidence.length === 0 ? (
            <div className="p-8 text-center space-y-2">
              <HardDrive className="w-6 h-6 text-forest mx-auto" />
              <div className="text-sm text-ink">No evidence uploaded for this case</div>
              {canWrite && (
                <Link to={`/evidence/upload?case_id=${c.id}`} className="btn-primary mt-2">Upload First Artifact</Link>
              )}
            </div>
          ) : (
            <table className="w-full text-left text-xs min-w-[760px]">
              <thead className="border-b border-edge bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-muted">
                <tr>
                  <th className="py-2.5 px-4">Evidence UID</th>
                  <th className="py-2.5 px-4">Filename</th>
                  <th className="py-2.5 px-4">SHA-256</th>
                  <th className="py-2.5 px-4">Size</th>
                  <th className="py-2.5 px-4">Integrity</th>
                  <th className="py-2.5 px-4">Acquired By</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-edge">
                {data.evidence.map((e: any) => (
                  <tr key={e.id} className="hover:bg-elevated/40">
                    <td className="py-3 px-4 font-mono text-neon">
                      <Link to={`/evidence/${e.id}`} className="hover:underline">{e.evidence_uid}</Link>
                    </td>
                    <td className="py-3 px-4">
                      <Link to={`/evidence/${e.id}`} className="text-ink font-medium hover:text-softgreen">{e.original_filename}</Link>
                      <div className="text-[10px] text-muted">{e.collection_source}</div>
                    </td>
                    <td className="py-3 px-4"><HashCopy hash={e.sha256_hash} truncate={18} /></td>
                    <td className="py-3 px-4 font-mono text-muted">{formatBytes(e.file_size)}</td>
                    <td className="py-3 px-4"><IntegrityBadge status={e.integrity_status} /></td>
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <Avatar src={e.uploaded_by_avatar} name={e.uploaded_by_name} size="xs" />
                        <span>{e.uploaded_by_name}</span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {tab === 'findings' && (
        <div className="space-y-2.5">
          {data.findings.length === 0 ? (
            <div className="panel p-8 text-center text-xs text-muted">No forensic findings yet.</div>
          ) : (
            data.findings.map((f: any, i: number) => (
              <div key={i} className="panel p-4 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <SeverityBadge level={f.severity} />
                    <span className="text-sm font-medium text-ink">{f.title}</span>
                  </div>
                  <Link to={`/evidence/${f.evidence_id}`} className="font-mono text-[11px] text-neon hover:underline">
                    {f.evidence_uid} ({f.analyzer_type})
                  </Link>
                </div>
                <p className="text-xs text-muted leading-relaxed">{f.description}</p>
                {f.evidence_detail && (
                  <div className="font-mono text-[11px] bg-void border border-edge rounded-sm px-2.5 py-1.5 text-softgreen break-all">
                    {f.evidence_detail}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {tab === 'notes' && (
        <div className="space-y-4">
          {canWrite && (
            <form onSubmit={addNote} className="panel p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono uppercase tracking-wider text-softgreen">Add Investigator Note</span>
                <select className="input-field !w-auto text-xs py-1" value={noteType} onChange={(e) => setNoteType(e.target.value as any)}>
                  <option value="note">Note</option>
                  <option value="finding">Finding</option>
                  <option value="comment">Comment</option>
                  <option value="decision">Decision</option>
                </select>
              </div>
              <textarea
                rows={3}
                className="input-field text-xs"
                placeholder="Document observations, hypotheses, containment decisions, or handoff notes..."
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                required
              />
              <div className="flex justify-end">
                <button type="submit" disabled={postingNote} className="btn-primary">
                  <MessageSquarePlus className="w-3.5 h-3.5" /> {postingNote ? 'Saving...' : 'Post Note'}
                </button>
              </div>
            </form>
          )}
          <div className="space-y-2.5">
            {data.notes.length === 0 ? (
              <div className="panel p-6 text-xs text-muted">No notes logged for this case yet.</div>
            ) : (
              data.notes.map((n: any) => (
                <div key={n.id} className="panel p-4 flex items-start gap-3">
                  <Avatar src={n.author?.avatar_url} name={n.author?.full_name || '-'} size="sm" />
                  <div className="flex-1 min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-medium text-ink">{n.author?.full_name}</span>
                      <span className="px-1.5 py-0.5 text-[9px] font-mono uppercase bg-elevated border border-edge text-softgreen rounded-sm">
                        {n.note_type}
                      </span>
                      <span className="font-mono text-[10px] text-muted">{formatTimestamp(n.created_at)}</span>
                    </div>
                    <p className="text-xs text-ink/90 leading-relaxed whitespace-pre-wrap">{n.content}</p>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {tab === 'custody' && (
        <div className="panel divide-y divide-edge">
          {data.custody_events.map((ev: any) => (
            <div key={ev.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                  <span className="text-neon uppercase">{ev.action}</span>
                  <span className="text-softgreen">{ev.evidence_uid}</span>
                  <span className="text-muted">by {ev.actor_name}</span>
                </div>
                <p className="text-ink/90">{ev.notes}</p>
                <div className="font-mono text-[10px] text-muted">event_hash: {ev.event_hash.slice(0, 32)}…</div>
              </div>
              <span className="font-mono text-[10px] text-muted shrink-0">{formatTimestamp(ev.created_at)}</span>
            </div>
          ))}
        </div>
      )}

      {tab === 'iocs' && (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left text-xs min-w-[680px]">
            <thead className="border-b border-edge bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-muted">
              <tr>
                <th className="py-2.5 px-4">Type</th>
                <th className="py-2.5 px-4">Indicator Value</th>
                <th className="py-2.5 px-4">Classification</th>
                <th className="py-2.5 px-4">Threat Level</th>
                <th className="py-2.5 px-4">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge">
              {data.iocs.length === 0 ? (
                <tr><td colSpan={5} className="p-6 text-center text-muted">No IOCs linked to this case.</td></tr>
              ) : (
                data.iocs.map((i: any, idx: number) => (
                  <tr key={idx} className="hover:bg-elevated/40">
                    <td className="py-2.5 px-4 font-mono text-[10px] uppercase text-softgreen">{i.ioc_type}</td>
                    <td className="py-2.5 px-4 font-mono text-ink break-all">{i.value}</td>
                    <td className="py-2.5 px-4 font-mono uppercase text-[10px] text-muted">{i.classification}</td>
                    <td className="py-2.5 px-4"><SeverityBadge level={i.threat_level} /></td>
                    <td className="py-2.5 px-4 text-muted text-[11px]">{i.source}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
