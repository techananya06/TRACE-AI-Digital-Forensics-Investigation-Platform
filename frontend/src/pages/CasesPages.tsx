import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Archive, FolderKanban, Plus, Search } from 'lucide-react';
import { api, extractErrorMessage, formatTimestamp } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { CaseItem, User } from '../types';
import { Avatar, EmptyState, LoadingBlock, PageHeader, SeverityBadge, StatusBadge } from '../components/UI';

const CATEGORIES = [
  'Malware Investigation',
  'Network Intrusion',
  'Data Breach',
  'Phishing Investigation',
  'Insider Threat',
  'Disk Forensics',
  'Mobile Forensics',
  'Email Forensics',
  'Ransomware Investigation',
  'General Cybercrime Investigation',
];

export const CasesListPage: React.FC = () => {
  const { canWrite } = useAuth();
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [priorityFilter, setPriorityFilter] = useState('all');

  const fetchCases = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<CaseItem[]>('/cases', {
        params: {
          search: search || undefined,
          status: statusFilter,
          category: categoryFilter,
          priority: priorityFilter,
        },
      });
      setCases(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const t = setTimeout(fetchCases, 180);
    return () => clearTimeout(t);
  }, [search, statusFilter, categoryFilter, priorityFilter]);

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="CASE MANAGEMENT"
        title="Investigation Cases"
        subtitle="Manage open, active, under-review, and archived forensic investigations with ownership and evidence tracking."
        actions={
          canWrite && (
            <Link to="/cases/new" className="btn-primary">
              <Plus className="w-3.5 h-3.5" /> Create Investigation
            </Link>
          )
        }
      />

      {/* Filters */}
      <div className="panel p-3.5 grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-muted absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            className="input-field pl-8 font-mono text-xs"
            placeholder="Search case ID, title, category..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select className="input-field text-xs" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
          <option value="all">All Statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In Progress</option>
          <option value="under_review">Under Review</option>
          <option value="closed">Closed</option>
          <option value="archived">Archived</option>
        </select>
        <select className="input-field text-xs" value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)}>
          <option value="all">All Categories</option>
          {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
        <select className="input-field text-xs" value={priorityFilter} onChange={(e) => setPriorityFilter(e.target.value)}>
          <option value="all">All Priorities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      {loading ? (
        <LoadingBlock label="Fetching investigation cases..." />
      ) : cases.length === 0 ? (
        <EmptyState
          icon={<FolderKanban className="w-5 h-5" />}
          title="No matching investigations"
          description="Adjust your search filters or initialize a new forensic investigation case."
          action={canWrite ? <Link to="/cases/new" className="btn-primary">Create Investigation</Link> : undefined}
        />
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left border-collapse min-w-[820px]">
            <thead>
              <tr className="border-b border-edge bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-muted">
                <th className="py-2.5 px-4">Case ID</th>
                <th className="py-2.5 px-4">Title &amp; Category</th>
                <th className="py-2.5 px-4">Owner</th>
                <th className="py-2.5 px-4">Severity</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4 text-right">Evidence</th>
                <th className="py-2.5 px-4 text-right">Findings</th>
                <th className="py-2.5 px-4">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge text-xs">
              {cases.map((c) => (
                <tr key={c.id} className="hover:bg-elevated/40 transition-colors">
                  <td className="py-3 px-4 font-mono text-neon whitespace-nowrap">
                    <Link to={`/cases/${c.id}`} className="hover:underline">{c.case_number}</Link>
                  </td>
                  <td className="py-3 px-4 max-w-sm">
                    <Link to={`/cases/${c.id}`} className="font-medium text-ink hover:text-softgreen block truncate">
                      {c.title}
                    </Link>
                    <span className="text-[11px] text-muted">{c.category}</span>
                  </td>
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2">
                      <Avatar src={c.owner?.avatar_url} name={c.owner?.full_name || '-'} size="xs" />
                      <span className="text-ink whitespace-nowrap">{c.owner?.full_name}</span>
                    </div>
                  </td>
                  <td className="py-3 px-4"><SeverityBadge level={c.severity} /></td>
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-1.5">
                      <StatusBadge status={c.status} />
                      {c.status === 'archived' && <Archive className="w-3 h-3 text-muted" />}
                    </div>
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-softgreen">{c.evidence_count}</td>
                  <td className="py-3 px-4 text-right font-mono text-ink">{c.findings_count}</td>
                  <td className="py-3 px-4 font-mono text-[10px] text-muted whitespace-nowrap">
                    {formatTimestamp(c.updated_at).slice(0, 16)}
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

export const CreateCasePage: React.FC = () => {
  const navigate = useNavigate();
  const { notify } = useToast();
  const [team, setTeam] = useState<User[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [form, setForm] = useState({
    title: '',
    description: '',
    objective: '',
    category: 'Network Intrusion',
    priority: 'high',
    severity: 'high',
    tagsText: '',
    member_ids: [] as number[],
  });

  useEffect(() => {
    api.get<User[]>('/team').then((res) => setTeam(res.data)).catch(() => {});
  }, []);

  const toggleMember = (id: number) => {
    setForm((prev) => ({
      ...prev,
      member_ids: prev.member_ids.includes(id)
        ? prev.member_ids.filter((m) => m !== id)
        : [...prev.member_ids, id],
    }));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const { data } = await api.post<CaseItem>('/cases', {
        title: form.title,
        description: form.description,
        objective: form.objective,
        category: form.category,
        priority: form.priority,
        severity: form.severity,
        tags: form.tagsText.split(',').map((t) => t.trim()).filter(Boolean),
        member_ids: form.member_ids,
      });
      notify(`Investigation ${data.case_number} created.`, 'success');
      navigate(`/cases/${data.id}`);
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to create case.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-5">
      <PageHeader
        kicker="NEW INVESTIGATION"
        title="Initialize Forensic Case"
        subtitle="A unique TRC case identifier will be assigned automatically upon creation."
        actions={<Link to="/cases" className="btn-secondary">Cancel</Link>}
      />

      <form onSubmit={handleSubmit} className="panel p-5 space-y-4">
        {error && <div className="p-2.5 text-xs bg-danger/10 border border-danger/40 text-danger rounded-sm font-mono">{error}</div>}
        <div>
          <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Case Title</label>
          <input
            className="input-field"
            placeholder="e.g. Unauthorized RDP Access on Accounting Server"
            value={form.title}
            onChange={(e) => setForm({ ...form, title: e.target.value })}
            required
          />
        </div>
        <div className="grid sm:grid-cols-3 gap-3">
          <div>
            <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Category</label>
            <select className="input-field text-xs" value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })}>
              {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </div>
          <div>
            <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Priority</label>
            <select className="input-field text-xs" value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })}>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Severity</label>
            <select className="input-field text-xs" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
        </div>
        <div>
          <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Incident Summary &amp; Description</label>
          <textarea
            rows={4}
            className="input-field"
            placeholder="Describe initial alert context, affected hosts/accounts, and known timeline..."
            value={form.description}
            onChange={(e) => setForm({ ...form, description: e.target.value })}
          />
        </div>
        <div>
          <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Investigation Objective</label>
          <textarea
            rows={2}
            className="input-field"
            placeholder="Define scope, key questions to answer, and preservation goals..."
            value={form.objective}
            onChange={(e) => setForm({ ...form, objective: e.target.value })}
          />
        </div>
        <div>
          <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Tags (comma-separated)</label>
          <input
            className="input-field font-mono text-xs"
            placeholder="rdp, lateral-movement, finance, edr"
            value={form.tagsText}
            onChange={(e) => setForm({ ...form, tagsText: e.target.value })}
          />
        </div>
        <div>
          <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-2">Assign Team Investigators</label>
          <div className="grid sm:grid-cols-2 gap-2">
            {team.map((u) => {
              const selected = form.member_ids.includes(u.id);
              return (
                <button
                  key={u.id}
                  type="button"
                  onClick={() => toggleMember(u.id)}
                  className={`p-2.5 rounded-sm border text-left flex items-center gap-2.5 transition-colors ${
                    selected ? 'bg-forest/20 border-neon/60' : 'bg-void border-edge hover:border-forest'
                  }`}
                >
                  <Avatar src={u.avatar_url} name={u.full_name} size="xs" />
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-medium text-ink truncate">{u.full_name}</div>
                    <div className="text-[10px] font-mono text-muted truncate">{u.role.replace('_', ' ')}</div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
        <div className="pt-2 flex justify-end gap-2">
          <Link to="/cases" className="btn-secondary">Cancel</Link>
          <button type="submit" disabled={submitting} className="btn-primary">
            {submitting ? 'Creating...' : 'Initialize Case'}
          </button>
        </div>
      </form>
    </div>
  );
};
