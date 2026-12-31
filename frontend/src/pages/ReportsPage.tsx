import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Download, FileBarChart2, FileText } from 'lucide-react';
import { api, extractErrorMessage, formatBytes, formatTimestamp, TOKEN_KEY } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { CaseItem, ReportItem } from '../types';
import { EmptyState, HashCopy, LoadingBlock, PageHeader } from '../components/UI';

const ALL_SECTIONS = [
  { key: 'executive_summary', label: 'Scope & Methodology' },
  { key: 'evidence_inventory', label: 'Evidence Inventory & Hashes' },
  { key: 'technical_findings', label: 'Technical Findings' },
  { key: 'iocs', label: 'Indicators of Compromise' },
  { key: 'chain_of_custody', label: 'Chain of Custody Ledger' },
  { key: 'ai_summary', label: 'AI / Automated Summary (Labelled)' },
  { key: 'observations', label: 'Analyst Notes' },
  { key: 'limitations', label: 'Limitations & Disclaimer' },
];

export const ReportsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { canWrite } = useAuth();
  const { notify } = useToast();
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [caseId, setCaseId] = useState(searchParams.get('case_id') || '');
  const [format, setFormat] = useState<'pdf' | 'csv'>('pdf');
  const [title, setTitle] = useState('');
  const [sections, setSections] = useState<string[]>(ALL_SECTIONS.map((s) => s.key));
  const [generating, setGenerating] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [rptRes, csRes] = await Promise.all([
        api.get<ReportItem[]>('/reports'),
        api.get<CaseItem[]>('/cases'),
      ]);
      setReports(rptRes.data);
      setCases(csRes.data);
      if (!caseId && csRes.data.length > 0) setCaseId(String(csRes.data[0].id));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const toggleSection = (key: string) => {
    setSections((prev) => (prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]));
  };

  const generate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!caseId) return;
    setGenerating(true);
    try {
      const { data } = await api.post<ReportItem>('/reports/generate', {
        case_id: Number(caseId),
        format,
        title: title.trim() || undefined,
        sections,
        include_ai_summary: sections.includes('ai_summary'),
      });
      setReports((prev) => [data, ...prev]);
      setTitle('');
      notify(`Generated ${data.format.toUpperCase()} report ${data.report_uid}.`, 'success');
    } catch (err) {
      notify(extractErrorMessage(err, 'Report generation failed.'), 'error');
    } finally {
      setGenerating(false);
    }
  };

  const downloadReport = async (rpt: ReportItem) => {
    const token = localStorage.getItem(TOKEN_KEY);
    const resp = await fetch(`/api/reports/${rpt.id}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (resp.ok) {
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${rpt.report_uid}.${rpt.format}`;
      a.click();
      URL.revokeObjectURL(url);
    } else {
      notify('Failed to download report.', 'error');
    }
  };

  if (loading) return <LoadingBlock label="Loading forensic reports..." />;

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="TECHNICAL DOCUMENTATION"
        title="Investigation Reports"
        subtitle="Generate structured PDF and CSV forensic reports with SHA-256 checksums, evidence inventories, custody history, findings, and limitations."
      />

      {canWrite && (
        <form onSubmit={generate} className="panel p-5 space-y-4">
          <div className="text-xs font-mono uppercase tracking-wider text-softgreen">Generate New Report</div>
          <div className="grid md:grid-cols-12 gap-3">
            <div className="md:col-span-5">
              <label className="block text-[10px] font-mono text-muted mb-1">Investigation Case</label>
              <select className="input-field text-xs font-mono" value={caseId} onChange={(e) => setCaseId(e.target.value)} required>
                {cases.map((c) => <option key={c.id} value={c.id}>{c.case_number} — {c.title}</option>)}
              </select>
            </div>
            <div className="md:col-span-5">
              <label className="block text-[10px] font-mono text-muted mb-1">Report Title (optional)</label>
              <input className="input-field text-xs" placeholder="Leave blank for standard case title" value={title} onChange={(e) => setTitle(e.target.value)} />
            </div>
            <div className="md:col-span-2">
              <label className="block text-[10px] font-mono text-muted mb-1">Format</label>
              <select className="input-field text-xs font-mono" value={format} onChange={(e) => setFormat(e.target.value as 'pdf' | 'csv')}>
                <option value="pdf">PDF</option>
                <option value="csv">CSV</option>
              </select>
            </div>
          </div>

          {format === 'pdf' && (
            <div>
              <div className="text-[10px] font-mono text-muted mb-2 uppercase">Included Sections</div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {ALL_SECTIONS.map((s) => {
                  const active = sections.includes(s.key);
                  return (
                    <button
                      type="button"
                      key={s.key}
                      onClick={() => toggleSection(s.key)}
                      className={`px-2.5 py-1.5 text-[11px] rounded-sm border text-left transition-colors ${
                        active ? 'bg-forest/20 border-forest text-softgreen' : 'bg-void border-edge text-muted'
                      }`}
                    >
                      {active ? '[x] ' : '[ ] '}{s.label}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <div className="flex justify-end">
            <button type="submit" disabled={generating} className="btn-primary">
              <FileBarChart2 className="w-3.5 h-3.5" />
              {generating ? 'Generating...' : `Generate ${format.toUpperCase()} Report`}
            </button>
          </div>
        </form>
      )}

      {reports.length === 0 ? (
        <EmptyState icon={<FileText className="w-5 h-5" />} title="No generated reports" description="Select a case above to export a PDF or CSV forensic report." />
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left text-xs min-w-[820px]">
            <thead className="border-b border-edge bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-muted">
              <tr>
                <th className="py-2.5 px-4">Report UID</th>
                <th className="py-2.5 px-4">Title &amp; Case</th>
                <th className="py-2.5 px-4">Format</th>
                <th className="py-2.5 px-4">SHA-256 Digest</th>
                <th className="py-2.5 px-4">Size</th>
                <th className="py-2.5 px-4">Prepared By</th>
                <th className="py-2.5 px-4 text-right">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge">
              {reports.map((r) => (
                <tr key={r.id} className="hover:bg-elevated/40">
                  <td className="py-3 px-4 font-mono text-neon">{r.report_uid}</td>
                  <td className="py-3 px-4">
                    <div className="font-medium text-ink">{r.title}</div>
                    <div className="text-[10px] font-mono text-muted">{r.case_number} · {formatTimestamp(r.created_at)}</div>
                  </td>
                  <td className="py-3 px-4 font-mono uppercase text-softgreen">{r.format}</td>
                  <td className="py-3 px-4"><HashCopy hash={r.sha256_hash} truncate={16} /></td>
                  <td className="py-3 px-4 font-mono text-muted">{formatBytes(r.file_size)}</td>
                  <td className="py-3 px-4 text-muted">{r.generated_by?.full_name}</td>
                  <td className="py-3 px-4 text-right">
                    <button onClick={() => downloadReport(r)} className="btn-secondary !py-1 !px-2.5 text-[11px]">
                      <Download className="w-3 h-3 text-neon" /> Download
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
