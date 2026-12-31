import React, { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Plus, Radar, Search, Shield, Upload } from 'lucide-react';
import { api, extractErrorMessage, TOKEN_KEY } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { CaseItem, IOCItem } from '../types';
import { EmptyState, LoadingBlock, PageHeader, SeverityBadge } from '../components/UI';

export const IOCsPage: React.FC = () => {
  const { canWrite } = useAuth();
  const { notify } = useToast();
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [iocs, setIocs] = useState<IOCItem[]>([]);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [correlations, setCorrelations] = useState<IOCItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [classFilter, setClassFilter] = useState('all');
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({
    value: '',
    ioc_type: 'ipv4',
    classification: 'suspicious',
    threat_level: 'high',
    description: '',
    case_id: '',
  });

  const load = async () => {
    setLoading(true);
    try {
      const [iocRes, corrRes, caseRes] = await Promise.all([
        api.get<IOCItem[]>('/iocs', {
          params: { search: search || undefined, ioc_type: typeFilter, classification: classFilter },
        }),
        api.get('/iocs/correlations'),
        api.get<CaseItem[]>('/cases'),
      ]);
      setIocs(iocRes.data);
      setCorrelations(corrRes.data.correlations || []);
      setCases(caseRes.data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const t = setTimeout(load, 180);
    return () => clearTimeout(t);
  }, [search, typeFilter, classFilter]);

  const addIOC = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/iocs', {
        ...form,
        case_id: form.case_id ? Number(form.case_id) : null,
      });
      notify('IOC recorded in local threat database.', 'success');
      setShowAdd(false);
      setForm({ value: '', ioc_type: 'ipv4', classification: 'suspicious', threat_level: 'high', description: '', case_id: '' });
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Failed to add IOC.'), 'error');
    }
  };

  const handleImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const fd = new FormData();
    fd.append('file', f);
    try {
      const { data } = await api.post('/iocs/import', fd);
      notify(data.message, 'success');
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Import failed.'), 'error');
    }
    e.target.value = '';
  };

  const exportList = async (fmt: 'csv' | 'json') => {
    const token = localStorage.getItem(TOKEN_KEY);
    const resp = await fetch(`/api/iocs/export?fmt=${fmt}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
    if (resp.ok) {
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `trace_iocs.${fmt}`;
      a.click();
      URL.revokeObjectURL(url);
      notify(`Exported IOCs as ${fmt.toUpperCase()}.`, 'success');
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="LOCAL THREAT INTELLIGENCE"
        title="IOC Intelligence"
        subtitle="Search, classify, correlate, and export IPv4/IPv6 addresses, domains, URLs, file hashes, emails, and suspicious filenames."
        actions={
          <>
            <button onClick={() => exportList('csv')} className="btn-secondary"><Download className="w-3.5 h-3.5" /> CSV</button>
            <button onClick={() => exportList('json')} className="btn-secondary"><Download className="w-3.5 h-3.5" /> JSON</button>
            {canWrite && (
              <>
                <button onClick={() => fileRef.current?.click()} className="btn-secondary"><Upload className="w-3.5 h-3.5" /> Import</button>
                <input ref={fileRef} type="file" accept=".csv,.json" className="hidden" onChange={handleImport} />
                <button onClick={() => setShowAdd((v) => !v)} className="btn-primary"><Plus className="w-3.5 h-3.5" /> Add IOC</button>
              </>
            )}
          </>
        }
      />

      {/* Privacy Guarantee */}
      <div className="panel px-4 py-2.5 flex items-center gap-2.5 text-[11px] font-mono text-muted border-forest/50">
        <Shield className="w-3.5 h-3.5 text-neon shrink-0" />
        <span>PRIVACY ENFORCED: Local-only threat intelligence mode. No uploaded evidence or IOCs leave this host without explicit consent.</span>
      </div>

      {/* Cross-case correlation alert */}
      {correlations.length > 0 && (
        <div className="panel p-4 border-warn/50 bg-warn/5 space-y-2.5">
          <div className="text-xs font-mono uppercase tracking-wider text-warn">
            Cross-Case Correlations Detected ({correlations.length})
          </div>
          <div className="grid md:grid-cols-2 gap-2.5">
            {correlations.map((ci) => (
              <div key={ci.id} className="p-3 bg-card border border-edge rounded-sm flex flex-col gap-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs text-ink font-semibold">{ci.value}</span>
                  <SeverityBadge level={ci.threat_level} />
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {ci.linked_cases.map((lc) => (
                    <Link key={lc.case_id} to={`/cases/${lc.case_id}`} className="font-mono text-[10px] px-1.5 py-0.5 bg-void border border-edge text-neon hover:border-neon rounded-sm">
                      {lc.case_number}
                    </Link>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {showAdd && (
        <form onSubmit={addIOC} className="panel p-4 grid sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end border-forest">
          <div className="lg:col-span-2">
            <label className="block text-[10px] font-mono text-muted mb-1">Indicator Value</label>
            <input className="input-field font-mono text-xs" placeholder="e.g. 203.0.113.55" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} required />
          </div>
          <div>
            <label className="block text-[10px] font-mono text-muted mb-1">Type</label>
            <select className="input-field text-xs" value={form.ioc_type} onChange={(e) => setForm({ ...form, ioc_type: e.target.value })}>
              <option value="ipv4">IPv4</option>
              <option value="ipv6">IPv6</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="sha256">SHA-256</option>
              <option value="md5">MD5</option>
              <option value="email">Email</option>
              <option value="filename">Filename</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] font-mono text-muted mb-1">Classification</label>
            <select className="input-field text-xs" value={form.classification} onChange={(e) => setForm({ ...form, classification: e.target.value })}>
              <option value="malicious">Malicious</option>
              <option value="suspicious">Suspicious</option>
              <option value="unknown">Unknown</option>
              <option value="benign">Benign</option>
            </select>
          </div>
          <div>
            <label className="block text-[10px] font-mono text-muted mb-1">Link Case</label>
            <select className="input-field text-xs font-mono" value={form.case_id} onChange={(e) => setForm({ ...form, case_id: e.target.value })}>
              <option value="">None</option>
              {cases.map((c) => <option key={c.id} value={c.id}>{c.case_number}</option>)}
            </select>
          </div>
          <button type="submit" className="btn-primary py-2">Save IOC</button>
        </form>
      )}

      <div className="panel p-3.5 grid sm:grid-cols-3 gap-3">
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-muted absolute left-3 top-1/2 -translate-y-1/2" />
          <input className="input-field pl-8 font-mono text-xs" placeholder="Search IP, domain, hash, URL..." value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <select className="input-field text-xs" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
          <option value="all">All IOC Types</option>
          <option value="ipv4">IPv4</option>
          <option value="ipv6">IPv6</option>
          <option value="domain">Domain</option>
          <option value="url">URL</option>
          <option value="sha256">SHA-256</option>
          <option value="md5">MD5</option>
          <option value="email">Email</option>
          <option value="filename">Filename</option>
        </select>
        <select className="input-field text-xs" value={classFilter} onChange={(e) => setClassFilter(e.target.value)}>
          <option value="all">All Classifications</option>
          <option value="malicious">Malicious</option>
          <option value="suspicious">Suspicious</option>
          <option value="unknown">Unknown</option>
          <option value="benign">Benign</option>
        </select>
      </div>

      {loading ? (
        <LoadingBlock label="Querying local IOC database..." />
      ) : iocs.length === 0 ? (
        <EmptyState icon={<Radar className="w-5 h-5" />} title="No indicators found" description="Run forensic analyses to auto-extract IOCs or add them manually." />
      ) : (
        <div className="panel overflow-x-auto">
          <table className="w-full text-left text-xs min-w-[860px]">
            <thead className="border-b border-edge bg-elevated/60 text-[10px] font-mono uppercase tracking-wider text-muted">
              <tr>
                <th className="py-2.5 px-4">Type</th>
                <th className="py-2.5 px-4">Indicator Value</th>
                <th className="py-2.5 px-4">Class.</th>
                <th className="py-2.5 px-4">Level</th>
                <th className="py-2.5 px-4">Linked Cases</th>
                <th className="py-2.5 px-4">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge">
              {iocs.map((i) => (
                <tr key={i.id} className="hover:bg-elevated/40">
                  <td className="py-2.5 px-4 font-mono text-[10px] uppercase text-softgreen whitespace-nowrap">{i.ioc_type}</td>
                  <td className="py-2.5 px-4 font-mono text-ink max-w-sm break-all">{i.value}</td>
                  <td className="py-2.5 px-4">
                    <span className={`font-mono text-[10px] uppercase ${i.classification === 'malicious' ? 'text-danger' : i.classification === 'suspicious' ? 'text-warn' : i.classification === 'benign' ? 'text-softgreen' : 'text-muted'}`}>
                      {i.classification}
                    </span>
                  </td>
                  <td className="py-2.5 px-4"><SeverityBadge level={i.threat_level} /></td>
                  <td className="py-2.5 px-4">
                    <div className="flex flex-wrap gap-1">
                      {i.linked_cases.map((lc) => (
                        <Link key={lc.case_id} to={`/cases/${lc.case_id}`} className="font-mono text-[10px] px-1.5 py-0.5 bg-void border border-edge text-neon hover:border-neon rounded-sm">
                          {lc.case_number}
                        </Link>
                      ))}
                    </div>
                  </td>
                  <td className="py-2.5 px-4 text-[11px] text-muted">{i.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
