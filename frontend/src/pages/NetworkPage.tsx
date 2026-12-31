import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Network, Play } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, extractErrorMessage, formatBytes } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { EmptyState, LoadingBlock, PageHeader, SeverityBadge, StatCard, TerminalPanel } from '../components/UI';

export const NetworkPage: React.FC = () => {
  const { canWrite } = useAuth();
  const { notify } = useToast();
  const [data, setData] = useState<any>(null);
  const [selectedId, setSelectedId] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);

  const load = async (evId = selectedId) => {
    setLoading(true);
    try {
      const { data: res } = await api.get('/analysis/network/summary', {
        params: evId ? { evidence_id: evId } : undefined,
      });
      setData(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load(selectedId);
  }, [selectedId]);

  const runOnCapture = async (evId: number) => {
    setRunning(true);
    try {
      await api.post(`/analysis/evidence/${evId}/run`, { analyzer_type: 'network' });
      notify('Scapy packet capture analysis completed.', 'success');
      load(String(evId));
    } catch (err) {
      notify(extractErrorMessage(err, 'PCAP analysis failed.'), 'error');
    } finally {
      setRunning(false);
    }
  };

  if (loading) return <LoadingBlock label="Aggregating Scapy packet capture telemetry..." />;

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="SCAPY PACKET FORENSICS"
        title="Network Forensics"
        subtitle="Inspect PCAP/PCAPNG captures for protocol breakdown, top talkers, DNS queries, SYN scans, and high-risk egress connections."
        actions={
          <div className="flex items-center gap-2">
            <select
              className="input-field !w-auto text-xs font-mono py-1.5"
              value={selectedId}
              onChange={(e) => setSelectedId(e.target.value)}
            >
              <option value="">All Analyzed Captures</option>
              {(data?.captures || []).map((c: any) => (
                <option key={c.id} value={c.id}>
                  {c.evidence_uid} — {c.filename}
                </option>
              ))}
            </select>
            <Link to="/evidence/upload" className="btn-secondary">Upload PCAP</Link>
          </div>
        }
      />

      {!data || data.captures.length === 0 ? (
        <EmptyState
          icon={<Network className="w-5 h-5" />}
          title="No packet captures in vault"
          description="Upload a .pcap or .pcapng artifact to inspect protocols, DNS queries, and suspicious traffic indicators."
          action={canWrite ? <Link to="/evidence/upload" className="btn-primary">Upload PCAP</Link> : undefined}
        />
      ) : (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <StatCard label="Captures Analyzed" value={data.total_captures_analyzed} sublabel={`${data.captures.length} in vault`} accent="neon" />
            <StatCard label="Packets Decoded" value={data.total_packets} sublabel={formatBytes(data.total_bytes)} accent="green" />
            <StatCard label="Unique DNS Queries" value={data.dns_queries.length} sublabel={`${data.dns_queries.filter((d: any) => d.suspicious).length} flagged suspicious`} accent="warn" />
            <StatCard label="Traffic Findings" value={data.findings.length} sublabel="Ports, scans, DNS, cleartext" accent={data.findings.length > 0 ? 'danger' : 'green'} />
          </div>

          <div className="grid lg:grid-cols-12 gap-4">
            <div className="lg:col-span-6 panel p-4">
              <div className="text-xs font-mono uppercase tracking-wider text-softgreen mb-3">Protocol Distribution</div>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.protocols} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                    <CartesianGrid stroke="#263326" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="name" tick={{ fill: '#899589', fontSize: 10.5, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#263326' }} />
                    <YAxis allowDecimals={false} tick={{ fill: '#899589', fontSize: 10.5, fontFamily: 'JetBrains Mono' }} axisLine={{ stroke: '#263326' }} />
                    <Tooltip contentStyle={{ background: '#0D120E', border: '1px solid #263326', fontSize: '12px', fontFamily: 'JetBrains Mono', color: '#E6EEE6' }} />
                    <Bar dataKey="count" fill="#39FF14" radius={[2, 2, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="lg:col-span-6 flex flex-col gap-3">
              <TerminalPanel
                title="PCAP ENGINE OUTPUT"
                lines={data.execution_logs || []}
                active={running}
                maxHeight="240px"
              />
              {canWrite && data.captures.some((c: any) => !c.analyzed) && (
                <div className="panel p-3 flex items-center justify-between text-xs">
                  <span className="text-muted">Unanalyzed capture detected in vault.</span>
                  <button
                    disabled={running}
                    onClick={() => runOnCapture(data.captures.find((c: any) => !c.analyzed).id)}
                    className="btn-primary !py-1"
                  >
                    <Play className="w-3 h-3" /> Analyze Capture
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Traffic Findings */}
          {data.findings.length > 0 && (
            <div className="panel p-4 space-y-2.5">
              <div className="text-xs font-mono uppercase tracking-wider text-softgreen">Suspicious Traffic Indicators</div>
              <div className="grid md:grid-cols-2 gap-2.5">
                {data.findings.map((f: any, idx: number) => (
                  <div key={idx} className="p-3 bg-void border border-edge rounded-sm space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <SeverityBadge level={f.severity} />
                      <span className="font-mono text-[10px] text-neon">{f.evidence_uid}</span>
                    </div>
                    <div className="text-xs font-medium text-ink">{f.title}</div>
                    <div className="text-[11px] text-muted">{f.description}</div>
                    <div className="font-mono text-[10px] text-softgreen">{f.evidence_detail}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* DNS + Top Talkers */}
          <div className="grid lg:grid-cols-12 gap-4">
            <div className="lg:col-span-7 panel overflow-hidden">
              <div className="px-4 py-2.5 border-b border-edge text-xs font-mono uppercase tracking-wider text-softgreen">DNS Queries</div>
              <table className="w-full text-left text-xs">
                <thead className="bg-elevated/60 border-b border-edge text-[10px] font-mono text-muted uppercase">
                  <tr><th className="py-2 px-4">Queried Domain</th><th className="py-2 px-4 text-right">Hits</th><th className="py-2 px-4">Status</th></tr>
                </thead>
                <tbody className="divide-y divide-edge">
                  {data.dns_queries.map((dq: any) => (
                    <tr key={dq.domain} className="hover:bg-elevated/40">
                      <td className="py-2 px-4 font-mono text-ink break-all">{dq.domain}</td>
                      <td className="py-2 px-4 font-mono text-right text-muted">{dq.count}</td>
                      <td className="py-2 px-4">
                        <span className={`font-mono text-[10px] uppercase ${dq.suspicious ? 'text-danger' : 'text-softgreen'}`}>
                          {dq.suspicious ? 'SUSPICIOUS' : 'STANDARD'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="lg:col-span-5 panel overflow-hidden">
              <div className="px-4 py-2.5 border-b border-edge text-xs font-mono uppercase tracking-wider text-softgreen">Top Talkers</div>
              <div className="divide-y divide-edge">
                {data.top_talkers.map((t: any) => (
                  <div key={t.ip} className="px-4 py-2.5 flex items-center justify-between text-xs font-mono">
                    <span className="text-ink">{t.ip}</span>
                    <span className="text-softgreen">{t.packets} pkt</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Connections table */}
          <div className="panel overflow-x-auto">
            <div className="px-4 py-2.5 border-b border-edge text-xs font-mono uppercase tracking-wider text-softgreen">Observed Network Flows</div>
            <table className="w-full text-left text-xs min-w-[700px]">
              <thead className="bg-elevated/60 border-b border-edge text-[10px] font-mono text-muted uppercase">
                <tr>
                  <th className="py-2 px-4">Source IP</th>
                  <th className="py-2 px-4">Destination IP</th>
                  <th className="py-2 px-4">Port</th>
                  <th className="py-2 px-4">Protocol</th>
                  <th className="py-2 px-4 text-right">Packets</th>
                  <th className="py-2 px-4 text-right">Bytes</th>
                  <th className="py-2 px-4">Flag</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-edge font-mono">
                {data.connections.map((c: any, idx: number) => (
                  <tr key={idx} className="hover:bg-elevated/40">
                    <td className="py-2 px-4 text-ink">{c.src_ip}</td>
                    <td className="py-2 px-4 text-softgreen">{c.dst_ip}</td>
                    <td className="py-2 px-4 text-muted">{c.dst_port || '—'}</td>
                    <td className="py-2 px-4 text-ink">{c.protocol}</td>
                    <td className="py-2 px-4 text-right text-ink">{c.packets}</td>
                    <td className="py-2 px-4 text-right text-muted">{formatBytes(c.bytes)}</td>
                    <td className="py-2 px-4 text-[10px]">
                      {c.suspicious ? <span className="text-danger">HIGH-RISK</span> : <span className="text-muted">OK</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
