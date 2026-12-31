import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, FileSearch, Play, XCircle } from 'lucide-react';
import { api, extractErrorMessage, formatTimestamp } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { AnalysisResult, EvidenceItem } from '../types';
import { LoadingBlock, PageHeader, SeverityBadge, TerminalPanel } from '../components/UI';

export const AnalysisPage: React.FC = () => {
  const { canWrite } = useAuth();
  const { notify } = useToast();
  const [tools, setTools] = useState<any[]>([]);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [results, setResults] = useState<AnalysisResult[]>([]);
  const [selectedEvId, setSelectedEvId] = useState('');
  const [analyzerType, setAnalyzerType] = useState('auto');
  const [running, setRunning] = useState(false);
  const [activeResult, setActiveResult] = useState<AnalysisResult | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [toolsRes, evRes, resRes] = await Promise.all([
        api.get('/analysis/tools'),
        api.get<EvidenceItem[]>('/evidence'),
        api.get<AnalysisResult[]>('/analysis/results'),
      ]);
      setTools(toolsRes.data.tools || []);
      setEvidence(evRes.data);
      setResults(resRes.data);
      if (!selectedEvId && evRes.data.length > 0) setSelectedEvId(String(evRes.data[0].id));
      if (!activeResult && resRes.data.length > 0) setActiveResult(resRes.data[0]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const runAnalysis = async () => {
    if (!selectedEvId) return;
    setRunning(true);
    try {
      const { data } = await api.post<AnalysisResult>(`/analysis/evidence/${selectedEvId}/run`, {
        analyzer_type: analyzerType,
      });
      setActiveResult(data);
      setResults((prev) => [data, ...prev]);
      notify(`Completed ${data.analyzer_type} analysis (${data.findings.length} finding(s)).`, 'success');
    } catch (err) {
      notify(extractErrorMessage(err, 'Analysis failed.'), 'error');
    } finally {
      setRunning(false);
    }
  };

  if (loading) return <LoadingBlock label="Probing forensic engine modules..." />;

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="STATIC & ARTIFACT EXAMINATION"
        title="Forensic Analysis Workspace"
        subtitle="Execute read-only file, image EXIF, document, log, PCAP, or Volatility/Sleuth Kit integration checks without executing evidence."
      />

      {/* Engine Tool Availability Matrix */}
      <div className="panel p-4">
        <div className="text-[10px] font-mono uppercase tracking-wider text-softgreen mb-2.5">
          Host Forensic Engine Availability
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2">
          {tools.map((t) => (
            <div key={t.name} className="p-2 bg-void border border-edge rounded-sm flex items-start gap-2 text-[10.5px]">
              {t.available ? (
                <CheckCircle2 className="w-3.5 h-3.5 text-neon shrink-0 mt-0.5" />
              ) : (
                <XCircle className="w-3.5 h-3.5 text-muted shrink-0 mt-0.5" />
              )}
              <div className="min-w-0">
                <div className={`font-medium truncate ${t.available ? 'text-ink' : 'text-muted'}`}>{t.name}</div>
                <div className="font-mono text-[9.5px] text-muted truncate">{t.category}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Execute Analyzer Bar */}
      {canWrite && (
        <div className="panel p-4 grid md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-6">
            <label className="block text-[10px] font-mono uppercase text-muted mb-1">Target Evidence Artifact</label>
            <select className="input-field text-xs font-mono" value={selectedEvId} onChange={(e) => setSelectedEvId(e.target.value)}>
              {evidence.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.evidence_uid} — {e.original_filename} ({e.case_number})
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-4">
            <label className="block text-[10px] font-mono uppercase text-muted mb-1">Analysis Module</label>
            <select className="input-field text-xs font-mono" value={analyzerType} onChange={(e) => setAnalyzerType(e.target.value)}>
              <option value="auto">Auto-Detect by Artifact Type</option>
              <option value="file">File Forensics (Magic/Entropy/Strings)</option>
              <option value="image">Image Forensics (EXIF Metadata)</option>
              <option value="document">Document Forensics (PDF/DOCX/EML)</option>
              <option value="log">Log Forensics (Auth/Commands/Timeline)</option>
              <option value="network">Network Forensics (PCAP/DNS/Flows)</option>
              <option value="memory_disk">Memory / Disk (Volatility 3 / TSK)</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <button onClick={runAnalysis} disabled={running || !selectedEvId} className="btn-primary w-full py-2">
              <Play className="w-3.5 h-3.5" /> {running ? 'Running...' : 'Analyze'}
            </button>
          </div>
        </div>
      )}

      {/* Results History + Inspector */}
      <div className="grid lg:grid-cols-12 gap-4">
        <div className="lg:col-span-4 panel overflow-hidden">
          <div className="px-4 py-2.5 border-b border-edge text-[10px] font-mono uppercase tracking-wider text-softgreen">
            Recent Analysis Runs [{results.length}]
          </div>
          <div className="divide-y divide-edge max-h-[540px] overflow-y-auto">
            {results.map((r) => (
              <button
                key={r.id}
                onClick={() => setActiveResult(r)}
                className={`w-full text-left p-3.5 transition-colors space-y-1 ${
                  activeResult?.id === r.id ? 'bg-elevated border-l-2 border-l-neon' : 'hover:bg-elevated/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-neon">{r.evidence_uid}</span>
                  <SeverityBadge level={r.risk_level} />
                </div>
                <div className="text-xs font-medium text-ink truncate">{r.evidence_filename}</div>
                <div className="text-[10px] font-mono text-muted">
                  {r.analyzer_type.toUpperCase()} · {r.findings.length} finding(s) · {r.duration_ms}ms
                </div>
              </button>
            ))}
          </div>
        </div>

        <div className="lg:col-span-8 space-y-4">
          {!activeResult ? (
            <div className="panel p-10 text-center text-muted text-xs">
              <FileSearch className="w-6 h-6 text-forest mx-auto mb-2" />
              Select an analysis run or execute a new forensic scan.
            </div>
          ) : (
            <>
              <TerminalPanel
                title={`EXECUTION LOG :: ${activeResult.evidence_uid} (${activeResult.analyzer_type.toUpperCase()})`}
                lines={activeResult.execution_logs || []}
                active={running}
                maxHeight="240px"
              />
              <div className="panel p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-neon">{activeResult.evidence_uid}</span>
                      <SeverityBadge level={activeResult.risk_level} />
                      <span className="text-[10px] font-mono text-muted">{activeResult.external_tool_used}</span>
                    </div>
                    <h2 className="text-sm font-semibold text-ink mt-0.5">{activeResult.evidence_filename}</h2>
                  </div>
                  <Link to={`/evidence/${activeResult.evidence_id}`} className="btn-secondary !py-1 text-[11px]">
                    Open Artifact
                  </Link>
                </div>
                <p className="text-xs text-muted leading-relaxed">{activeResult.summary}</p>
                <div className="text-[10px] font-mono text-muted">
                  Executed by {activeResult.analyzed_by?.full_name} · {formatTimestamp(activeResult.created_at)}
                </div>

                <div className="space-y-2 pt-2 border-t border-edge">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-softgreen">
                    Flagged Indicators ({activeResult.findings.length})
                  </div>
                  {activeResult.findings.length === 0 ? (
                    <div className="text-xs text-muted">No indicators triggered.</div>
                  ) : (
                    activeResult.findings.map((f, idx) => (
                      <div key={idx} className="p-3 bg-void border border-edge rounded-sm space-y-1">
                        <div className="flex items-center gap-2">
                          <SeverityBadge level={f.severity} />
                          <span className="text-xs font-medium text-ink">{f.title}</span>
                          <span className="text-[10px] font-mono text-muted">[{f.category}]</span>
                        </div>
                        <p className="text-[11px] text-muted">{f.description}</p>
                        {f.evidence_detail && (
                          <div className="font-mono text-[10.5px] text-softgreen break-all">{f.evidence_detail}</div>
                        )}
                      </div>
                    ))
                  )}
                </div>

                {activeResult.metadata_json?.extracted_strings_sample && (
                  <details className="pt-2 border-t border-edge">
                    <summary className="text-[11px] font-mono text-softgreen cursor-pointer">
                      Embedded ASCII Strings Sample ({activeResult.metadata_json.extracted_strings_count} total)
                    </summary>
                    <pre className="mt-2 p-3 bg-void border border-edge rounded-sm text-[10.5px] font-mono text-softgreen/80 max-h-56 overflow-auto">
                      {activeResult.metadata_json.extracted_strings_sample.join('\n')}
                    </pre>
                  </details>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
