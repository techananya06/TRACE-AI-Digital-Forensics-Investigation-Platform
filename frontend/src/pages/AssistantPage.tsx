import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Bot, Send, ShieldCheck, Sparkles, Terminal } from 'lucide-react';
import { api, extractErrorMessage } from '../api/client';
import { useToast } from '../context/ToastContext';
import type { CaseItem } from '../types';
import { LoadingBlock, PageHeader } from '../components/UI';

interface ChatMessage {
  id: number;
  role: 'user' | 'assistant';
  content: string;
  mode?: string;
  model?: string;
  disclaimer?: string;
  citations?: { evidence_uid: string; filename: string; sha256_prefix: string; integrity_status: string }[];
}

const QUICK_TASKS = [
  { task: 'summarize', label: 'Summarize Case' },
  { task: 'explain', label: 'Explain Findings' },
  { task: 'next_steps', label: 'Suggest Next Steps' },
  { task: 'correlate', label: 'Correlate Evidence' },
  { task: 'draft_report', label: 'Draft Report Section' },
];

export const AssistantPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const { notify } = useToast();
  const [status, setStatus] = useState<any>(null);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [caseId, setCaseId] = useState(searchParams.get('case_id') || '');
  const [prompt, setPrompt] = useState('');
  const [thinking, setThinking] = useState(false);
  const [loading, setLoading] = useState(true);
  const [messages, setMessages] = useState<ChatMessage[]>([]);

  useEffect(() => {
    Promise.all([api.get('/ai/status'), api.get<CaseItem[]>('/cases')])
      .then(([stRes, csRes]) => {
        setStatus(stRes.data);
        setCases(csRes.data);
        if (!caseId && csRes.data.length > 0) setCaseId(String(csRes.data[0].id));
      })
      .finally(() => setLoading(false));
  }, []);

  const runQuery = async (task: string, text: string) => {
    if (!caseId) return;
    setMessages((prev) => [...prev, { id: Date.now(), role: 'user', content: text || `[TASK] ${task.replace('_', ' ').toUpperCase()}` }]);
    setThinking(true);
    setPrompt('');
    try {
      const { data } = await api.post('/ai/query', {
        case_id: Number(caseId),
        task,
        prompt: text,
      });
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: 'assistant',
          content: data.answer,
          mode: data.mode,
          model: data.model,
          disclaimer: data.disclaimer,
          citations: data.citations || [],
        },
      ]);
    } catch (err) {
      notify(extractErrorMessage(err, 'Assistant request failed.'), 'error');
    } finally {
      setThinking(false);
    }
  };

  if (loading) return <LoadingBlock label="Checking local Ollama availability..." />;

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="EXPLAINABLE & EVIDENCE-GROUNDED"
        title="AI Investigation Assistant"
        subtitle="Uses a local Ollama model when available, or TRACE's deterministic rule-based forensic engine when offline. Never fabricates evidence."
      />

      {/* Engine Status Strip */}
      <div className="panel p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 text-xs font-mono">
          <Terminal className="w-4 h-4 text-neon shrink-0" />
          <span className="text-softgreen">ENGINE:</span>
          {status?.available ? (
            <span className="text-neon">LOCAL OLLAMA CONNECTED ({status.configured_model})</span>
          ) : (
            <span className="text-warn">DETERMINISTIC RULE-BASED FALLBACK (Ollama offline)</span>
          )}
        </div>
        <select className="input-field !w-auto text-xs font-mono py-1.5" value={caseId} onChange={(e) => setCaseId(e.target.value)}>
          {cases.map((c) => (
            <option key={c.id} value={c.id}>{c.case_number} — {c.title}</option>
          ))}
        </select>
      </div>

      {/* Quick Prompts */}
      <div className="flex flex-wrap gap-2">
        {QUICK_TASKS.map((qt) => (
          <button
            key={qt.task}
            disabled={thinking || !caseId}
            onClick={() => runQuery(qt.task, qt.label)}
            className="btn-secondary text-[11px] font-mono"
          >
            <Sparkles className="w-3 h-3 text-neon" /> {qt.label}
          </button>
        ))}
      </div>

      {/* Chat Workspace */}
      <div className="panel flex flex-col min-h-[420px]">
        <div className="flex-1 p-4 space-y-4 overflow-y-auto max-h-[520px]">
          {messages.length === 0 ? (
            <div className="h-64 flex flex-col items-center justify-center text-center gap-2 text-muted">
              <Bot className="w-7 h-7 text-forest" />
              <div className="text-sm font-medium text-ink">Ready to assist with grounded forensic reasoning</div>
              <p className="text-xs max-w-md">
                Every response is anchored strictly to stored database records, evidence IDs, and SHA-256 hashes. Hypotheses are labelled as unverified.
              </p>
            </div>
          ) : (
            messages.map((m) => (
              <div
                key={m.id}
                className={`p-4 rounded-sm border text-xs leading-relaxed ${
                  m.role === 'user'
                    ? 'bg-elevated border-forest/60 ml-auto max-w-2xl'
                    : 'bg-void border-edge max-w-4xl'
                }`}
              >
                <div className="flex items-center gap-2 mb-1.5 font-mono text-[10px] text-muted">
                  {m.role === 'user' ? (
                    <span className="text-softgreen">INVESTIGATOR QUERY</span>
                  ) : (
                    <>
                      <span className="text-neon">{m.model || 'TRACE ASSISTANT'}</span>
                      <span>·</span>
                      <span className="inline-flex items-center gap-1 text-softgreen">
                        <ShieldCheck className="w-3 h-3" /> GROUNDED
                      </span>
                    </>
                  )}
                </div>
                <pre className="whitespace-pre-wrap font-sans text-xs text-ink leading-relaxed">{m.content}</pre>
                {m.citations && m.citations.length > 0 && (
                  <div className="mt-3 pt-2 border-t border-edge flex flex-wrap gap-1.5">
                    <span className="text-[9.5px] font-mono text-muted mr-1">SOURCES:</span>
                    {m.citations.map((ct) => (
                      <span key={ct.evidence_uid} className="px-1.5 py-0.5 text-[10px] font-mono bg-elevated border border-edge rounded-sm text-softgreen">
                        {ct.evidence_uid} ({ct.sha256_prefix}…)
                      </span>
                    ))}
                  </div>
                )}
                {m.disclaimer && (
                  <div className="mt-2 text-[10px] font-mono text-muted italic">{m.disclaimer}</div>
                )}
              </div>
            ))
          )}
          {thinking && (
            <div className="text-xs font-mono text-neon">
              &gt; Inspecting case evidence &amp; synthesizing findings<span className="terminal-cursor" />
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!prompt.trim()) return;
            runQuery('ask', prompt.trim());
          }}
          className="p-3 border-t border-edge flex gap-2 bg-sidebar"
        >
          <input
            className="input-field font-mono text-xs flex-1"
            placeholder="Ask about findings, suspicious IPs, integrity status, or evidence correlations..."
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            disabled={thinking}
          />
          <button type="submit" disabled={thinking || !prompt.trim()} className="btn-primary">
            <Send className="w-3.5 h-3.5" /> Query
          </button>
        </form>
      </div>
    </div>
  );
};
