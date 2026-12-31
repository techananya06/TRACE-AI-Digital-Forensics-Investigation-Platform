import React from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  FileBarChart2,
  FileSearch,
  HardDrive,
  Link2,
  Lock,
  Network,
  Radar,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { TraceLogo } from '../components/UI';

const FEATURES = [
  {
    icon: HardDrive,
    title: 'Evidence Vault & Hashing',
    desc: 'Streaming SHA-256 and MD5 hashing, duplicate detection, extension verification, and strict read-only preservation for large files.',
  },
  {
    icon: Link2,
    title: 'Tamper-Evident Chain of Custody',
    desc: 'Append-only ledger linking every acquisition, access, transfer, verification, and download with SHA-256 chained event digests.',
  },
  {
    icon: FileSearch,
    title: 'Static, Image, Doc & Log Analysis',
    desc: 'Open-source Python engines for magic bytes, Shannon entropy, EXIF metadata, PDF/DOCX inspection, and brute-force log timelines.',
  },
  {
    icon: Network,
    title: 'Network Capture Forensics',
    desc: 'Scapy-powered PCAP/PCAPNG analysis surfacing protocol mixes, top talkers, DNS queries, SYN scans, and high-risk ports.',
  },
  {
    icon: Radar,
    title: 'IOC Intelligence & Correlation',
    desc: 'Automatic indicator extraction across IPv4/IPv6, domains, URLs, hashes, and emails with cross-case matching and CSV/JSON export.',
  },
  {
    icon: FileBarChart2,
    title: 'Forensic Reports & Local AI',
    desc: 'Export technical PDF and CSV reports with optional Ollama local AI summaries or a grounded deterministic rule-based engine.',
  },
];

const WORKFLOW = [
  { step: '01', title: 'Initialize Case', desc: 'Assign a unique TRC case ID, category, severity, objective, and investigator team.' },
  { step: '02', title: 'Acquire & Hash', desc: 'Upload evidence with streaming SHA-256 / MD5 baselines and automatic custody logging.' },
  { step: '03', title: 'Analyze Safely', desc: 'Run static, EXIF, document, log, or PCAP modules in strict non-executing read-only mode.' },
  { step: '04', title: 'Correlate & Verify', desc: 'Pivot on extracted IOCs, re-verify disk integrity, and audit the hash-chained ledger.' },
  { step: '05', title: 'Report Findings', desc: 'Generate signed PDF or CSV reports with full evidence hashes, timelines, and limitations.' },
];

export const LandingPage: React.FC = () => {
  return (
    <div className="min-h-screen bg-void text-ink flex flex-col">
      {/* Top Navbar */}
      <header className="border-b border-edge bg-sidebar/90 backdrop-blur-sm sticky top-0 z-30">
        <div className="max-w-6xl mx-auto px-5 h-16 flex items-center justify-between">
          <TraceLogo size={28} />
          <nav className="hidden md:flex items-center gap-6 text-xs text-muted">
            <a href="#capabilities" className="hover:text-softgreen transition-colors">Capabilities</a>
            <a href="#workflow" className="hover:text-softgreen transition-colors">Workflow</a>
            <a href="#integrity" className="hover:text-softgreen transition-colors">Integrity</a>
            <a href="#privacy" className="hover:text-softgreen transition-colors">Open Source</a>
          </nav>
          <div className="flex items-center gap-2.5">
            <Link to="/login" className="btn-secondary">Sign In</Link>
            <Link to="/login?demo=1" className="btn-primary">
              Launch Demo <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>
      </header>

      {/* Hero */}
      <section className="max-w-6xl mx-auto px-5 pt-16 pb-14 lg:pt-24 lg:pb-20 grid lg:grid-cols-12 gap-10 items-center">
        <div className="lg:col-span-7 space-y-5">
          <div className="inline-flex items-center gap-2 px-2.5 py-1 bg-card border border-edge rounded-sm text-[10px] font-mono uppercase tracking-[0.14em] text-softgreen">
            <span className="w-1.5 h-1.5 rounded-full bg-neon" />
            Trusted Research &amp; Analysis for Cyber Evidence
          </div>
          <h1 className="text-4xl lg:text-5xl font-bold tracking-tight text-ink leading-[1.1]">
            Every Digital Trace Tells a Story.
          </h1>
          <p className="text-base text-muted leading-relaxed max-w-xl">
            An intelligent digital forensics workspace to collect, preserve, analyze, and understand digital evidence — built for SOC analysts, incident responders, forensic labs, and cybersecurity researchers.
          </p>
          <div className="flex flex-wrap items-center gap-3 pt-2">
            <Link to="/login?demo=1" className="btn-primary !px-5 !py-2.5 text-xs">
              Explore Demo Workspace <ArrowRight className="w-4 h-4" />
            </Link>
            <Link to="/register" className="btn-secondary !px-5 !py-2.5 text-xs">
              Create Investigator Account
            </Link>
          </div>
          <div className="flex flex-wrap items-center gap-5 pt-3 text-[11px] font-mono text-muted">
            <span className="flex items-center gap-1.5"><ShieldCheck className="w-3.5 h-3.5 text-neon" /> 100% Free &amp; Self-Hosted</span>
            <span className="flex items-center gap-1.5"><Lock className="w-3.5 h-3.5 text-softgreen" /> No Mandatory Paid APIs</span>
            <span className="flex items-center gap-1.5"><Terminal className="w-3.5 h-3.5 text-softgreen" /> Local Ollama Compatible</span>
          </div>
        </div>

        {/* Authentic Engine Terminal Preview */}
        <div className="lg:col-span-5">
          <div className="terminal-surface shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-3.5 py-2 bg-[#0D120E] border-b border-edge text-[10px] font-mono text-muted">
              <span className="flex items-center gap-2 text-softgreen">
                <Terminal className="w-3.5 h-3.5 text-neon" />
                TRACE FORENSIC ENGINE :: EXAMPLE OUTPUT
              </span>
              <span className="text-neon">READ-ONLY</span>
            </div>
            <div className="p-4 space-y-1.5 text-[11.5px] leading-relaxed">
              <div className="text-neon font-semibold">[TRACE :: EVIDENCE VERIFICATION]</div>
              <div>&gt; Case: TRC-2026-0001 (Network Intrusion)</div>
              <div>&gt; Target: egress_bastion_capture.pcap</div>
              <div>&gt; Streaming SHA-256 baseline check...</div>
              <div className="text-muted pl-2">9f4c...a8e2 == 9f4c...a8e2 [MATCH]</div>
              <div>&gt; Running Scapy packet dissector...</div>
              <div className="text-warn">&gt; [WARN] DNS query: c2-beacon.cdn-sync-update.xyz</div>
              <div className="text-danger">&gt; [ALERT] High-risk port 4444 traffic observed</div>
              <div>&gt; Chain-of-custody event appended (chained SHA-256).</div>
              <div className="text-softgreen">&gt; Evidence integrity verified.<span className="terminal-cursor" /></div>
            </div>
          </div>
          <p className="text-[10px] font-mono text-muted mt-2 text-right">
            All runtime logs inside TRACE reflect actual backend analysis output.
          </p>
        </div>
      </section>

      {/* Capabilities */}
      <section id="capabilities" className="border-t border-edge bg-sidebar/40 py-14">
        <div className="max-w-6xl mx-auto px-5">
          <div className="mb-8">
            <div className="text-[10px] font-mono uppercase tracking-[0.16em] text-neon mb-1">Core Architecture</div>
            <h2 className="text-2xl font-semibold tracking-tight">Built for Real Forensic Workflows</h2>
          </div>
          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
            {FEATURES.map(({ icon: Icon, title, desc }) => (
              <div key={title} className="panel p-5 hover:border-forest transition-colors">
                <div className="w-9 h-9 rounded-sm bg-elevated border border-edge flex items-center justify-center text-neon mb-3">
                  <Icon className="w-4 h-4" />
                </div>
                <h3 className="text-sm font-semibold text-ink mb-1.5">{title}</h3>
                <p className="text-xs text-muted leading-relaxed">{desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Workflow */}
      <section id="workflow" className="border-t border-edge py-14">
        <div className="max-w-6xl mx-auto px-5">
          <div className="mb-8">
            <div className="text-[10px] font-mono uppercase tracking-[0.16em] text-neon mb-1">Structured Methodology</div>
            <h2 className="text-2xl font-semibold tracking-tight">Five-Stage Investigation Lifecycle</h2>
          </div>
          <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-3">
            {WORKFLOW.map((w) => (
              <div key={w.step} className="panel p-4 flex flex-col gap-2">
                <span className="font-mono text-xs text-neon font-semibold">[{w.step}]</span>
                <h3 className="text-sm font-medium text-ink">{w.title}</h3>
                <p className="text-[11px] text-muted leading-relaxed">{w.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Integrity & Privacy */}
      <section id="integrity" className="border-t border-edge bg-sidebar/40 py-14">
        <div className="max-w-6xl mx-auto px-5 grid md:grid-cols-2 gap-6">
          <div className="panel p-6 space-y-3">
            <div className="text-[10px] font-mono uppercase tracking-[0.16em] text-softgreen">Evidence Integrity</div>
            <h3 className="text-lg font-semibold">Never Silently Altered. Never Executed.</h3>
            <p className="text-xs text-muted leading-relaxed">
              Original evidence files are stored separately from derived outputs using sanitized internal filenames, allowlisted extensions, and chunked SHA-256/MD5 hashing. Each chain-of-custody record hashes the previous event to detect retroactive tampering.
            </p>
            <p className="text-[11px] text-muted border-l-2 border-forest pl-3">
              Note: TRACE supports disciplined investigative documentation and does not claim legal certification or guaranteed court admissibility.
            </p>
          </div>
          <div id="privacy" className="panel p-6 space-y-3">
            <div className="text-[10px] font-mono uppercase tracking-[0.16em] text-softgreen">Privacy &amp; Open Source</div>
            <h3 className="text-lg font-semibold">Zero Subscriptions. Local-First Control.</h3>
            <p className="text-xs text-muted leading-relaxed">
              Run TRACE locally via Python/Node or Docker Compose with PostgreSQL or SQLite. No OpenAI key, Gemini key, or commercial threat-intel feed is required. Optional local AI connects to Ollama, with a grounded deterministic rule-based fallback when offline.
            </p>
            <div className="pt-1 flex flex-wrap gap-2">
              {['FastAPI', 'SQLAlchemy 2', 'React + TS', 'Scapy', 'PyMuPDF', 'ReportLab', 'Ollama Ready'].map((t) => (
                <span key={t} className="px-2 py-0.5 text-[10px] font-mono bg-elevated border border-edge rounded-sm text-softgreen">
                  {t}
                </span>
              ))}
            </div>
          </div>
        </div>
      </section>

      <footer className="mt-auto border-t border-edge py-6 px-5">
        <div className="max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-3 text-[11px] font-mono text-muted">
          <span>TRACE :: Trusted Research and Analysis for Cyber Evidence</span>
          <span>Authorized Digital Investigations &amp; Defensive Research Only</span>
        </div>
      </footer>
    </div>
  );
};
