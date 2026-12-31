import React, { useState } from 'react';
import { Check, Copy, Loader2, ShieldAlert, ShieldCheck, ShieldQuestion, Terminal } from 'lucide-react';

/* Custom minimal forensic fingerprint mark in neon green */
export const TraceLogo: React.FC<{ size?: number; showText?: boolean }> = ({ size = 28, showText = true }) => (
  <div className="flex items-center gap-2.5 select-none">
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className="shrink-0"
      aria-label="TRACE Logo"
    >
      <rect x="1" y="1" width="30" height="30" rx="3" fill="#080A08" stroke="#263326" strokeWidth="1.5" />
      <path d="M9 14C9 10.134 12.134 7 16 7C19.866 7 23 10.134 23 14" stroke="#168B36" strokeWidth="1.6" strokeLinecap="round" />
      <path d="M11.8 14.5C11.8 12.015 13.68 10 16 10C18.32 10 20.2 12.015 20.2 14.5V17C20.2 19.6 19.2 21.8 17.6 23.2" stroke="#A5F3A0" strokeWidth="1.6" strokeLinecap="round" />
      <path d="M14.6 14.5C14.6 13.67 15.227 13 16 13C16.773 13 17.4 13.67 17.4 14.5V17.4C17.4 19.4 16.4 21.1 14.7 22.2" stroke="#39FF14" strokeWidth="1.7" strokeLinecap="round" />
      <path d="M9 18C9 20.6 9.8 22.5 11.4 24" stroke="#168B36" strokeWidth="1.6" strokeLinecap="round" />
      <path d="M23 17.5C23 20.5 22 22.6 20.4 24.3" stroke="#168B36" strokeWidth="1.6" strokeLinecap="round" />
      <circle cx="24" cy="8" r="1.8" fill="#39FF14" />
    </svg>
    {showText && (
      <div className="leading-tight">
        <div className="text-sm font-bold tracking-[0.18em] text-ink">TRACE</div>
        <div className="text-[9px] font-mono uppercase tracking-[0.14em] text-muted">Forensics Lab</div>
      </div>
    )}
  </div>
);

/* Realistic human investigator avatar with fallback monogram */
export const Avatar: React.FC<{
  src?: string | null;
  name: string;
  size?: 'xs' | 'sm' | 'md' | 'lg';
  status?: string;
}> = ({ src, name, size = 'sm', status }) => {
  const [imgErr, setImgErr] = useState(false);
  const dim =
    size === 'xs'
      ? 'w-6 h-6 text-[10px]'
      : size === 'sm'
      ? 'w-8 h-8 text-xs'
      : size === 'md'
      ? 'w-10 h-10 text-sm'
      : 'w-14 h-14 text-base';
  const initials = (name || '?')
    .split(' ')
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase())
    .join('');

  return (
    <div className={`relative shrink-0 ${dim}`}>
      {src && !imgErr ? (
        <img
          src={src}
          alt={name}
          onError={() => setImgErr(true)}
          className={`${dim} rounded-sm object-cover border border-edge bg-elevated`}
        />
      ) : (
        <div
          className={`${dim} rounded-sm border border-edge bg-elevated text-softgreen font-mono font-semibold flex items-center justify-center`}
        >
          {initials}
        </div>
      )}
      {status && (
        <span
          className={`absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full border-2 border-card ${
            status === 'online' ? 'bg-neon' : status === 'away' ? 'bg-warn' : 'bg-muted'
          }`}
          title={`Status: ${status}`}
        />
      )}
    </div>
  );
};

/* Severity badge strictly using neon green / forest / amber / red / grey */
export const SeverityBadge: React.FC<{ level: string }> = ({ level }) => {
  const key = (level || 'info').toLowerCase();
  const styles =
    key === 'critical'
      ? 'bg-danger/15 text-danger border-danger/40'
      : key === 'high'
      ? 'bg-warn/15 text-warn border-warn/40'
      : key === 'medium'
      ? 'bg-softgreen/10 text-softgreen border-forest/50'
      : key === 'low'
      ? 'bg-elevated text-muted border-edge'
      : 'bg-elevated text-muted border-edge';
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[10px] font-mono uppercase tracking-wider border rounded-sm ${styles}`}>
      {key}
    </span>
  );
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const key = (status || '').toLowerCase();
  const label = key.replace(/_/g, ' ');
  const styles =
    key === 'in_progress'
      ? 'bg-forest/20 text-softgreen border-forest'
      : key === 'open'
      ? 'bg-neon/10 text-neon border-neon/40'
      : key === 'under_review'
      ? 'bg-warn/15 text-warn border-warn/40'
      : key === 'closed' || key === 'completed'
      ? 'bg-elevated text-softgreen border-edge'
      : 'bg-elevated text-muted border-edge';
  return (
    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[10px] font-mono uppercase tracking-wider border rounded-sm ${styles}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${key === 'open' ? 'bg-neon' : key === 'in_progress' ? 'bg-softgreen' : key === 'under_review' ? 'bg-warn' : 'bg-muted'}`} />
      {label}
    </span>
  );
};

export const IntegrityBadge: React.FC<{ status: string }> = ({ status }) => {
  const key = (status || 'pending').toLowerCase();
  if (key === 'verified') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono uppercase tracking-wider border rounded-sm bg-forest/20 text-softgreen border-forest">
        <ShieldCheck className="w-3 h-3 text-neon" /> VERIFIED
      </span>
    );
  }
  if (key === 'tampered' || key === 'missing') {
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono uppercase tracking-wider border rounded-sm bg-danger/15 text-danger border-danger/50">
        <ShieldAlert className="w-3 h-3" /> {key.toUpperCase()}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono uppercase tracking-wider border rounded-sm bg-warn/15 text-warn border-warn/40">
      <ShieldQuestion className="w-3 h-3" /> {key.toUpperCase()}
    </span>
  );
};

/* Monospace hash with one-click copy */
export const HashCopy: React.FC<{ hash: string; truncate?: number; label?: string }> = ({ hash, truncate, label }) => {
  const [copied, setCopied] = useState(false);
  const shown = truncate && hash.length > truncate ? `${hash.slice(0, truncate)}…` : hash;
  const copy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(hash);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-softgreen/90">
      {label && <span className="text-muted">{label}:</span>}
      <span title={hash} className="break-all">{shown}</span>
      <button onClick={copy} title="Copy full hash" className="text-muted hover:text-neon transition-colors shrink-0">
        {copied ? <Check className="w-3 h-3 text-neon" /> : <Copy className="w-3 h-3" />}
      </button>
    </span>
  );
};

/* Authentic terminal console panel displaying real backend logs */
export const TerminalPanel: React.FC<{
  title?: string;
  lines: string[];
  active?: boolean;
  maxHeight?: string;
}> = ({ title = 'TRACE FORENSIC ENGINE', lines, active = false, maxHeight = '260px' }) => (
  <div className="terminal-surface overflow-hidden">
    <div className="flex items-center justify-between px-3 py-1.5 bg-[#0D120E] border-b border-edge text-[10px] font-mono text-muted uppercase tracking-wider">
      <span className="flex items-center gap-1.5 text-softgreen">
        <Terminal className="w-3 h-3 text-neon" />
        {title}
      </span>
      <span className="flex items-center gap-1.5">
        <span className={`w-1.5 h-1.5 rounded-full ${active ? 'bg-neon animate-pulse' : 'bg-forest'}`} />
        {active ? 'RUNNING' : 'READY'}
      </span>
    </div>
    <div className="p-3 overflow-y-auto space-y-0.5 text-[11px]" style={{ maxHeight }}>
      {lines.length === 0 ? (
        <div className="text-muted">
          &gt; Awaiting operation output...<span className="terminal-cursor" />
        </div>
      ) : (
        lines.map((line, i) => {
          const isAlert = line.includes('[ALERT]') || line.includes('[CRITICAL]') || line.includes('[ERROR]') || line.includes('MISMATCH');
          const isWarn = line.includes('[WARN]');
          const isHeader = line.startsWith('[');
          return (
            <div
              key={i}
              className={`whitespace-pre-wrap break-all ${
                isAlert ? 'text-danger' : isWarn ? 'text-warn' : isHeader ? 'text-neon font-semibold' : 'text-softgreen/90'
              }`}
            >
              {line}
            </div>
          );
        })
      )}
      {active && (
        <div className="text-neon">
          &gt; Processing<span className="terminal-cursor" />
        </div>
      )}
    </div>
  </div>
);

export const StatCard: React.FC<{
  label: string;
  value: string | number;
  sublabel?: string;
  accent?: 'neon' | 'green' | 'warn' | 'danger' | 'neutral';
  icon?: React.ReactNode;
}> = ({ label, value, sublabel, accent = 'green', icon }) => {
  const valColor =
    accent === 'neon'
      ? 'text-neon'
      : accent === 'danger'
      ? 'text-danger'
      : accent === 'warn'
      ? 'text-warn'
      : accent === 'green'
      ? 'text-softgreen'
      : 'text-ink';
  return (
    <div className="panel p-4 flex flex-col justify-between gap-2 hover:border-forest/70 transition-colors">
      <div className="flex items-center justify-between">
        <span className="text-[10px] font-mono uppercase tracking-[0.12em] text-muted">{label}</span>
        {icon && <span className="text-forest">{icon}</span>}
      </div>
      <div className={`text-2xl font-bold font-mono tracking-tight ${valColor}`}>{value}</div>
      {sublabel && <div className="text-[11px] text-muted truncate">{sublabel}</div>}
    </div>
  );
};

export const PageHeader: React.FC<{
  kicker?: string;
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}> = ({ kicker, title, subtitle, actions }) => (
  <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-3 pb-4 border-b border-edge mb-5">
    <div>
      {kicker && <div className="text-[10px] font-mono uppercase tracking-[0.16em] text-neon mb-1">{kicker}</div>}
      <h1 className="text-xl font-semibold tracking-tight text-ink">{title}</h1>
      {subtitle && <p className="text-xs text-muted mt-1 max-w-2xl">{subtitle}</p>}
    </div>
    {actions && <div className="flex items-center flex-wrap gap-2 shrink-0">{actions}</div>}
  </div>
);

export const LoadingBlock: React.FC<{ label?: string }> = ({ label = 'Loading forensic records...' }) => (
  <div className="panel p-10 flex flex-col items-center justify-center gap-3 text-muted">
    <Loader2 className="w-5 h-5 text-neon animate-spin" />
    <span className="text-xs font-mono">{label}</span>
  </div>
);

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="panel p-10 flex flex-col items-center justify-center text-center gap-2.5">
    <div className="w-10 h-10 rounded-sm border border-edge bg-elevated flex items-center justify-center text-forest">{icon}</div>
    <h3 className="text-sm font-medium text-ink">{title}</h3>
    <p className="text-xs text-muted max-w-md">{description}</p>
    {action && <div className="mt-2">{action}</div>}
  </div>
);
