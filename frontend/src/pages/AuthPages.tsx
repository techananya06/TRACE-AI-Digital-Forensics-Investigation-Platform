import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowRight, Lock, ShieldCheck, UserPlus } from 'lucide-react';
import { api, extractErrorMessage, roleLabel } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Avatar, TraceLogo } from '../components/UI';

interface DemoAccount {
  username: string;
  email: string;
  full_name: string;
  role: string;
  title?: string;
  avatar_url?: string;
  department?: string;
}

export const LoginPage: React.FC = () => {
  const { login, user } = useAuth();
  const { notify } = useToast();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [identifier, setIdentifier] = useState(params.get('demo') ? 'priya.nair' : '');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [demoAccounts, setDemoAccounts] = useState<DemoAccount[]>([]);

  useEffect(() => {
    if (user) navigate('/dashboard', { replace: true });
  }, [user, navigate]);

  useEffect(() => {
    api.get('/auth/demo-accounts')
      .then((res) => setDemoAccounts(res.data?.accounts || []))
      .catch(() => setDemoAccounts([]));
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const signed = await login(identifier.trim(), password);
      notify(`Welcome back, ${signed.full_name}.`, 'success');
      navigate('/dashboard');
    } catch (err) {
      setError(extractErrorMessage(err, 'Invalid credentials.'));
    } finally {
      setSubmitting(false);
    }
  };

  const quickDemoLogin = async (acct: DemoAccount) => {
    setError('');
    setIdentifier(acct.username);
    setPassword('TraceDemo!2026');
    setSubmitting(true);
    try {
      const signed = await login(acct.username, 'TraceDemo!2026');
      notify(`Signed into demo account: ${signed.full_name} (${roleLabel(signed.role)})`, 'info');
      navigate('/dashboard');
    } catch (err) {
      setError(extractErrorMessage(err, 'Demo sign-in failed.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-void flex flex-col lg:flex-row">
      {/* Left auth form */}
      <div className="flex-1 flex flex-col justify-center items-center p-6 lg:p-12">
        <div className="w-full max-w-md space-y-6">
          <Link to="/" className="inline-block">
            <TraceLogo size={30} />
          </Link>
          <div>
            <h1 className="text-2xl font-semibold tracking-tight text-ink">Investigator Sign In</h1>
            <p className="text-xs text-muted mt-1">Authenticate to access the TRACE cyber evidence workstation.</p>
          </div>

          <form onSubmit={handleSubmit} className="panel p-5 space-y-4">
            {error && (
              <div className="p-2.5 text-xs bg-danger/10 border border-danger/40 text-danger rounded-sm font-mono">
                {error}
              </div>
            )}
            <div>
              <label className="block text-[11px] font-mono uppercase tracking-wider text-muted mb-1.5">
                Username or Email
              </label>
              <input
                type="text"
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                className="input-field font-mono"
                placeholder="priya.nair or lead@trace.local"
                required
              />
            </div>
            <div>
              <label className="block text-[11px] font-mono uppercase tracking-wider text-muted mb-1.5">
                Password
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="input-field font-mono"
                placeholder="••••••••••••"
                required
              />
            </div>
            <button type="submit" disabled={submitting} className="btn-primary w-full py-2.5">
              <Lock className="w-3.5 h-3.5" />
              {submitting ? 'Authenticating...' : 'Sign In to Workstation'}
            </button>
          </form>

          <p className="text-xs text-muted text-center">
            Need an investigator account?{' '}
            <Link to="/register" className="text-softgreen hover:text-neon font-medium">
              Register here
            </Link>
          </p>
        </div>
      </div>

      {/* Right demo access panel */}
      <div className="lg:w-[440px] bg-sidebar border-t lg:border-t-0 lg:border-l border-edge p-6 lg:p-10 flex flex-col justify-center">
        <div className="space-y-4 max-w-sm mx-auto w-full">
          <div className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[10px] font-mono uppercase tracking-wider border border-warn/50 text-warn bg-warn/10 rounded-sm">
            <ShieldCheck className="w-3 h-3" /> Demo Environment
          </div>
          <h2 className="text-lg font-semibold text-ink">One-Click Sample Accounts</h2>
          <p className="text-xs text-muted leading-relaxed">
            Explore real cases, hashed evidence files, chain-of-custody logs, PCAP captures, and PDF reports across all four RBAC roles.
          </p>
          <div className="space-y-2.5">
            {demoAccounts.map((acct) => (
              <button
                key={acct.username}
                type="button"
                disabled={submitting}
                onClick={() => quickDemoLogin(acct)}
                className="w-full panel p-3 flex items-center gap-3 hover:border-neon/60 hover:bg-elevated transition-colors text-left group"
              >
                <Avatar src={acct.avatar_url} name={acct.full_name} size="sm" status="online" />
                <div className="flex-1 min-w-0">
                  <div className="text-xs font-medium text-ink truncate">{acct.full_name}</div>
                  <div className="text-[10px] font-mono text-softgreen truncate">{roleLabel(acct.role)}</div>
                  <div className="text-[10px] font-mono text-muted truncate">{acct.email}</div>
                </div>
                <ArrowRight className="w-3.5 h-3.5 text-muted group-hover:text-neon shrink-0" />
              </button>
            ))}
          </div>
          <p className="text-[10px] font-mono text-muted pt-1">
            All sample accounts use password <span className="text-softgreen">TraceDemo!2026</span> (local evaluation only).
          </p>
        </div>
      </div>
    </div>
  );
};

export const RegisterPage: React.FC = () => {
  const { register } = useAuth();
  const { notify } = useToast();
  const navigate = useNavigate();
  const [form, setForm] = useState({
    full_name: '',
    username: '',
    email: '',
    department: 'Digital Forensics Unit',
    title: 'Forensic Analyst',
    password: '',
    confirm_password: '',
  });
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (form.password !== form.confirm_password) {
      setError('Passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      const user = await register({
        full_name: form.full_name,
        username: form.username,
        email: form.email,
        department: form.department,
        title: form.title,
        password: form.password,
      });
      notify(`Account created for ${user.full_name}.`, 'success');
      navigate('/dashboard');
    } catch (err) {
      setError(extractErrorMessage(err, 'Registration failed.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-void flex items-center justify-center p-6">
      <div className="w-full max-w-lg space-y-6">
        <div className="flex items-center justify-between">
          <Link to="/"><TraceLogo size={28} /></Link>
          <Link to="/login" className="text-xs text-softgreen hover:text-neon">Already registered? Sign in</Link>
        </div>

        <form onSubmit={handleSubmit} className="panel p-6 space-y-4">
          <div>
            <h1 className="text-xl font-semibold text-ink">Register Investigator Account</h1>
            <p className="text-xs text-muted mt-1">New accounts default to Forensic Analyst permissions (bcrypt-secured).</p>
          </div>
          {error && (
            <div className="p-2.5 text-xs bg-danger/10 border border-danger/40 text-danger rounded-sm font-mono">{error}</div>
          )}
          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Full Name</label>
              <input className="input-field" value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} required />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Username</label>
              <input className="input-field font-mono" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} placeholder="j.doe" required />
            </div>
          </div>
          <div>
            <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Email Address</label>
            <input type="email" className="input-field font-mono" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required />
          </div>
          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Department</label>
              <input className="input-field" value={form.department} onChange={(e) => setForm({ ...form, department: e.target.value })} />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Role Title</label>
              <input className="input-field" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
            </div>
          </div>
          <div className="grid sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Password (min 8 chars)</label>
              <input type="password" minLength={8} className="input-field font-mono" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-wider text-muted mb-1">Confirm Password</label>
              <input type="password" minLength={8} className="input-field font-mono" value={form.confirm_password} onChange={(e) => setForm({ ...form, confirm_password: e.target.value })} required />
            </div>
          </div>
          <button type="submit" disabled={submitting} className="btn-primary w-full py-2.5">
            <UserPlus className="w-3.5 h-3.5" />
            {submitting ? 'Creating Account...' : 'Create Account'}
          </button>
        </form>
      </div>
    </div>
  );
};
