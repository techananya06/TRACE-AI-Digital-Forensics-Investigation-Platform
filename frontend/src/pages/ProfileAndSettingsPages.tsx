import React, { useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, Moon, ShieldCheck, Sun, Trash2, XCircle } from 'lucide-react';
import { api, extractErrorMessage, formatTimestamp, roleLabel } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Avatar, LoadingBlock, PageHeader } from '../components/UI';

export const ProfilePage: React.FC = () => {
  const { user, refreshUser } = useAuth();
  const { notify } = useToast();
  const [sessions, setSessions] = useState<any[]>([]);
  const [form, setForm] = useState({
    full_name: user?.full_name || '',
    department: user?.department || '',
    title: user?.title || '',
    bio: user?.bio || '',
    status: user?.status || 'online',
  });
  const [pwForm, setPwForm] = useState({ current_password: '', new_password: '' });

  const loadSessions = () => {
    api.get('/auth/sessions').then((r) => setSessions(r.data)).catch(() => {});
  };

  useEffect(() => {
    loadSessions();
  }, []);

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.patch('/auth/me', form);
      await refreshUser();
      notify('Profile updated.', 'success');
    } catch (err) {
      notify(extractErrorMessage(err, 'Failed to update profile.'), 'error');
    }
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/auth/change-password', pwForm);
      setPwForm({ current_password: '', new_password: '' });
      notify('Password updated.', 'success');
    } catch (err) {
      notify(extractErrorMessage(err, 'Failed to update password.'), 'error');
    }
  };

  const revokeSession = async (id: number) => {
    await api.delete(`/auth/sessions/${id}`);
    notify('Session revoked.', 'info');
    loadSessions();
  };

  if (!user) return null;

  return (
    <div className="space-y-5 max-w-4xl">
      <PageHeader
        kicker="INVESTIGATOR IDENTITY"
        title="User Profile & Sessions"
        subtitle="Manage your investigator profile details, availability status, password, and active JWT sessions."
      />

      <div className="panel p-5 flex items-center gap-4">
        <Avatar src={user.avatar_url} name={user.full_name} size="lg" status={user.status} />
        <div>
          <h2 className="text-lg font-semibold text-ink">{user.full_name}</h2>
          <div className="text-xs font-mono text-softgreen">{roleLabel(user.role)} · {user.badge_number}</div>
          <div className="text-xs font-mono text-muted mt-0.5">{user.email}</div>
        </div>
      </div>

      <div className="grid md:grid-cols-2 gap-4">
        <form onSubmit={saveProfile} className="panel p-5 space-y-3">
          <div className="text-xs font-mono uppercase tracking-wider text-softgreen">Profile Details</div>
          <input className="input-field text-xs" placeholder="Full Name" value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} />
          <input className="input-field text-xs" placeholder="Department" value={form.department} onChange={(e) => setForm({ ...form, department: e.target.value })} />
          <input className="input-field text-xs" placeholder="Title" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
          <select className="input-field text-xs" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
            <option value="online">Online</option>
            <option value="away">Away</option>
            <option value="offline">Offline</option>
          </select>
          <textarea rows={3} className="input-field text-xs" placeholder="Bio / Specialization" value={form.bio} onChange={(e) => setForm({ ...form, bio: e.target.value })} />
          <button type="submit" className="btn-primary">Save Profile</button>
        </form>

        <form onSubmit={changePassword} className="panel p-5 space-y-3 h-fit">
          <div className="text-xs font-mono uppercase tracking-wider text-softgreen flex items-center gap-1.5">
            <KeyRound className="w-3.5 h-3.5 text-neon" /> Security Credentials
          </div>
          {user.is_demo ? (
            <p className="text-xs text-warn bg-warn/10 border border-warn/40 p-3 rounded-sm font-mono">
              Password changes are disabled on shared demo accounts.
            </p>
          ) : (
            <>
              <input type="password" className="input-field text-xs font-mono" placeholder="Current password" value={pwForm.current_password} onChange={(e) => setPwForm({ ...pwForm, current_password: e.target.value })} required />
              <input type="password" minLength={8} className="input-field text-xs font-mono" placeholder="New password (min 8 chars)" value={pwForm.new_password} onChange={(e) => setPwForm({ ...pwForm, new_password: e.target.value })} required />
              <button type="submit" className="btn-secondary">Update Password</button>
            </>
          )}
        </form>
      </div>

      <div className="panel overflow-hidden">
        <div className="px-4 py-3 border-b border-edge text-xs font-mono uppercase tracking-wider text-softgreen">
          Active &amp; Recent Sessions
        </div>
        <div className="divide-y divide-edge">
          {sessions.map((s) => (
            <div key={s.id} className="px-4 py-3 flex items-center justify-between gap-3 text-xs">
              <div className="min-w-0 space-y-0.5">
                <div className="font-mono text-ink flex items-center gap-2">
                  <span>{s.ip_address || 'Unknown IP'}</span>
                  {s.is_current && <span className="text-[9.5px] px-1.5 py-0.5 bg-neon/10 border border-neon/40 text-neon rounded-sm">CURRENT</span>}
                  {s.is_revoked && <span className="text-[9.5px] px-1.5 py-0.5 bg-danger/10 border border-danger/40 text-danger rounded-sm">REVOKED</span>}
                </div>
                <div className="text-[10.5px] text-muted truncate">{s.user_agent} · {formatTimestamp(s.created_at)}</div>
              </div>
              {!s.is_revoked && !s.is_current && (
                <button onClick={() => revokeSession(s.id)} className="btn-danger !py-1 !px-2 text-[10px]">
                  <Trash2 className="w-3 h-3" /> Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export const SettingsPage: React.FC = () => {
  const { theme, toggleTheme, isLeadOrAdmin } = useAuth();
  const { notify } = useToast();
  const [data, setData] = useState<any>(null);
  const [orgName, setOrgName] = useState('');
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const { data: res } = await api.get('/settings');
      setData(res);
      setOrgName(res.organization_name || '');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const saveOrg = async () => {
    try {
      await api.patch('/settings', { organization_name: orgName });
      notify('Organization settings saved.', 'success');
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Permission denied.'), 'error');
    }
  };

  if (loading || !data) return <LoadingBlock label="Loading workstation diagnostics..." />;

  return (
    <div className="space-y-5 max-w-5xl">
      <PageHeader
        kicker="PLATFORM CONFIGURATION"
        title="Settings & Diagnostics"
        subtitle="Inspect forensic engine libraries, Ollama local AI connectivity, security controls, privacy guarantees, and theme mode."
      />

      <div className="grid md:grid-cols-2 gap-4">
        <div className="panel p-5 space-y-3">
          <div className="text-xs font-mono uppercase tracking-wider text-softgreen">Appearance &amp; Organization</div>
          <div className="flex items-center justify-between p-3 bg-void border border-edge rounded-sm">
            <div>
              <div className="text-xs font-medium text-ink">Interface Theme</div>
              <div className="text-[11px] text-muted">
                {theme === 'dark' ? 'Black Forensics Operations (Default)' : 'High-Contrast Lab Light Mode'}
              </div>
            </div>
            <button onClick={toggleTheme} className="btn-secondary">
              {theme === 'dark' ? <Sun className="w-3.5 h-3.5 text-neon" /> : <Moon className="w-3.5 h-3.5" />}
              Switch
            </button>
          </div>
          <div>
            <label className="block text-[10px] font-mono text-muted mb-1">Organization Name (Reports Header)</label>
            <div className="flex gap-2">
              <input className="input-field text-xs flex-1" value={orgName} onChange={(e) => setOrgName(e.target.value)} disabled={!isLeadOrAdmin} />
              {isLeadOrAdmin && <button onClick={saveOrg} className="btn-primary">Save</button>}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2 pt-2 text-[11px] font-mono">
            <div className="p-2.5 bg-void border border-edge rounded-sm">
              <div className="text-muted text-[9.5px]">DATABASE</div>
              <div className="text-softgreen mt-0.5">{data.database_backend}</div>
            </div>
            <div className="p-2.5 bg-void border border-edge rounded-sm">
              <div className="text-muted text-[9.5px]">MAX UPLOAD</div>
              <div className="text-ink mt-0.5">{data.max_upload_mb} MB</div>
            </div>
          </div>
        </div>

        <div className="panel p-5 space-y-2.5">
          <div className="text-xs font-mono uppercase tracking-wider text-softgreen flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-neon" /> Active Security Controls
          </div>
          <ul className="space-y-1.5 text-xs text-muted">
            {data.security_controls.map((sc: string) => (
              <li key={sc} className="flex items-start gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-neon shrink-0 mt-0.5" />
                <span className="text-ink/90">{sc}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div className="panel p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div className="text-xs font-mono uppercase tracking-wider text-softgreen">Forensic Engine Modules &amp; Tooling</div>
          <span className={`font-mono text-[10px] ${data.ollama?.available ? 'text-neon' : 'text-warn'}`}>
            OLLAMA: {data.ollama?.available ? 'ONLINE' : 'FALLBACK MODE'}
          </span>
        </div>
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {data.tools.map((t: any) => (
            <div key={t.name} className="p-3 bg-void border border-edge rounded-sm flex items-start gap-2.5 text-xs">
              {t.available ? <CheckCircle2 className="w-4 h-4 text-neon shrink-0 mt-0.5" /> : <XCircle className="w-4 h-4 text-muted shrink-0 mt-0.5" />}
              <div className="min-w-0">
                <div className="font-medium text-ink">{t.name}</div>
                <div className="font-mono text-[10px] text-softgreen/80">{t.category} · {t.type}</div>
                <div className="text-[10.5px] text-muted mt-0.5">{t.note}</div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
