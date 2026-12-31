import React, { useEffect, useState } from 'react';
import { Shield } from 'lucide-react';
import { api, extractErrorMessage, roleLabel } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { User } from '../types';
import { Avatar, LoadingBlock, PageHeader } from '../components/UI';

export const TeamPage: React.FC = () => {
  const { isAdmin } = useAuth();
  const { notify } = useToast();
  const [team, setTeam] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await api.get<User[]>('/team');
      setTeam(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const changeRole = async (userId: number, role: string) => {
    try {
      await api.patch(`/team/${userId}`, { role });
      notify('Role updated.', 'success');
      load();
    } catch (err) {
      notify(extractErrorMessage(err, 'Failed to update role.'), 'error');
    }
  };

  if (loading) return <LoadingBlock label="Loading investigator roster..." />;

  return (
    <div className="space-y-5">
      <PageHeader
        kicker="ACCESS & COLLABORATION"
        title="Investigator Team"
        subtitle="Personnel roster, role-based access levels, active status, and assigned case workload."
      />

      <div className="grid md:grid-cols-2 gap-4">
        {team.map((u) => (
          <div key={u.id} className="panel p-5 flex items-start gap-4 hover:border-forest transition-colors">
            <Avatar src={u.avatar_url} name={u.full_name} size="lg" status={u.status} />
            <div className="flex-1 min-w-0 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-ink flex items-center gap-2">
                    {u.full_name}
                    {u.is_demo && (
                      <span className="text-[9px] font-mono px-1.5 py-0.5 border border-warn/50 text-warn bg-warn/10 rounded-sm">
                        DEMO
                      </span>
                    )}
                  </h2>
                  <div className="text-xs text-muted">{u.title || roleLabel(u.role)} · {u.department}</div>
                </div>
                <span className="font-mono text-[10px] text-neon">{u.badge_number}</span>
              </div>

              <p className="text-xs text-muted leading-relaxed">{u.bio || 'No biography recorded.'}</p>

              <div className="grid grid-cols-3 gap-2 pt-1 text-center font-mono">
                <div className="p-2 bg-void border border-edge rounded-sm">
                  <div className="text-sm text-neon font-bold">{u.owned_cases_count ?? 0}</div>
                  <div className="text-[9.5px] text-muted uppercase">Owned</div>
                </div>
                <div className="p-2 bg-void border border-edge rounded-sm">
                  <div className="text-sm text-softgreen font-bold">{u.assigned_cases_count ?? 0}</div>
                  <div className="text-[9.5px] text-muted uppercase">Assigned</div>
                </div>
                <div className="p-2 bg-void border border-edge rounded-sm">
                  <div className="text-sm text-ink font-bold">{u.uploaded_evidence_count ?? 0}</div>
                  <div className="text-[9.5px] text-muted uppercase">Evidence</div>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-edge">
                <span className="font-mono text-[10px] text-muted">{u.email}</span>
                {isAdmin ? (
                  <select
                    className="input-field !w-auto text-[11px] font-mono py-1"
                    value={u.role}
                    onChange={(e) => changeRole(u.id, e.target.value)}
                  >
                    <option value="admin">Administrator</option>
                    <option value="lead_investigator">Lead Investigator</option>
                    <option value="forensic_analyst">Forensic Analyst</option>
                    <option value="viewer">Viewer</option>
                  </select>
                ) : (
                  <span className="inline-flex items-center gap-1 text-[10px] font-mono text-softgreen">
                    <Shield className="w-3 h-3" /> {roleLabel(u.role)}
                  </span>
                )}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
