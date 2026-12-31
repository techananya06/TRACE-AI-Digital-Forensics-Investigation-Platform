import React, { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bot,
  FileBarChart2,
  FileSearch,
  FolderKanban,
  HardDrive,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  Moon,
  Network,
  Pause,
  Play,
  Radar,
  Radio,
  Settings,
  Sun,
  UserCircle,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useRealtime } from '../context/RealtimeContext';
import { roleLabel } from '../api/client';
import { Avatar, TraceLogo } from './UI';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Overview', icon: LayoutDashboard },
  { to: '/cases', label: 'Investigations', icon: FolderKanban },
  { to: '/evidence', label: 'Evidence Vault', icon: HardDrive },
  { to: '/custody', label: 'Chain of Custody', icon: Link2 },
  { to: '/analysis', label: 'File Analysis', icon: FileSearch },
  { to: '/network', label: 'Network Forensics', icon: Network },
  { to: '/iocs', label: 'IOC Intelligence', icon: Radar },
  { to: '/assistant', label: 'AI Investigation Assistant', icon: Bot },
  { to: '/reports', label: 'Reports', icon: FileBarChart2 },
  { to: '/team', label: 'Investigator Team', icon: Users },
  { to: '/audit', label: 'Audit Logs', icon: Activity },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export const AppShell: React.FC = () => {
  const { user, logout, theme, toggleTheme } = useAuth();
  const { status: liveStatus, paused, togglePaused } = useRealtime();
  const navigate = useNavigate();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [utcTime, setUtcTime] = useState(() => new Date().toISOString().slice(11, 19));

  React.useEffect(() => {
    const id = window.setInterval(() => {
      setUtcTime(new Date().toISOString().slice(11, 19));
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-sidebar border-r border-edge w-60 select-none">
      <div className="h-14 px-4 flex items-center justify-between border-b border-edge">
        <NavLink to="/dashboard" onClick={() => setDrawerOpen(false)}>
          <TraceLogo size={26} />
        </NavLink>
        <button onClick={() => setDrawerOpen(false)} className="lg:hidden text-muted hover:text-ink">
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="px-3 pt-3 pb-1">
        <div className="text-[9px] font-mono uppercase tracking-[0.16em] text-muted px-2 mb-1.5">
          Command Center
        </div>
      </div>

      <nav className="flex-1 overflow-y-auto px-2.5 space-y-0.5">
        {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            onClick={() => setDrawerOpen(false)}
            className={({ isActive }) =>
              `flex items-center gap-2.5 px-2.5 py-2 rounded-sm text-xs font-medium transition-colors border ${
                isActive
                  ? 'bg-elevated border-forest/60 text-ink'
                  : 'border-transparent text-muted hover:text-softgreen hover:bg-card'
              }`
            }
          >
            {({ isActive }) => (
              <>
                <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-neon' : 'text-muted'}`} />
                <span className="truncate">{label}</span>
              </>
            )}
          </NavLink>
        ))}
      </nav>

      <div className="p-3 border-t border-edge space-y-2">
        {user && (
          <NavLink
            to="/profile"
            onClick={() => setDrawerOpen(false)}
            className="flex items-center gap-2.5 p-2 rounded-sm bg-card border border-edge hover:border-forest transition-colors"
          >
            <Avatar src={user.avatar_url} name={user.full_name} size="sm" status={user.status} />
            <div className="min-w-0 flex-1">
              <div className="text-xs font-medium text-ink truncate">{user.full_name}</div>
              <div className="text-[10px] font-mono text-softgreen/80 truncate">{roleLabel(user.role)}</div>
            </div>
          </NavLink>
        )}
        <div className="flex items-center gap-1.5">
          <button
            onClick={toggleTheme}
            className="flex-1 flex items-center justify-center gap-1.5 py-1.5 px-2 rounded-sm bg-card border border-edge text-[10px] font-mono text-muted hover:text-softgreen hover:border-forest transition-colors"
            title="Toggle theme"
          >
            {theme === 'dark' ? <Sun className="w-3 h-3" /> : <Moon className="w-3 h-3" />}
            {theme === 'dark' ? 'LAB LIGHT' : 'DARK OPS'}
          </button>
          <button
            onClick={handleLogout}
            className="flex items-center justify-center gap-1 py-1.5 px-2.5 rounded-sm bg-card border border-edge text-[10px] font-mono text-muted hover:text-danger hover:border-danger/50 transition-colors"
            title="Sign out"
          >
            <LogOut className="w-3 h-3" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-void text-ink">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block sticky top-0 h-screen shrink-0">{sidebarContent}</aside>

      {/* Mobile Drawer */}
      {drawerOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div className="relative z-50">{sidebarContent}</div>
          <div className="flex-1 bg-black/75" onClick={() => setDrawerOpen(false)} />
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-14 bg-sidebar/95 backdrop-blur-sm border-b border-edge px-4 lg:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button onClick={() => setDrawerOpen(true)} className="lg:hidden text-muted hover:text-neon">
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-[11px] font-mono text-muted truncate">
              <button
                onClick={togglePaused}
                title={paused ? 'Resume live real-time stream' : 'Pause live real-time stream'}
                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-sm border transition-colors ${
                  liveStatus === 'connected'
                    ? 'border-forest bg-forest/15 text-neon'
                    : liveStatus === 'reconnecting'
                    ? 'border-warn/50 bg-warn/10 text-warn'
                    : 'border-edge bg-card text-muted'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    liveStatus === 'connected' ? 'bg-neon animate-pulse' : liveStatus === 'reconnecting' ? 'bg-warn' : 'bg-muted'
                  }`}
                />
                <Radio className="w-3 h-3" />
                <span>{liveStatus === 'connected' ? 'LIVE' : liveStatus === 'reconnecting' ? 'SYNCING' : liveStatus === 'paused' ? 'PAUSED' : 'OFFLINE'}</span>
                {paused ? <Play className="w-2.5 h-2.5 ml-0.5" /> : <Pause className="w-2.5 h-2.5 ml-0.5 opacity-70" />}
              </button>
              <span className="hidden md:inline text-softgreen">UTC {utcTime}</span>
              <span className="text-edge hidden lg:inline">|</span>
              <span className="hidden lg:inline text-muted">READ-ONLY VAULT · SHA-256 + MD5</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {user?.is_demo && (
              <span className="hidden sm:inline-flex items-center px-2 py-0.5 text-[10px] font-mono uppercase tracking-wider border border-warn/50 text-warn bg-warn/10 rounded-sm">
                DEMO MODE
              </span>
            )}
            <NavLink
              to="/evidence/upload"
              className="btn-primary !py-1.5 !px-3 text-[11px]"
            >
              + Acquire Evidence
            </NavLink>
            <NavLink
              to="/profile"
              className="hidden sm:flex items-center gap-1.5 text-muted hover:text-softgreen text-xs px-2 py-1 rounded-sm border border-transparent hover:border-edge"
              title="Profile"
            >
              <UserCircle className="w-4 h-4" />
            </NavLink>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto page-enter">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
