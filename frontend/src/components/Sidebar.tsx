import { NavLink, useNavigate } from 'react-router-dom'
import {
  Shield, LayoutDashboard, Activity, Bell, FolderOpen,
  FileCode, Server, LogOut, CheckSquare, Brain, Database
} from 'lucide-react'
import { clearToken } from '../api/client'
import { useQuery } from '@tanstack/react-query'
import { getAlertSummary } from '../api/client'
import clsx from 'clsx'

const navItems = [
  { to: '/dashboard',    icon: LayoutDashboard, label: 'SOC Overview' },
  { to: '/events',       icon: Activity,        label: 'Event Stream' },
  { to: '/alerts',       icon: Bell,            label: 'Alerts',      badge: true },
  { to: '/cases',        icon: FolderOpen,      label: 'Cases' },
  { to: '/rules',        icon: FileCode,        label: 'Detection Rules' },
  { to: '/assets',       icon: Server,          label: 'Assets' },
  { to: '/threat-intel', icon: Database,        label: 'Threat Intel' },
  { to: '/compliance',   icon: CheckSquare,     label: 'Compliance' },
  { to: '/ai-assistant', icon: Brain,           label: 'AI Assistant' },
]

export default function Sidebar() {
  const navigate = useNavigate()
  const { data: alertSummary } = useQuery({
    queryKey: ['alert-summary'],
    queryFn: getAlertSummary,
    refetchInterval: 30_000,
  })

  const openAlerts = (alertSummary as any)?.by_status?.open ?? 0
  const criticalAlerts = (alertSummary as any)?.by_severity?.critical ?? 0

  function handleLogout() {
    clearToken()
    navigate('/login')
  }

  return (
    <aside className="w-56 flex-shrink-0 bg-soc-surface border-r border-soc-border flex flex-col">
      {/* Logo */}
      <div className="px-4 py-5 border-b border-soc-border">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-soc-accent/20 border border-soc-accent/40 flex items-center justify-center">
            <Shield className="w-4 h-4 text-soc-accent" />
          </div>
          <div>
            <div className="text-sm font-bold text-white tracking-wide">APEX SIEM</div>
            <div className="text-xs text-soc-muted">v1.0.0</div>
          </div>
        </div>

        {/* Live indicator */}
        <div className="mt-3 flex items-center gap-2">
          <div className="live-dot" />
          <span className="text-xs text-green-400 font-medium">Live monitoring</span>
        </div>
      </div>

      {/* Alert counts banner */}
      {openAlerts > 0 && (
        <div className={clsx(
          'mx-3 mt-3 px-3 py-2 rounded-lg border text-xs',
          criticalAlerts > 0
            ? 'bg-red-950/60 border-red-800/60 text-red-300 pulse-critical'
            : 'bg-orange-950/60 border-orange-800/60 text-orange-300'
        )}>
          <div className="font-semibold">{openAlerts} open alert{openAlerts !== 1 ? 's' : ''}</div>
          {criticalAlerts > 0 && (
            <div className="text-severity-critical">{criticalAlerts} critical</div>
          )}
        </div>
      )}

      {/* Navigation */}
      <nav className="flex-1 px-2 py-4 space-y-0.5 overflow-y-auto">
        {navItems.map(({ to, icon: Icon, label, badge }) => (
          <NavLink
            key={to}
            to={to}
            className={({ isActive }) => clsx(
              'flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition-colors group',
              isActive
                ? 'bg-soc-accent/15 text-soc-accent border border-soc-accent/20'
                : 'text-soc-muted hover:text-soc-text hover:bg-soc-surface2'
            )}
          >
            <Icon className="w-4 h-4 flex-shrink-0" />
            <span className="flex-1">{label}</span>
            {badge && openAlerts > 0 && (
              <span className={clsx(
                'text-xs px-1.5 py-0.5 rounded-full font-bold min-w-[20px] text-center',
                criticalAlerts > 0 ? 'bg-severity-critical text-white' : 'bg-severity-high text-white'
              )}>
                {openAlerts > 99 ? '99+' : openAlerts}
              </span>
            )}
          </NavLink>
        ))}
      </nav>

      {/* Bottom actions */}
      <div className="px-2 py-3 border-t border-soc-border space-y-0.5">
        <div className="px-3 py-2 text-xs text-soc-muted">
          <div className="font-medium text-soc-text">
            {JSON.parse(localStorage.getItem('apex_user') || '{}').username || 'analyst'}
          </div>
          <div>{JSON.parse(localStorage.getItem('apex_user') || '{}').role || 'analyst'}</div>
        </div>
        <button
          onClick={handleLogout}
          className="w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm text-soc-muted hover:text-severity-critical hover:bg-red-950/30 transition-colors"
        >
          <LogOut className="w-4 h-4" />
          Sign out
        </button>
      </div>
    </aside>
  )
}
