import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer
} from 'recharts'
import { Activity, Bell, FolderOpen, Shield, AlertTriangle, Cpu, Globe } from 'lucide-react'
import StatCard from '../components/StatCard'
import AlertBadge from '../components/AlertBadge'
import { getDashboardOverview } from '../api/client'

const SEV_COLORS: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e', info: '#6366f1'
}

export default function Dashboard() {
  const [hours, setHours] = useState(24)
  const { data, isLoading } = useQuery({
    queryKey: ['dashboard', hours],
    queryFn: () => getDashboardOverview(hours),
    refetchInterval: 30_000,
  })

  if (isLoading) {
    return (
      <div className="p-6 space-y-4">
        <div className="animate-pulse space-y-4">
          <div className="h-8 bg-soc-surface2 rounded w-48" />
          <div className="grid grid-cols-4 gap-4">
            {[...Array(4)].map((_, i) => <div key={i} className="h-24 bg-soc-surface2 rounded-lg" />)}
          </div>
        </div>
      </div>
    )
  }

  const d = (data as any) || {}
  const events = d.events || {}
  const alerts = d.alerts || {}
  const cases = d.cases || {}
  const timeline = events.timeline || []
  const topRules = alerts.top_rules || []
  const topHosts = d.top_hosts || []
  const killChain = d.kill_chain || []
  const logSources = d.log_source_health || []

  const sevData = Object.entries(alerts.by_severity || {}).map(([name, value]) => ({ name, value }))
  const killChainData = killChain.slice(0, 8)

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white">SOC Overview</h1>
          <p className="text-sm text-soc-muted mt-0.5">Real-time security posture</p>
        </div>
        <div className="flex items-center gap-2">
          {[24, 48, 168].map(h => (
            <button
              key={h}
              onClick={() => setHours(h)}
              className={`px-3 py-1.5 text-xs rounded-md transition-colors ${
                hours === h ? 'bg-soc-accent text-white' : 'bg-soc-surface2 text-soc-muted hover:text-soc-text'
              }`}
            >
              {h === 168 ? '7d' : `${h}h`}
            </button>
          ))}
        </div>
      </div>

      {/* Stat cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          title="Total Events"
          value={events.total?.toLocaleString() || '0'}
          subtitle={`${events.eps || 0} EPS avg`}
          icon={Activity}
          color="blue"
          trend={events.trend_pct}
        />
        <StatCard
          title="Open Alerts"
          value={alerts.open || 0}
          subtitle={`${alerts.critical_and_high || 0} critical/high`}
          icon={Bell}
          color={alerts.critical_and_high > 0 ? 'red' : 'orange'}
        />
        <StatCard
          title="Open Cases"
          value={cases.open || 0}
          subtitle={cases.sla_breached > 0 ? `${cases.sla_breached} SLA breached` : 'All within SLA'}
          icon={FolderOpen}
          color={cases.sla_breached > 0 ? 'red' : 'green'}
        />
        <StatCard
          title="IOC Matches"
          value={alerts.ioc_matches || 0}
          subtitle="events matched threat intel"
          icon={Shield}
          color="purple"
        />
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-3 gap-4">
        {/* Event timeline */}
        <div className="card p-4 col-span-2">
          <h3 className="text-sm font-semibold text-soc-text mb-4">Event Volume</h3>
          <ResponsiveContainer width="100%" height={180}>
            <AreaChart data={timeline}>
              <defs>
                <linearGradient id="evGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3}/>
                  <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1f2d45" />
              <XAxis dataKey="hour" tick={{ fill: '#6b7280', fontSize: 10 }} tickLine={false} />
              <YAxis tick={{ fill: '#6b7280', fontSize: 10 }} tickLine={false} axisLine={false} />
              <Tooltip
                contentStyle={{ background: '#111827', border: '1px solid #1f2d45', borderRadius: 6 }}
                labelStyle={{ color: '#e2e8f0' }}
                itemStyle={{ color: '#3b82f6' }}
              />
              <Area type="monotone" dataKey="count" stroke="#3b82f6" fill="url(#evGrad)" strokeWidth={2} dot={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Alert severity donut */}
        <div className="card p-4">
          <h3 className="text-sm font-semibold text-soc-text mb-4">Alerts by Severity</h3>
          {sevData.length > 0 ? (
            <ResponsiveContainer width="100%" height={150}>
              <PieChart>
                <Pie data={sevData} cx="50%" cy="50%" innerRadius={40} outerRadius={65}
                  dataKey="value" nameKey="name" paddingAngle={2}>
                  {sevData.map((entry: any) => (
                    <Cell key={entry.name} fill={SEV_COLORS[entry.name] || '#6b7280'} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ background: '#111827', border: '1px solid #1f2d45', borderRadius: 6 }}
                  itemStyle={{ color: '#e2e8f0' }}
                />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-36 flex items-center justify-center text-soc-muted text-sm">No alerts</div>
          )}
          <div className="grid grid-cols-2 gap-1 mt-2">
            {Object.entries(SEV_COLORS).map(([sev, color]) => (
              <div key={sev} className="flex items-center gap-1.5">
                <div className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: color }} />
                <span className="text-xs text-soc-muted capitalize">{sev}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Bottom row */}
      <div className="grid grid-cols-3 gap-4">
        {/* Top rules */}
        <div className="card p-4">
          <h3 className="text-sm font-semibold text-soc-text mb-3">Top Alert Rules</h3>
          <div className="space-y-2">
            {topRules.length === 0 && (
              <div className="text-xs text-soc-muted py-4 text-center">No alerts yet</div>
            )}
            {topRules.map((r: any, i: number) => (
              <div key={i} className="flex items-center gap-2">
                <span className="text-xs text-soc-muted w-4">{i + 1}</span>
                <div className="flex-1 min-w-0">
                  <div className="text-xs text-soc-text truncate">{r.rule_name}</div>
                </div>
                <span className="text-xs font-bold text-soc-accent">{r.count}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Kill chain */}
        <div className="card p-4">
          <h3 className="text-sm font-semibold text-soc-text mb-3">Kill Chain Activity</h3>
          {killChainData.length > 0 ? (
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={killChainData} layout="vertical">
                <XAxis type="number" tick={{ fill: '#6b7280', fontSize: 10 }} tickLine={false} />
                <YAxis type="category" dataKey="kill_chain_stage" tick={{ fill: '#6b7280', fontSize: 9 }}
                  width={100} tickLine={false} />
                <Tooltip
                  contentStyle={{ background: '#111827', border: '1px solid #1f2d45', borderRadius: 6 }}
                  itemStyle={{ color: '#f97316' }}
                />
                <Bar dataKey="count" fill="#f97316" radius={[0, 3, 3, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <div className="h-36 flex items-center justify-center text-soc-muted text-sm">No kill chain data</div>
          )}
        </div>

        {/* Log source health */}
        <div className="card p-4">
          <h3 className="text-sm font-semibold text-soc-text mb-3">Log Source Health</h3>
          <div className="space-y-2">
            {logSources.length === 0 && (
              <div className="text-xs text-soc-muted py-4 text-center">Awaiting log sources</div>
            )}
            {logSources.map((s: any, i: number) => (
              <div key={i} className="flex items-center gap-2">
                <div className={`w-2 h-2 rounded-full flex-shrink-0 ${
                  s.status === 'healthy' ? 'bg-green-400' : 'bg-yellow-400'
                }`} />
                <div className="flex-1 min-w-0">
                  <div className="text-xs text-soc-text truncate">{s.log_source}</div>
                  <div className="text-xs text-soc-muted">{s.count?.toLocaleString()} events</div>
                </div>
                <span className={`text-xs ${s.status === 'healthy' ? 'text-green-400' : 'text-yellow-400'}`}>
                  {s.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Top hosts */}
      {topHosts.length > 0 && (
        <div className="card p-4">
          <h3 className="text-sm font-semibold text-soc-text mb-3">Top Source Hosts (by event volume)</h3>
          <ResponsiveContainer width="100%" height={120}>
            <BarChart data={topHosts.slice(0, 8)}>
              <XAxis dataKey="host_name" tick={{ fill: '#6b7280', fontSize: 10 }} tickLine={false} />
              <YAxis tick={{ fill: '#6b7280', fontSize: 10 }} tickLine={false} axisLine={false} />
              <Tooltip
                contentStyle={{ background: '#111827', border: '1px solid #1f2d45', borderRadius: 6 }}
                itemStyle={{ color: '#3b82f6' }}
              />
              <Bar dataKey="count" fill="#3b82f6" radius={[3, 3, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}
