import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Server, Search } from 'lucide-react'
import { getAssets, getAssetSummary } from '../api/client'
import StatCard from '../components/StatCard'

const CRIT_LABELS: Record<number, string> = {
  1: 'Crown Jewel', 2: 'Business Critical', 3: 'Standard',
  4: 'Low Value', 5: 'Test/Dev',
}
const CRIT_COLORS: Record<number, string> = {
  1: 'text-severity-critical', 2: 'text-severity-high',
  3: 'text-severity-medium', 4: 'text-severity-low', 5: 'text-soc-muted',
}

export default function Assets() {
  const [search, setSearch] = useState('')
  const [criticality, setCriticality] = useState('')

  const { data, isLoading } = useQuery({
    queryKey: ['assets', search, criticality],
    queryFn: () => getAssets({ search, criticality: criticality || undefined }),
    refetchInterval: 60_000,
  })

  const { data: summary } = useQuery({
    queryKey: ['asset-summary'],
    queryFn: getAssetSummary,
    refetchInterval: 60_000,
  })

  const assets = (data as any)?.assets || []
  const s = (summary as any) || {}

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold text-white">Asset Inventory</h1>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-4 gap-4">
        <StatCard title="Total Assets" value={s.total || 0} icon={Server} color="blue" />
        <StatCard title="Crown Jewels" value={s.by_criticality?.['1'] || 0} icon={Server} color="red" />
        <StatCard title="EDR Coverage" value={`${s.by_edr_status?.healthy || 0}`}
          subtitle={`of ${s.total || 0} monitored`} icon={Server} color="green" />
        <StatCard title="Silent (24h)" value={s.silent_24h || 0}
          subtitle="no events received" icon={Server} color="orange" />
      </div>

      {/* Filters */}
      <div className="flex gap-2">
        <div className="relative max-w-xs">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-soc-muted" />
          <input
            value={search} onChange={e => setSearch(e.target.value)}
            placeholder="Search assets..."
            className="pl-8 pr-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text placeholder-soc-muted focus:outline-none focus:border-soc-accent"
          />
        </div>
        <select
          value={criticality} onChange={e => setCriticality(e.target.value)}
          className="px-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text focus:outline-none"
        >
          <option value="">All criticalities</option>
          {Object.entries(CRIT_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
      </div>

      {/* Table */}
      <div className="card overflow-hidden">
        <table className="w-full">
          <thead>
            <tr className="border-b border-soc-border">
              {['Hostname', 'IP Addresses', 'OS', 'Criticality', 'Owner', 'EDR', 'Last Seen'].map(h => (
                <th key={h} className="table-header">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {assets.length === 0 && !isLoading ? (
              <tr>
                <td colSpan={7} className="py-12 text-center text-soc-muted text-sm">
                  <Server className="w-10 h-10 mx-auto mb-3 opacity-40" />
                  No assets found — they auto-populate as events arrive
                </td>
              </tr>
            ) : assets.map((a: any) => (
              <tr key={a.asset_id} className="table-row">
                <td className="table-cell">
                  <div className="text-sm text-soc-text font-medium font-mono">{a.hostname || '—'}</div>
                  <div className="text-xs text-soc-muted">{a.business_unit || ''}</div>
                </td>
                <td className="table-cell">
                  <div className="flex flex-wrap gap-1">
                    {(a.ip_addresses || []).slice(0, 3).map((ip: string) => (
                      <span key={ip} className="text-xs font-mono text-soc-muted">{ip}</span>
                    ))}
                  </div>
                </td>
                <td className="table-cell text-xs text-soc-muted">
                  {a.os_name ? `${a.os_name} ${a.os_version || ''}` : '—'}
                </td>
                <td className="table-cell">
                  <span className={`text-xs font-medium ${CRIT_COLORS[a.criticality] || 'text-soc-muted'}`}>
                    T{a.criticality} — {CRIT_LABELS[a.criticality] || '—'}
                  </span>
                </td>
                <td className="table-cell text-xs text-soc-muted">{a.owner || '—'}</td>
                <td className="table-cell">
                  <div className="flex items-center gap-1.5">
                    <div className={`w-2 h-2 rounded-full ${
                      a.edr_status === 'healthy' ? 'bg-green-400'
                      : a.edr_status === 'unknown' ? 'bg-gray-500'
                      : 'bg-yellow-400'
                    }`} />
                    <span className="text-xs text-soc-muted">{a.edr_status}</span>
                  </div>
                </td>
                <td className="table-cell text-xs text-soc-muted">
                  {a.last_seen ? new Date(a.last_seen).toLocaleDateString() : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
