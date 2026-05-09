import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Shield, Search, Filter, ChevronDown, X, ExternalLink } from 'lucide-react'
import AlertBadge from '../components/AlertBadge'
import { getAlerts, getAlert, updateAlert, suppressAlert, escalateAlert } from '../api/client'
import { formatDistanceToNow } from 'date-fns'

export default function Alerts() {
  const qc = useQueryClient()
  const [selected, setSelected] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')

  const { data, isLoading } = useQuery({
    queryKey: ['alerts', search, statusFilter, severityFilter],
    queryFn: () => getAlerts({ search, status: statusFilter, severity_label: severityFilter, limit: 200 }),
    refetchInterval: 15_000,
  })

  const { data: detail } = useQuery({
    queryKey: ['alert', selected],
    queryFn: () => getAlert(selected!),
    enabled: !!selected,
  })

  const updateMut = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Record<string, unknown> }) => updateAlert(id, data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['alerts'] }),
  })

  const suppressMut = useMutation({
    mutationFn: (id: string) => suppressAlert(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['alerts'] }); setSelected(null) },
  })

  const escalateMut = useMutation({
    mutationFn: (id: string) => escalateAlert(id, {}),
    onSuccess: (d: any) => {
      qc.invalidateQueries({ queryKey: ['alerts'] })
      alert(`Case created: ${d.case_id}`)
    },
  })

  const alerts = (data as any)?.alerts || []
  const total = (data as any)?.total || 0
  const d = detail as any

  return (
    <div className="flex h-full">
      {/* Alert list */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Toolbar */}
        <div className="px-6 py-4 border-b border-soc-border">
          <div className="flex items-center justify-between mb-3">
            <h1 className="text-lg font-bold text-white">
              Alerts <span className="text-soc-muted font-normal text-sm ml-2">{total} total</span>
            </h1>
          </div>
          <div className="flex gap-2">
            <div className="relative flex-1 max-w-xs">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-soc-muted" />
              <input
                value={search} onChange={e => setSearch(e.target.value)}
                placeholder="Search alerts..."
                className="w-full pl-8 pr-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text placeholder-soc-muted focus:outline-none focus:border-soc-accent"
              />
            </div>
            <select
              value={statusFilter} onChange={e => setStatusFilter(e.target.value)}
              className="px-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text focus:outline-none"
            >
              <option value="">All statuses</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
            </select>
            <select
              value={severityFilter} onChange={e => setSeverityFilter(e.target.value)}
              className="px-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text focus:outline-none"
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
        </div>

        {/* Table */}
        <div className="flex-1 overflow-y-auto">
          {isLoading ? (
            <div className="p-6 text-soc-muted text-sm">Loading alerts...</div>
          ) : alerts.length === 0 ? (
            <div className="p-12 text-center">
              <Shield className="w-10 h-10 text-soc-muted mx-auto mb-3 opacity-40" />
              <div className="text-soc-muted">No alerts found</div>
              <div className="text-xs text-soc-muted mt-1">Send some logs to generate alerts</div>
            </div>
          ) : (
            <table className="w-full">
              <thead className="sticky top-0 bg-soc-surface z-10">
                <tr>
                  {['Severity', 'Alert', 'Entity', 'Risk', 'Status', 'Time'].map(h => (
                    <th key={h} className="table-header">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {alerts.map((a: any) => (
                  <tr
                    key={a.alert_id}
                    onClick={() => setSelected(a.alert_id)}
                    className={`table-row ${selected === a.alert_id ? 'bg-soc-surface2' : ''}`}
                  >
                    <td className="table-cell"><AlertBadge value={a.severity_label} /></td>
                    <td className="table-cell">
                      <div className="text-sm text-soc-text font-medium truncate max-w-xs">{a.rule_name}</div>
                      {a.count > 1 && <div className="text-xs text-soc-muted">{a.count}x</div>}
                    </td>
                    <td className="table-cell text-xs text-soc-muted font-mono">{a.entity || '—'}</td>
                    <td className="table-cell">
                      <div className="flex items-center gap-1.5">
                        <div className="w-16 h-1.5 bg-soc-surface2 rounded-full overflow-hidden">
                          <div
                            className="h-full rounded-full"
                            style={{
                              width: `${a.risk_score}%`,
                              background: a.risk_score >= 70 ? '#ef4444' : a.risk_score >= 40 ? '#f97316' : '#22c55e'
                            }}
                          />
                        </div>
                        <span className="text-xs text-soc-muted">{a.risk_score}</span>
                      </div>
                    </td>
                    <td className="table-cell"><AlertBadge value={a.status} /></td>
                    <td className="table-cell text-xs text-soc-muted">
                      {formatDistanceToNow(new Date(a.first_seen), { addSuffix: true })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Detail panel */}
      {selected && d && (
        <div className="w-96 flex-shrink-0 border-l border-soc-border bg-soc-surface overflow-y-auto">
          <div className="sticky top-0 bg-soc-surface border-b border-soc-border px-4 py-3 flex items-center justify-between">
            <span className="text-sm font-semibold text-white">Alert Detail</span>
            <button onClick={() => setSelected(null)} className="text-soc-muted hover:text-soc-text">
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="p-4 space-y-4">
            {/* Title + severity */}
            <div>
              <AlertBadge value={d.severity_label} />
              <h3 className="text-sm font-semibold text-white mt-2">{d.rule_name}</h3>
              {d.description && <p className="text-xs text-soc-muted mt-1">{d.description}</p>}
            </div>

            {/* Metadata grid */}
            <div className="grid grid-cols-2 gap-3">
              {[
                ['Risk Score', `${d.risk_score}/100`],
                ['Status', d.status],
                ['Entity', d.entity || '—'],
                ['Host', d.host_name || '—'],
                ['User', d.user || '—'],
                ['Source IP', d.src_ip || '—'],
                ['Kill Chain', d.kill_chain_stage || '—'],
                ['Count', d.count],
              ].map(([k, v]) => (
                <div key={k}>
                  <div className="text-xs text-soc-muted">{k}</div>
                  <div className="text-xs text-soc-text font-mono mt-0.5 truncate">{v}</div>
                </div>
              ))}
            </div>

            {/* MITRE */}
            {d.mitre_technique_ids?.length > 0 && (
              <div>
                <div className="text-xs text-soc-muted mb-1.5">MITRE ATT&CK</div>
                <div className="flex flex-wrap gap-1">
                  {d.mitre_technique_ids.map((t: string) => (
                    <span key={t} className="text-xs px-2 py-0.5 bg-soc-surface2 border border-soc-border rounded font-mono text-soc-accent">
                      {t.replace('attack.', '').toUpperCase()}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {/* Actions */}
            <div className="space-y-2 pt-2 border-t border-soc-border">
              <div className="text-xs text-soc-muted uppercase tracking-wider mb-2">Actions</div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  onClick={() => updateMut.mutate({ id: d.alert_id, data: { status: 'investigating', assigned_to: JSON.parse(localStorage.getItem('apex_user') || '{}').username } })}
                  className="btn-primary text-xs py-2"
                >
                  Assign to me
                </button>
                <button
                  onClick={() => escalateMut.mutate(d.alert_id)}
                  className="px-3 py-2 bg-orange-950/60 border border-orange-800/60 text-orange-300 rounded-md text-xs hover:bg-orange-950 transition-colors"
                >
                  Open Case
                </button>
                <button
                  onClick={() => updateMut.mutate({ id: d.alert_id, data: { status: 'resolved', disposition: 'true_positive' } })}
                  className="px-3 py-2 bg-green-950/60 border border-green-800/60 text-green-300 rounded-md text-xs hover:bg-green-950 transition-colors"
                >
                  True Positive
                </button>
                <button
                  onClick={() => suppressMut.mutate(d.alert_id)}
                  className="px-3 py-2 bg-soc-surface2 border border-soc-border text-soc-muted rounded-md text-xs hover:text-severity-critical transition-colors"
                >
                  Suppress
                </button>
              </div>
            </div>

            {/* Related events */}
            {d.related_events?.length > 0 && (
              <div className="pt-2 border-t border-soc-border">
                <div className="text-xs text-soc-muted uppercase tracking-wider mb-2">
                  Related Events ({d.related_events.length})
                </div>
                <div className="space-y-1 max-h-48 overflow-y-auto">
                  {d.related_events.map((e: any) => (
                    <div key={e.event_id} className="text-xs bg-soc-surface2 rounded p-2">
                      <div className="flex items-center gap-2 mb-1">
                        <AlertBadge value={e.severity_label || 'info'} />
                        <span className="text-soc-muted">{e.event_type}</span>
                      </div>
                      <div className="font-mono text-soc-muted truncate">{e.raw_log?.slice(0, 80)}...</div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
