import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FolderOpen, Plus, X, Clock, CheckCircle2 } from 'lucide-react'
import AlertBadge from '../components/AlertBadge'
import { getCases, getCase, updateCase, addCaseNote, closeCase } from '../api/client'
import { formatDistanceToNow, format } from 'date-fns'

export default function Cases() {
  const qc = useQueryClient()
  const [selected, setSelected] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState('open')
  const [newNote, setNewNote] = useState('')

  const { data, isLoading } = useQuery({
    queryKey: ['cases', statusFilter],
    queryFn: () => getCases({ status: statusFilter }),
    refetchInterval: 30_000,
  })

  const { data: detail } = useQuery({
    queryKey: ['case', selected],
    queryFn: () => getCase(selected!),
    enabled: !!selected,
    refetchInterval: 15_000,
  })

  const noteMut = useMutation({
    mutationFn: ({ id, text }: { id: string; text: string }) => addCaseNote(id, text),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['case', selected] }); setNewNote('') },
  })

  const closeMut = useMutation({
    mutationFn: ({ id, disp }: { id: string; disp: string }) => closeCase(id, disp),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['cases'] }); qc.invalidateQueries({ queryKey: ['case', selected] }) },
  })

  const updateMut = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Record<string, unknown> }) => updateCase(id, data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['case', selected] }),
  })

  const cases = (data as any)?.cases || []
  const d = detail as any

  const SLA_COLOR: Record<string, string> = {
    ok: 'text-green-400', at_risk: 'text-yellow-400', breached: 'text-severity-critical',
  }

  return (
    <div className="flex h-full">
      {/* Case list */}
      <div className="flex-1 flex flex-col min-w-0">
        <div className="px-6 py-4 border-b border-soc-border">
          <div className="flex items-center justify-between">
            <h1 className="text-lg font-bold text-white">Cases</h1>
            <div className="flex gap-2">
              {['open', 'investigating', 'closed'].map(s => (
                <button
                  key={s}
                  onClick={() => setStatusFilter(s)}
                  className={`px-3 py-1.5 text-xs rounded-md capitalize transition-colors ${
                    statusFilter === s
                      ? 'bg-soc-accent text-white'
                      : 'bg-soc-surface2 text-soc-muted hover:text-soc-text'
                  }`}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto">
          {cases.length === 0 && !isLoading ? (
            <div className="p-12 text-center">
              <FolderOpen className="w-10 h-10 text-soc-muted mx-auto mb-3 opacity-40" />
              <div className="text-soc-muted">No {statusFilter} cases</div>
              <div className="text-xs text-soc-muted mt-1">Escalate an alert to create a case</div>
            </div>
          ) : (
            <table className="w-full">
              <thead className="sticky top-0 bg-soc-surface z-10">
                <tr>
                  {['Severity', 'Title', 'Assigned', 'SLA', 'Created'].map(h => (
                    <th key={h} className="table-header">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {cases.map((c: any) => (
                  <tr
                    key={c.case_id}
                    onClick={() => setSelected(c.case_id)}
                    className={`table-row ${selected === c.case_id ? 'bg-soc-surface2' : ''}`}
                  >
                    <td className="table-cell"><AlertBadge value={c.severity} /></td>
                    <td className="table-cell">
                      <div className="text-sm text-soc-text font-medium">{c.title}</div>
                      <div className="text-xs text-soc-muted">{c.case_id.slice(0, 8)}</div>
                    </td>
                    <td className="table-cell text-xs text-soc-muted">{c.assigned_to || '—'}</td>
                    <td className="table-cell text-xs">
                      <Clock className="w-3 h-3 inline mr-1" />
                      <span>{c.sla_hours}h SLA</span>
                    </td>
                    <td className="table-cell text-xs text-soc-muted">
                      {formatDistanceToNow(new Date(c.created_at), { addSuffix: true })}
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
            <span className="text-sm font-semibold text-white">Case Detail</span>
            <button onClick={() => setSelected(null)} className="text-soc-muted hover:text-soc-text">
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="p-4 space-y-4">
            {/* Header */}
            <div>
              <div className="flex items-center gap-2 mb-1">
                <AlertBadge value={d.severity} />
                <AlertBadge value={d.status} />
              </div>
              <h3 className="text-sm font-semibold text-white">{d.title}</h3>
              {d.description && <p className="text-xs text-soc-muted mt-1">{d.description}</p>}
            </div>

            {/* SLA */}
            <div className="flex items-center justify-between p-3 bg-soc-surface2 rounded-lg">
              <div>
                <div className="text-xs text-soc-muted">SLA Deadline</div>
                <div className="text-xs text-soc-text mt-0.5">
                  {d.sla_deadline ? format(new Date(d.sla_deadline), 'MMM d, HH:mm') : '—'}
                </div>
              </div>
              <div className={`text-xs font-bold ${SLA_COLOR[d.sla_status] || 'text-soc-muted'}`}>
                {d.sla_status?.toUpperCase()}
                <div className="text-soc-muted font-normal">
                  {d.sla_remaining_hours > 0 ? `${d.sla_remaining_hours}h left` : 'breached'}
                </div>
              </div>
            </div>

            {/* Meta */}
            <div className="grid grid-cols-2 gap-2 text-xs">
              {[['Assigned', d.assigned_to || '—'], ['Created', formatDistanceToNow(new Date(d.created_at), { addSuffix: true })]].map(([k, v]) => (
                <div key={k}><div className="text-soc-muted">{k}</div><div className="text-soc-text">{v}</div></div>
              ))}
            </div>

            {/* Quick assign */}
            <div className="flex gap-2">
              <button
                onClick={() => updateMut.mutate({ id: d.case_id, data: { assigned_to: JSON.parse(localStorage.getItem('apex_user') || '{}').username } })}
                className="flex-1 btn-primary text-xs py-2"
              >
                Assign to me
              </button>
              {d.status !== 'closed' && (
                <button
                  onClick={() => closeMut.mutate({ id: d.case_id, disp: 'resolved' })}
                  className="flex-1 px-3 py-2 bg-green-950/60 border border-green-800/60 text-green-300 rounded-md text-xs"
                >
                  Close Case
                </button>
              )}
            </div>

            {/* Notes */}
            <div className="pt-2 border-t border-soc-border">
              <div className="text-xs text-soc-muted uppercase tracking-wider mb-2">
                Notes ({d.notes?.length || 0})
              </div>
              <div className="space-y-2 max-h-48 overflow-y-auto mb-2">
                {(d.notes || []).map((n: any) => (
                  <div key={n.id} className="bg-soc-surface2 rounded p-2">
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-xs font-medium text-soc-accent">{n.author}</span>
                      <span className="text-xs text-soc-muted">
                        {formatDistanceToNow(new Date(n.ts), { addSuffix: true })}
                      </span>
                    </div>
                    <div className="text-xs text-soc-text">{n.text}</div>
                  </div>
                ))}
              </div>
              <div className="flex gap-2">
                <input
                  value={newNote} onChange={e => setNewNote(e.target.value)}
                  placeholder="Add a note..."
                  className="flex-1 px-2 py-1.5 bg-soc-surface2 border border-soc-border rounded text-xs text-soc-text placeholder-soc-muted focus:outline-none focus:border-soc-accent"
                  onKeyDown={e => e.key === 'Enter' && newNote && noteMut.mutate({ id: d.case_id, text: newNote })}
                />
                <button
                  onClick={() => newNote && noteMut.mutate({ id: d.case_id, text: newNote })}
                  className="px-3 py-1.5 bg-soc-accent text-white rounded text-xs hover:bg-blue-600 transition-colors"
                >
                  Add
                </button>
              </div>
            </div>

            {/* Linked alerts */}
            {d.alerts?.length > 0 && (
              <div className="pt-2 border-t border-soc-border">
                <div className="text-xs text-soc-muted uppercase tracking-wider mb-2">
                  Linked Alerts ({d.alerts.length})
                </div>
                <div className="space-y-1">
                  {d.alerts.map((a: any) => (
                    <div key={a.alert_id} className="flex items-center gap-2 text-xs bg-soc-surface2 rounded p-2">
                      <AlertBadge value={a.severity_label} />
                      <span className="text-soc-text flex-1 truncate">{a.rule_name}</span>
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
