import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { FileCode, Search, Plus, X, Play } from 'lucide-react'
import AlertBadge from '../components/AlertBadge'
import { getRules, getRule, createRule, updateRule, deleteRule } from '../api/client'

const DEFAULT_RULE = `title: Example Detection Rule
id: 00000000-0000-0000-0000-000000000001
status: experimental
description: Detects suspicious PowerShell execution
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\\\powershell.exe'
    CommandLine|contains:
      - '-enc '
      - '-encodedcommand'
      - 'downloadstring'
  condition: selection
falsepositives:
  - Legitimate admin scripts
level: high
tags:
  - attack.execution
  - attack.t1059.001
`

export default function Rules() {
  const qc = useQueryClient()
  const [selected, setSelected] = useState<string | null>(null)
  const [showCreate, setShowCreate] = useState(false)
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [newYaml, setNewYaml] = useState(DEFAULT_RULE)
  const [newName, setNewName] = useState('')
  const [newSeverity, setNewSeverity] = useState('medium')
  const [newStatus, setNewStatus] = useState('production')

  const { data, isLoading } = useQuery({
    queryKey: ['rules', search, statusFilter],
    queryFn: () => getRules({ search, status: statusFilter, limit: 500 }),
    refetchInterval: 60_000,
  })

  const { data: detail } = useQuery({
    queryKey: ['rule', selected],
    queryFn: () => getRule(selected!),
    enabled: !!selected,
  })

  const createMut = useMutation({
    mutationFn: () => createRule({ name: newName, rule_yaml: newYaml, severity: newSeverity, status: newStatus }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['rules'] }); setShowCreate(false); setNewYaml(DEFAULT_RULE); setNewName('') },
  })

  const toggleMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) => updateRule(id, { status }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['rules'] }); qc.invalidateQueries({ queryKey: ['rule', selected] }) },
  })

  const deleteMut = useMutation({
    mutationFn: (id: string) => deleteRule(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['rules'] }); setSelected(null) },
  })

  const rules = (data as any)?.rules || []
  const total = (data as any)?.total || 0
  const d = detail as any

  return (
    <div className="flex h-full">
      {/* Rule list */}
      <div className="flex-1 flex flex-col min-w-0">
        <div className="px-6 py-4 border-b border-soc-border">
          <div className="flex items-center justify-between mb-3">
            <h1 className="text-lg font-bold text-white">
              Detection Rules <span className="text-soc-muted text-sm font-normal ml-2">{total}</span>
            </h1>
            <button onClick={() => setShowCreate(true)} className="btn-primary flex items-center gap-1.5">
              <Plus className="w-4 h-4" /> New Rule
            </button>
          </div>
          <div className="flex gap-2">
            <div className="relative flex-1 max-w-xs">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-soc-muted" />
              <input
                value={search} onChange={e => setSearch(e.target.value)}
                placeholder="Search rules..."
                className="w-full pl-8 pr-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text placeholder-soc-muted focus:outline-none focus:border-soc-accent"
              />
            </div>
            <select
              value={statusFilter} onChange={e => setStatusFilter(e.target.value)}
              className="px-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text focus:outline-none"
            >
              <option value="">All statuses</option>
              <option value="production">Production</option>
              <option value="draft">Draft</option>
              <option value="deprecated">Deprecated</option>
            </select>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto">
          <table className="w-full">
            <thead className="sticky top-0 bg-soc-surface z-10">
              <tr>
                {['Severity', 'Rule Name', 'Source', 'Triggers', 'Status'].map(h => (
                  <th key={h} className="table-header">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rules.map((r: any) => (
                <tr
                  key={r.rule_id}
                  onClick={() => setSelected(r.rule_id)}
                  className={`table-row ${selected === r.rule_id ? 'bg-soc-surface2' : ''}`}
                >
                  <td className="table-cell"><AlertBadge value={r.severity} /></td>
                  <td className="table-cell">
                    <div className="text-sm text-soc-text font-medium">{r.name}</div>
                    {r.mitre_technique_ids?.length > 0 && (
                      <div className="flex gap-1 mt-0.5">
                        {r.mitre_technique_ids.slice(0, 3).map((t: string) => (
                          <span key={t} className="text-xs text-soc-accent font-mono">{t.toUpperCase()}</span>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="table-cell">
                    <span className="text-xs px-2 py-0.5 bg-soc-surface2 border border-soc-border rounded text-soc-muted">
                      {r.source || 'sigma'}
                    </span>
                  </td>
                  <td className="table-cell text-sm text-soc-text">{r.trigger_count || 0}</td>
                  <td className="table-cell">
                    <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${
                      r.status === 'production' ? 'bg-green-950 text-green-400 border border-green-800'
                      : r.status === 'draft' ? 'bg-yellow-950 text-yellow-400 border border-yellow-800'
                      : 'bg-gray-900 text-gray-500 border border-gray-700'
                    }`}>
                      {r.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rules.length === 0 && !isLoading && (
            <div className="p-12 text-center">
              <FileCode className="w-10 h-10 text-soc-muted mx-auto mb-3 opacity-40" />
              <div className="text-soc-muted">No rules found</div>
            </div>
          )}
        </div>
      </div>

      {/* Detail panel */}
      {selected && d && (
        <div className="w-96 flex-shrink-0 border-l border-soc-border bg-soc-surface overflow-y-auto">
          <div className="sticky top-0 bg-soc-surface border-b border-soc-border px-4 py-3 flex items-center justify-between">
            <span className="text-sm font-semibold text-white">Rule Detail</span>
            <button onClick={() => setSelected(null)} className="text-soc-muted hover:text-soc-text">
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="p-4 space-y-4">
            <div>
              <AlertBadge value={d.severity} />
              <h3 className="text-sm font-semibold text-white mt-2">{d.name}</h3>
              {d.description && <p className="text-xs text-soc-muted mt-1">{d.description}</p>}
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs">
              {[['Triggers', d.trigger_count], ['Source', d.source], ['Last fired', d.last_triggered?.slice(0, 16) || 'Never']].map(([k, v]) => (
                <div key={k}><div className="text-soc-muted">{k}</div><div className="text-soc-text">{v}</div></div>
              ))}
            </div>
            {d.mitre_technique_ids?.length > 0 && (
              <div>
                <div className="text-xs text-soc-muted mb-1">MITRE Techniques</div>
                <div className="flex flex-wrap gap-1">
                  {d.mitre_technique_ids.map((t: string) => (
                    <span key={t} className="text-xs px-2 py-0.5 bg-soc-surface2 border border-soc-border rounded font-mono text-soc-accent">
                      {t.replace('attack.', '').toUpperCase()}
                    </span>
                  ))}
                </div>
              </div>
            )}
            <div className="flex gap-2">
              <button
                onClick={() => toggleMut.mutate({ id: d.rule_id, status: d.status === 'production' ? 'deprecated' : 'production' })}
                className={`flex-1 text-xs py-2 rounded-md border transition-colors ${
                  d.status === 'production'
                    ? 'bg-red-950/60 border-red-800/60 text-red-300 hover:bg-red-950'
                    : 'bg-green-950/60 border-green-800/60 text-green-300 hover:bg-green-950'
                }`}
              >
                {d.status === 'production' ? 'Disable Rule' : 'Enable Rule'}
              </button>
              <button
                onClick={() => window.confirm('Delete this rule?') && deleteMut.mutate(d.rule_id)}
                className="px-3 py-2 bg-soc-surface2 border border-soc-border text-soc-muted rounded-md text-xs hover:text-severity-critical transition-colors"
              >
                Delete
              </button>
            </div>
            {d.rule_yaml && (
              <div>
                <div className="text-xs text-soc-muted mb-1">Rule YAML</div>
                <pre className="text-xs bg-soc-surface2 p-3 rounded overflow-x-auto text-green-300/80 max-h-64 overflow-y-auto">
                  {d.rule_yaml}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Create rule modal */}
      {showCreate && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50 p-4">
          <div className="card w-full max-w-2xl max-h-[90vh] flex flex-col">
            <div className="flex items-center justify-between px-6 py-4 border-b border-soc-border">
              <h2 className="font-semibold text-white">Create Detection Rule</h2>
              <button onClick={() => setShowCreate(false)} className="text-soc-muted hover:text-soc-text">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-6 space-y-4 overflow-y-auto flex-1">
              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-1">
                  <label className="block text-xs text-soc-muted mb-1">Name</label>
                  <input value={newName} onChange={e => setNewName(e.target.value)}
                    placeholder="Rule name"
                    className="w-full px-3 py-2 bg-soc-surface2 border border-soc-border rounded text-sm text-soc-text focus:outline-none focus:border-soc-accent" />
                </div>
                <div>
                  <label className="block text-xs text-soc-muted mb-1">Severity</label>
                  <select value={newSeverity} onChange={e => setNewSeverity(e.target.value)}
                    className="w-full px-3 py-2 bg-soc-surface2 border border-soc-border rounded text-sm text-soc-text focus:outline-none">
                    {['low','medium','high','critical'].map(s => <option key={s} value={s}>{s}</option>)}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-soc-muted mb-1">Status</label>
                  <select value={newStatus} onChange={e => setNewStatus(e.target.value)}
                    className="w-full px-3 py-2 bg-soc-surface2 border border-soc-border rounded text-sm text-soc-text focus:outline-none">
                    <option value="production">Production</option>
                    <option value="draft">Draft</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-xs text-soc-muted mb-1">Sigma Rule YAML</label>
                <textarea
                  value={newYaml} onChange={e => setNewYaml(e.target.value)}
                  className="w-full h-72 px-3 py-2 bg-soc-surface2 border border-soc-border rounded text-xs font-mono text-green-300 focus:outline-none focus:border-soc-accent resize-none"
                />
              </div>
            </div>
            <div className="px-6 py-4 border-t border-soc-border flex gap-3 justify-end">
              <button onClick={() => setShowCreate(false)} className="btn-ghost">Cancel</button>
              <button onClick={() => createMut.mutate()} disabled={createMut.isPending} className="btn-primary">
                {createMut.isPending ? 'Creating...' : 'Create Rule'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
