import { useState, useEffect, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Activity, Search, Pause, Play } from 'lucide-react'
import AlertBadge from '../components/AlertBadge'
import { getEvents, createEventStream } from '../api/client'
import { format } from 'date-fns'

const MAX_LIVE_EVENTS = 500

export default function Events() {
  const [search, setSearch] = useState('')
  const [eventType, setEventType] = useState('')
  const [severityMin, setSeverityMin] = useState(0)
  const [liveEvents, setLiveEvents] = useState<any[]>([])
  const [paused, setPaused] = useState(false)
  const [expanded, setExpanded] = useState<string | null>(null)
  const [mode, setMode] = useState<'live' | 'search'>('live')
  const pausedRef = useRef(paused)
  pausedRef.current = paused

  // Historical query
  const { data, isLoading } = useQuery({
    queryKey: ['events', search, eventType, severityMin],
    queryFn: () => getEvents({ search, event_type: eventType, severity_min: severityMin, limit: 200 }),
    enabled: mode === 'search',
  })

  // Live stream
  useEffect(() => {
    if (mode !== 'live') return
    const cleanup = createEventStream((event) => {
      if (pausedRef.current) return
      setLiveEvents(prev => [event, ...prev].slice(0, MAX_LIVE_EVENTS))
    })
    return cleanup
  }, [mode])

  const displayEvents = mode === 'live' ? liveEvents : ((data as any)?.events || [])

  const SEV_ROW: Record<string, string> = {
    critical: 'border-l-2 border-severity-critical bg-red-950/10',
    high:     'border-l-2 border-severity-high bg-orange-950/10',
    medium:   'border-l-2 border-severity-medium',
    low:      '',
    info:     '',
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="px-6 py-4 border-b border-soc-border">
        <div className="flex items-center justify-between mb-3">
          <div className="flex items-center gap-3">
            <h1 className="text-lg font-bold text-white">Event Stream</h1>
            {mode === 'live' && !paused && (
              <div className="flex items-center gap-1.5 text-xs text-green-400">
                <div className="live-dot" />
                LIVE — {liveEvents.length} events
              </div>
            )}
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => { setMode('live'); setLiveEvents([]) }}
              className={`px-3 py-1.5 text-xs rounded-l-md border transition-colors ${
                mode === 'live' ? 'bg-soc-accent text-white border-soc-accent' : 'bg-soc-surface2 text-soc-muted border-soc-border hover:text-soc-text'
              }`}
            >
              Live
            </button>
            <button
              onClick={() => setMode('search')}
              className={`px-3 py-1.5 text-xs rounded-r-md border transition-colors ${
                mode === 'search' ? 'bg-soc-accent text-white border-soc-accent' : 'bg-soc-surface2 text-soc-muted border-soc-border hover:text-soc-text'
              }`}
            >
              Search
            </button>
            {mode === 'live' && (
              <button
                onClick={() => setPaused(p => !p)}
                className="p-1.5 rounded-md bg-soc-surface2 border border-soc-border text-soc-muted hover:text-soc-text transition-colors"
                title={paused ? 'Resume' : 'Pause'}
              >
                {paused ? <Play className="w-4 h-4" /> : <Pause className="w-4 h-4" />}
              </button>
            )}
          </div>
        </div>

        {mode === 'search' && (
          <div className="flex gap-2">
            <div className="relative flex-1 max-w-sm">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-soc-muted" />
              <input
                value={search} onChange={e => setSearch(e.target.value)}
                placeholder="Search events..."
                className="w-full pl-8 pr-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text placeholder-soc-muted focus:outline-none focus:border-soc-accent"
              />
            </div>
            <select
              value={eventType} onChange={e => setEventType(e.target.value)}
              className="px-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text focus:outline-none"
            >
              <option value="">All types</option>
              {['authentication', 'process_creation', 'network', 'http_request', 'syslog', 'script_execution'].map(t => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
            <select
              value={severityMin} onChange={e => setSeverityMin(Number(e.target.value))}
              className="px-3 py-1.5 bg-soc-surface2 border border-soc-border rounded-md text-sm text-soc-text focus:outline-none"
            >
              <option value={0}>All severities</option>
              <option value={10}>Low+</option>
              <option value={40}>Medium+</option>
              <option value={70}>High+</option>
              <option value={90}>Critical</option>
            </select>
          </div>
        )}
      </div>

      {/* Event list */}
      <div className="flex-1 overflow-y-auto font-mono text-xs">
        {displayEvents.length === 0 && !isLoading && (
          <div className="p-12 text-center">
            <Activity className="w-10 h-10 text-soc-muted mx-auto mb-3 opacity-40" />
            <div className="text-soc-muted">
              {mode === 'live' ? 'Waiting for events...' : 'No events found'}
            </div>
            <div className="text-soc-muted mt-1 text-xs">
              {mode === 'live' && 'Send syslog to port 514 or POST to /ingest'}
            </div>
          </div>
        )}

        {displayEvents.map((e: any) => (
          <div key={e.event_id} className={`${SEV_ROW[e.severity_label] || ''}`}>
            <div
              className="flex items-start gap-3 px-4 py-2 hover:bg-soc-surface2 cursor-pointer border-b border-soc-border/40"
              onClick={() => setExpanded(exp => exp === e.event_id ? null : e.event_id)}
            >
              <div className="text-soc-muted w-36 flex-shrink-0 pt-0.5">
                {e.timestamp_utc ? format(new Date(e.timestamp_utc), 'HH:mm:ss.SSS') : '—'}
              </div>
              <div className="flex-shrink-0 pt-0.5">
                <AlertBadge value={e.severity_label || 'info'} />
              </div>
              <div className="text-soc-muted w-20 flex-shrink-0 truncate pt-0.5">{e.host_name || '—'}</div>
              <div className="text-soc-muted w-24 flex-shrink-0 truncate pt-0.5">{e.event_type || '—'}</div>
              <div className="text-soc-text flex-1 truncate">
                {e.user && <span className="text-soc-accent">{e.user} </span>}
                {e.src_ip && <span className="text-yellow-400">{e.src_ip} </span>}
                <span className="text-soc-muted">{e.raw_log?.slice(0, 120)}</span>
              </div>
              {e.ioc_matches?.length > 0 && (
                <span className="flex-shrink-0 text-severity-critical text-xs font-bold">IOC</span>
              )}
            </div>

            {expanded === e.event_id && (
              <div className="px-4 py-3 bg-soc-surface2 border-b border-soc-border/60 text-xs">
                <div className="grid grid-cols-3 gap-x-6 gap-y-2 mb-3">
                  {Object.entries({
                    'Event ID': e.event_id?.slice(0, 8) + '...',
                    'Log Source': e.log_source,
                    'Outcome': e.outcome,
                    'Action': e.action,
                    'Src IP': e.src_ip,
                    'Dest IP': e.dest_ip,
                    'User': e.user,
                    'Domain': e.user_domain,
                    'Windows EID': e.windows_event_id,
                  }).filter(([, v]) => v).map(([k, v]) => (
                    <div key={k}>
                      <span className="text-soc-muted">{k}: </span>
                      <span className="text-soc-text">{String(v)}</span>
                    </div>
                  ))}
                </div>
                {e.mitre_technique_ids?.length > 0 && (
                  <div className="mb-2">
                    <span className="text-soc-muted">MITRE: </span>
                    {e.mitre_technique_ids.map((t: string) => (
                      <span key={t} className="text-soc-accent mr-2">{t.toUpperCase()}</span>
                    ))}
                  </div>
                )}
                <div className="text-soc-muted">
                  <span className="text-soc-muted">Raw: </span>
                  <span className="text-green-300/70 break-all">{e.raw_log?.slice(0, 500)}</span>
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
