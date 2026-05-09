import clsx from 'clsx'

const LABELS: Record<string, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
  open: 'OPEN',
  closed: 'CLOSED',
  investigating: 'INVESTIGATING',
  resolved: 'RESOLVED',
  false_positive: 'FALSE POS',
}

const CLASSES: Record<string, string> = {
  critical:     'badge-critical',
  high:         'badge-high',
  medium:       'badge-medium',
  low:          'badge-low',
  info:         'badge-info',
  open:         'bg-blue-950 text-blue-300 border border-blue-800 text-xs px-2 py-0.5 rounded-full font-medium',
  investigating:'bg-purple-950 text-purple-300 border border-purple-800 text-xs px-2 py-0.5 rounded-full font-medium',
  resolved:     'bg-green-950 text-green-300 border border-green-800 text-xs px-2 py-0.5 rounded-full font-medium',
  closed:       'bg-gray-900 text-gray-400 border border-gray-700 text-xs px-2 py-0.5 rounded-full font-medium',
  false_positive:'bg-gray-900 text-gray-400 border border-gray-700 text-xs px-2 py-0.5 rounded-full font-medium',
}

export default function AlertBadge({ value }: { value: string }) {
  return (
    <span className={CLASSES[value] || CLASSES.info}>
      {LABELS[value] || value.toUpperCase()}
    </span>
  )
}
