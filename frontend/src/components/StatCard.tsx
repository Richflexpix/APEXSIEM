import { LucideIcon } from 'lucide-react'
import clsx from 'clsx'

interface StatCardProps {
  title: string
  value: string | number
  subtitle?: string
  icon?: LucideIcon
  color?: 'blue' | 'red' | 'orange' | 'green' | 'purple'
  trend?: number
}

const COLOR_MAP = {
  blue:   { icon: 'text-blue-400',   bg: 'bg-blue-950/40',   border: 'border-blue-800/40' },
  red:    { icon: 'text-red-400',    bg: 'bg-red-950/40',    border: 'border-red-800/40' },
  orange: { icon: 'text-orange-400', bg: 'bg-orange-950/40', border: 'border-orange-800/40' },
  green:  { icon: 'text-green-400',  bg: 'bg-green-950/40',  border: 'border-green-800/40' },
  purple: { icon: 'text-purple-400', bg: 'bg-purple-950/40', border: 'border-purple-800/40' },
}

export default function StatCard({ title, value, subtitle, icon: Icon, color = 'blue', trend }: StatCardProps) {
  const c = COLOR_MAP[color]
  return (
    <div className={clsx('card p-4 flex items-start gap-3', c.border)}>
      {Icon && (
        <div className={clsx('w-10 h-10 rounded-lg flex items-center justify-center flex-shrink-0', c.bg)}>
          <Icon className={clsx('w-5 h-5', c.icon)} />
        </div>
      )}
      <div className="min-w-0 flex-1">
        <div className="text-soc-muted text-xs uppercase tracking-wider">{title}</div>
        <div className="text-2xl font-bold text-soc-text mt-0.5">{value}</div>
        {subtitle && <div className="text-xs text-soc-muted mt-0.5">{subtitle}</div>}
        {trend !== undefined && (
          <div className={clsx('text-xs mt-1 font-medium', trend >= 0 ? 'text-red-400' : 'text-green-400')}>
            {trend >= 0 ? '▲' : '▼'} {Math.abs(trend)}% vs previous period
          </div>
        )}
      </div>
    </div>
  )
}
