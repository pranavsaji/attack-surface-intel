import React from 'react'
import clsx from 'clsx'

interface Props {
  total: number
  remediated: number
  rate: number
}

export default function ShadowItProgress({ total, remediated, rate }: Props) {
  const target = 95
  const met = rate >= target
  return (
    <div className="space-y-2">
      <div className="flex justify-between text-sm">
        <span className="text-gray-600">Shadow IT Remediation</span>
        <span className={clsx('font-bold', met ? 'text-green-600' : 'text-orange-600')}>
          {rate.toFixed(1)}% / {target}% target
        </span>
      </div>
      <div className="w-full bg-gray-100 rounded-full h-3 overflow-hidden">
        <div
          className={clsx('h-3 rounded-full transition-all duration-500', met ? 'bg-green-500' : 'bg-orange-400')}
          style={{ width: `${Math.min(rate, 100)}%` }}
        />
      </div>
      <div className="flex justify-between text-xs text-gray-400">
        <span>{remediated} remediated</span>
        <span>{total - remediated} pending</span>
        <span>{total} total</span>
      </div>
    </div>
  )
}
