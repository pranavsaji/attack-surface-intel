import React from 'react'
import clsx from 'clsx'

const TIER_STYLES: Record<string, string> = {
  CRITICAL: 'bg-red-100 text-red-800 border-red-300',
  HIGH:     'bg-orange-100 text-orange-800 border-orange-300',
  MEDIUM:   'bg-yellow-100 text-yellow-800 border-yellow-300',
  LOW:      'bg-green-100 text-green-800 border-green-300',
  INFORMATIONAL: 'bg-gray-100 text-gray-600 border-gray-300',
}

interface Props {
  score?: number
  tier?: string
  showScore?: boolean
}

export default function RiskScoreBadge({ score, tier, showScore = true }: Props) {
  const resolvedTier = tier || scoreToTier(score ?? 0)
  return (
    <span className={clsx(
      'inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-semibold border',
      TIER_STYLES[resolvedTier] || TIER_STYLES.LOW,
    )}>
      {resolvedTier}
      {showScore && score !== undefined && (
        <span className="opacity-70">({score.toFixed(0)})</span>
      )}
    </span>
  )
}

function scoreToTier(score: number): string {
  if (score >= 85) return 'CRITICAL'
  if (score >= 65) return 'HIGH'
  if (score >= 40) return 'MEDIUM'
  if (score > 0) return 'LOW'
  return 'INFORMATIONAL'
}
