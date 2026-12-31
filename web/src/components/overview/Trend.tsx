import { useId, useState } from 'react'

export interface Day {
  label: string
  sent: number
  replies: number
  warmup: number
}
const points = (values: number[], max: number) =>
  values.map((v, i) => [i * (700 / Math.max(1, values.length - 1)), 190 - (v / max) * 172] as const)

function curve(values: number[], max: number) {
  const coords = points(values, max)
  return coords
    .map(([x, y], i) => {
      const prev = coords[i - 1]
      if (!prev) return 'M' + x + ',' + y
      const middle = (prev[0] + x) / 2
      return 'C' + middle + ',' + prev[1] + ' ' + middle + ',' + y + ' ' + x + ',' + y
    })
    .join(' ')
}

export default function Trend({ days }: { days: Day[] }) {
  const gid = useId().replaceAll(':', '')
  const [selection, select] = useState<number | null>(null)
  const max = Math.max(1, ...days.flatMap((day) => [day.sent, day.warmup, day.replies]))
  const unit = Math.max(1, 10 ** Math.floor(Math.log10(max / 4)))
  const ceiling = Math.ceil(max / (4 * unit)) * 4 * unit
  const day = selection === null ? null : days[selection]
  const percent = ((selection ?? 0) * 100) / Math.max(1, days.length - 1)
  return (
    <div className="chart">
      <div className="trend-head">
        <h3>Sending activity</h3>
        <div className="legend">
          <span>Campaigns</span>
          <span>Warmup</span>
          <span>Replies</span>
        </div>
      </div>
      {days.length === 0 ? (
        <p className="chart-empty">Daily results appear after the first send.</p>
      ) : (
        <>
          <div className="plot">
            {[4, 3, 2, 1, 0].map((n) => (
              <div key={n} className="gridline" style={{ top: (18 + (4 - n) * 43) / 2 + '%' }}>
                <span>{Math.round((ceiling * n) / 4).toLocaleString('en-US')}</span>
              </div>
            ))}
            <svg
              aria-hidden="true"
              width="100%"
              height="100%"
              viewBox="0 0 700 200"
              preserveAspectRatio="none"
            >
              <defs>
                <linearGradient id={gid} x1="0" x2="0" y1="0" y2="1">
                  <stop stopColor="var(--accent)" stopOpacity=".22" />
                  <stop offset="1" stopColor="var(--accent)" stopOpacity=".01" />
                </linearGradient>
              </defs>
              {(['sent', 'warmup', 'replies'] as const).map((key, i) => {
                const values = days.map((d) => d[key])
                const path = curve(values, ceiling)
                const colors = ['var(--accent)', 'var(--sea)', 'var(--sun)']
                const point = points(values, ceiling)[selection ?? -1]
                return (
                  <g key={key}>
                    {i === 0 && <path d={path + ' L700,190 H0 Z'} fill={'url(#' + gid + ')'} />}
                    <path
                      d={path}
                      stroke={colors[i]}
                      strokeWidth={2.7}
                      vectorEffect="non-scaling-stroke"
                      fill="none"
                      strokeLinecap="round"
                    />
                    {point && (
                      <circle
                        cx={point[0]}
                        cy={point[1]}
                        r={4.5}
                        fill={colors[i]}
                        stroke="var(--surface)"
                        strokeWidth={2}
                      />
                    )}
                  </g>
                )
              })}
            </svg>
            <div className="chart-targets" onMouseLeave={() => select(null)}>
              {days.map((item, i) => (
                <button
                  key={item.label}
                  aria-label={
                    item.label +
                    ', ' +
                    item.sent +
                    ' campaign emails, ' +
                    item.warmup +
                    ' warmup emails, ' +
                    item.replies +
                    ' replies'
                  }
                  onFocus={() => select(i)}
                  onBlur={() => select(null)}
                  onMouseEnter={() => select(i)}
                  onClick={() => select(i)}
                />
              ))}
            </div>
            {day && (
              <div
                className="point-tip"
                style={{ left: percent + '%', transform: 'translateX(-' + percent + '%)' }}
              >
                <b>{day.label}</b>
                <br />
                {day.sent} campaign emails
                <br />
                {day.warmup} warmup emails
                <br />
                {day.replies} replies
              </div>
            )}
            <div className="day-labels">
              {days
                .filter(
                  (_, i) =>
                    i === 0 ||
                    i === days.length - 1 ||
                    (i % Math.ceil(days.length / 6) === 0 && i < days.length - 2),
                )
                .map((day) => (
                  <span key={day.label}>{day.label}</span>
                ))}
            </div>
          </div>
        </>
      )}
    </div>
  )
}
