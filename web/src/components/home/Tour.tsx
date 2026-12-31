import { useState } from 'react'
import {
  Send,
  Reply,
  Flame,
  Inbox,
  CalendarDays,
  ChevronDown,
  Check,
  ArrowUpRight,
  CirclePause,
  Clock3,
  Mail,
  CalendarClock,
  Users,
  Radio,
} from 'lucide-react'
import Trend from '../overview/Trend'
import '../../styles/overview.css'
import './tour.css'

const views = [
  { label: 'Campaigns', icon: Send, text: 'See how many messages went out and which ones got a reply.' },
  {
    label: 'Warmup',
    icon: Flame,
    text: 'Change the daily increase to see how long it takes to reach your target.',
  },
  {
    label: 'Shared inbox',
    icon: Inbox,
    text: 'Select a reply to see what happened to the next email in the sequence.',
  },
  {
    label: 'Social posts',
    icon: CalendarDays,
    text: 'Choose a time to see how a post moves into the ViceVox queue.',
  },
] as const
const stats = [
  { label: 'Emails sent', icon: Send, key: 'sent' },
  { label: 'Replies', icon: Reply, key: 'replies' },
  { label: 'Warmup emails', icon: Flame, key: 'warmup' },
  { label: 'Leads', icon: Users, key: 'leads' },
] as const
const example = [
  35, 52, 42, 72, 92, 110, 89, 112, 89, 123, 132, 108, 130, 172, 161, 109, 81, 140, 152, 187, 148, 135, 163,
  200, 181, 165, 207, 231, 204, 240,
].map((n, i) => ({
  label: 'Day ' + (i + 1),
  sent: n,
  warmup: Math.round(n * 0.35) + 15,
  replies: Math.round(n * (0.12 + (i % 4) * 0.012)),
  leads: Math.round(n * 0.58),
}))
const replies = [
  [
    'Sam Park',
    'Could we meet next week?',
    'Yes, I’d like to see the new collection. Does Tuesday work for you?',
    'Interested',
  ],
  ['Jo Lee', 'Another contact', 'I handle partnerships. Please send me your one-page brief.', 'Interested'],
  ['Alex Chen', 'Re: Studio catalog', 'Please remove me from your list.', 'Unsubscribed'],
]
const sparks = [
  'M1 27 11 18 22 22 32 8 42 16 55 9 63 13 74 3',
  'M1 23 11 26 22 15 32 18 42 6 55 16 63 11 74 9',
  'M1 27 12 23 22 15 32 19 42 17 55 11 63 14 74 6',
  'M1 24 13 15 22 20 33 9 44 14 55 8 63 16 74 7',
]
export default function Tour() {
  const [view, setView] = useState(0)
  const [range, setRange] = useState(30)
  const [step, setStep] = useState(3)
  const [thread, open] = useState(0)
  const [time, choose] = useState('09:30')
  const [scheduled, schedule] = useState<string | null>(null)
  const days = example.slice(-range)
  const current = replies[thread]!
  const active = views[view]!
  return (
    <>
      <div className="tour-tabs" role="group" aria-label="Product examples">
        {views.map(({ label, icon: Icon }, i) => (
          <button
            key={label}
            onClick={() => {
              setView(i)
              document.dispatchEvent(
                new CustomEvent('outhey:example', { detail: ['launch', 'glide', 'brake', 'bank'][i] }),
              )
            }}
            aria-pressed={view === i}
          >
            <Icon size={17} />
            {label}
          </button>
        ))}
      </div>
      <div className="stage">
        <div className="example" key={view}>
          <div className="demo-head">
            <h2>{view === 0 ? 'Campaign overview' : active.label}</h2>
            {view === 0 ? (
              <label className="day-range">
                <CalendarDays size={16} />
                <select
                  aria-label="Example period"
                  value={range}
                  onChange={(event) => setRange(Number(event.target.value))}
                >
                  {[7, 14, 30].map((n) => (
                    <option key={n} value={n}>
                      Last {n} days
                    </option>
                  ))}
                </select>
                <ChevronDown size={15} />
              </label>
            ) : (
              <span>Example workspace</span>
            )}
          </div>
          {view === 0 && (
            <>
              <div className="stat-row">
                {stats.map(({ label, key, icon: Icon }, i) => (
                  <div className="stat-group" key={key}>
                    <span>
                      <Icon size={15} />
                      {label}
                    </span>
                    <strong>{days.reduce((sum, day) => sum + day[key], 0).toLocaleString('en-US')}</strong>
                    <svg viewBox="0 0 75 31" fill="none" aria-hidden="true">
                      <path
                        d={sparks[i] + 'V31H1Z'}
                        fill={['var(--accent)', 'var(--sea)', 'var(--sun)', 'var(--rose)'][i]}
                        opacity=".12"
                      />
                      <path
                        d={sparks[i]}
                        stroke={['var(--accent)', 'var(--sea)', 'var(--sun)', 'var(--rose)'][i]}
                        strokeWidth="2.3"
                        strokeLinejoin="round"
                      />
                    </svg>
                  </div>
                ))}
              </div>
              <Trend days={days} />
            </>
          )}
          {view === 1 && (
            <div className="example-pair">
              <div>
                <Flame size={30} />
                <h3>Daily warmup limit</h3>
                <p>Start at 5 emails a day. Raise the limit by {step} each day until it reaches 40.</p>
                <label>
                  Daily increase <b>+{step}</b>
                  <input
                    type="range"
                    value={step}
                    min="1"
                    max="7"
                    onChange={(e) => setStep(Number(e.target.value))}
                  />
                </label>
                <output>Target on day {Math.ceil(35 / step) + 1}</output>
              </div>
              <div className="example-bars">
                {Array.from({ length: 14 }, (_, i) => (
                  <div key={i}>
                    <div style={{ transform: 'scaleY(' + Math.min(1, (5 + i * step) / 40) + ')' }} />
                    <span>{i + 1}</span>
                  </div>
                ))}
                <small>Daily limit over the first 14 days</small>
              </div>
            </div>
          )}
          {view === 2 && (
            <div className="example-pair">
              <div className="conversations">
                {replies.map(([name, subject], i) => (
                  <button key={name} aria-pressed={i === thread} onClick={() => open(i)}>
                    <Mail size={17} />
                    <span>
                      <b>{name}</b>
                      {subject}
                    </span>
                  </button>
                ))}
              </div>
              <div key={thread}>
                <Reply size={26} />
                <h3>{current[1]}</h3>
                <p>{current[2]}</p>
                <b>{current[0]}</b>
                <output>
                  <CirclePause size={18} />
                  {thread === 2
                    ? 'Unsubscribed. Future emails blocked.'
                    : 'Reply received. Follow-ups stopped.'}
                </output>
              </div>
            </div>
          )}
          {view === 3 && (
            <div className="example-pair">
              <div>
                <Radio size={26} />
                <h3>Studio news</h3>
                <p>Our fall catalog is out. See the new fabrics at our open studio on Saturday.</p>
                <label>
                  Tomorrow at
                  <input type="time" value={time} onChange={(e) => choose(e.target.value)} />
                </label>
                <button type="button" className="action" disabled={!time} onClick={() => schedule(time)}>
                  <CalendarClock size={17} />
                  Schedule example
                </button>
              </div>
              <div>
                {scheduled ? (
                  <>
                    <Check size={30} />
                    <h3>Tomorrow at {scheduled}</h3>
                    <p>The example post is in the queue.</p>
                    <button className="secondary" onClick={() => schedule(null)}>
                      Cancel schedule
                    </button>
                  </>
                ) : (
                  <>
                    <Clock3 size={30} />
                    <h3>Nothing scheduled</h3>
                    <p>Connect ViceVox in your workspace to publish or schedule real posts.</p>
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
      <div className="example-caption">
        <span>Example data</span>
        <p>{active.text}</p>
        <a href="/docs">
          How it works <ArrowUpRight size={15} />
        </a>
      </div>
    </>
  )
}
