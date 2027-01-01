import { useEffect, useRef, useState } from 'react'
import {
  ArrowUpRight,
  CalendarClock,
  CalendarDays,
  Check,
  CirclePause,
  Clock3,
  Flame,
  Inbox,
  Reply,
  Send,
  Users,
  Volume2,
  VolumeOff,
} from 'lucide-react'
import Count from '../Count'
import Trend from '../overview/Trend'
import { depart, trackPress } from '../../lib/departure'
import { glideTabs } from '../../lib/glide'
import { play, setSound, soundOn } from '../../lib/sound'
import '../../styles/overview.css'
import './tour.css'

const views = [
  { label: 'Campaigns', icon: Send, text: 'See how many emails went out and which ones got a reply.' },
  {
    label: 'Warmup',
    icon: Flame,
    text: 'Set the first day, the daily increase and the limit for each mailbox.',
  },
  { label: 'Shared inbox', icon: Inbox, text: 'A reply stops the next email to that person.' },
  {
    label: 'Social posts',
    icon: CalendarDays,
    text: 'ViceVox publishes the posts. It needs a ViceVox account.',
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
const people = [
  {
    name: 'Sam Park',
    sent: 'Do you have a new collection coming up?',
    answer: 'Yes, it is out in March. Does Tuesday work for a call?',
    result: 'Follow-ups stopped',
  },
  {
    name: 'Jo Lee',
    sent: 'Who looks after product photos at your shop?',
    answer: 'I do. Please send me your one-page brief.',
    result: 'Follow-ups stopped',
  },
  {
    name: 'Alex Chen',
    sent: 'Would a sample shot list help?',
    answer: 'Please remove me from your list.',
    result: 'Unsubscribed. Future emails blocked',
  },
]

function Warmup() {
  const [step, setStep] = useState(3)
  const reach = Math.ceil(35 / step) + 1
  return (
    <div className="pair">
      <div>
        <h3>5 emails on the first day</h3>
        <label>
          <span>
            Daily increase <b>+{step}</b>
          </span>
          <input
            type="range"
            value={step}
            min="1"
            max="7"
            onChange={(e) => {
              setStep(Number(e.target.value))
              play('tap')
            }}
          />
        </label>
        <output>
          <Flame size={16} />
          40 a day from day {reach}
        </output>
      </div>
      <div className="ramp" role="img" aria-label={'The daily limit reaches 40 on day ' + reach}>
        {Array.from({ length: 14 }, (_, i) => (
          <div key={i}>
            <div
              data-full={5 + i * step >= 40}
              style={{ transform: 'scaleY(' + Math.min(1, (5 + i * step) / 40) + ')' }}
            />
            <span>{i + 1}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

function Conversation() {
  const [thread, open] = useState(0)
  const [answered, setAnswered] = useState(true)
  const timer = useRef(0)
  const person = people[thread]!
  function replay(next: number) {
    window.clearTimeout(timer.current)
    open(next)
    setAnswered(false)
    timer.current = window.setTimeout(() => {
      setAnswered(true)
      play('reply')
    }, 700)
  }
  useEffect(() => () => window.clearTimeout(timer.current), [])
  return (
    <div className="pair talk-pair">
      <div className="people">
        {people.map(({ name, answer }, i) => (
          <button key={name} type="button" aria-pressed={i === thread} onClick={() => replay(i)}>
            <b>{name}</b>
            <span>{answer}</span>
          </button>
        ))}
      </div>
      <div className="talk">
        <p className="mine">{person.sent}</p>
        <p className="theirs" data-shown={answered} aria-hidden={!answered}>
          {person.answer}
        </p>
        <ol aria-label="Sequence">
          <li>
            <Check size={15} />
            First email
          </li>
          <li>
            <Check size={15} />
            Follow-up
          </li>
          <li data-stopped={answered}>
            {answered ? <CirclePause size={15} /> : <Clock3 size={15} />}
            {answered ? person.result : 'Last email in 3 days'}
          </li>
        </ol>
      </div>
    </div>
  )
}

function Posts() {
  const [time, choose] = useState('09:30')
  const [queue, setQueue] = useState([
    { id: 0, day: 'Friday', time: '12:00', text: 'Two studio days are free in May.' },
  ])
  const next = useRef(1)
  return (
    <div className="pair">
      <form
        onSubmit={(event) => {
          event.preventDefault()
          setQueue([
            { id: next.current++, day: 'Tomorrow', time, text: 'Our spring catalog is out.' },
            ...queue.slice(0, 2),
          ])
          play('send')
          depart()
        }}
      >
        <h3>Our spring catalog is out.</h3>
        <p>See the new fabrics at the open studio on Saturday.</p>
        <label>
          <span>Tomorrow at</span>
          <input type="time" value={time} required onChange={(e) => choose(e.target.value)} />
        </label>
        <button className="action">
          <CalendarClock size={16} />
          Schedule
        </button>
      </form>
      <ul className="queue" aria-label="Scheduled posts" aria-live="polite">
        {queue.map((post) => (
          <li key={post.id}>
            <b>
              {post.day}, {post.time}
            </b>
            {post.text}
          </li>
        ))}
      </ul>
    </div>
  )
}

export default function Tour() {
  const [view, setView] = useState(0)
  const [range, setRange] = useState(30)
  const [sound, showSound] = useState(true)
  const root = useRef<HTMLDivElement>(null)
  useEffect(() => {
    trackPress()
    showSound(soundOn())
    if (root.current) glideTabs(root.current)
  }, [])
  const days = example.slice(-range)
  const active = views[view]!
  return (
    <div className="tour" ref={root}>
      <div className="tour-head">
        <div className="tabs" role="group" aria-label="Product examples">
          {views.map(({ label, icon: Icon }, i) => (
            <button
              key={label}
              type="button"
              onClick={() => {
                setView(i)
                play('tap')
              }}
              aria-pressed={view === i}
            >
              <Icon size={15} />
              {label}
            </button>
          ))}
        </div>
        <button
          type="button"
          className="tour-sound"
          role="switch"
          aria-checked={sound}
          aria-label="Sounds"
          title="Sounds"
          onClick={() => {
            setSound(!sound)
            showSound(!sound)
          }}
        >
          {sound ? <Volume2 size={16} /> : <VolumeOff size={16} />}
        </button>
      </div>
      <div className="stage" key={view}>
        {view === 0 && (
          <>
            <div className="stat-row">
              {stats.map(({ label, key, icon: Icon }) => (
                <div className="stat-group" key={key}>
                  <span>
                    <Icon size={14} />
                    {label}
                  </span>
                  <strong>
                    <Count value={days.reduce((sum, day) => sum + day[key], 0)} />
                  </strong>
                </div>
              ))}
            </div>
            <Trend
              days={days}
              control={
                <div className="tabs" role="group" aria-label="Example period">
                  {[7, 14, 30].map((n) => (
                    <button
                      key={n}
                      type="button"
                      aria-pressed={range === n}
                      onClick={() => {
                        setRange(n)
                        play('tap')
                      }}
                    >
                      {n} days
                    </button>
                  ))}
                </div>
              }
            />
          </>
        )}
        {view === 1 && <Warmup />}
        {view === 2 && <Conversation />}
        {view === 3 && <Posts />}
      </div>
      <p className="tour-caption">
        {active.text} The data is an example.
        <a href="/docs">
          How it works <ArrowUpRight size={14} />
        </a>
      </p>
    </div>
  )
}
