// Every sound is synthesized, so a page downloads no audio and works offline.
export type Sound = 'tap' | 'send' | 'reply' | 'done' | 'fail'

const store = 'outhey:sound'
let context: AudioContext | undefined
let output: AudioNode | undefined

export function soundOn(): boolean {
  try {
    return localStorage.getItem(store) !== 'off'
  } catch {
    return true
  }
}

export function setSound(on: boolean) {
  try {
    localStorage.setItem(store, on ? 'on' : 'off')
  } catch {
    // A browser that blocks storage keeps the choice until the page closes.
  }
  document.dispatchEvent(new CustomEvent<boolean>('outhey:sound', { detail: on }))
  if (on) play('done')
}

function mixer(): { audio: AudioContext; out: AudioNode } | null {
  if (typeof AudioContext === 'undefined') return null
  if (!context || !output) {
    context = new AudioContext({ latencyHint: 'interactive' })
    const soften = new BiquadFilterNode(context, { type: 'lowpass', frequency: 5200 })
    const level = new GainNode(context, { gain: 0.5 })
    soften.connect(level).connect(context.destination)
    output = soften
  }
  return { audio: context, out: output }
}

interface Note {
  from: number
  to?: number
  at?: number
  length: number
  gain: number
  type?: OscillatorType
}

function note(
  audio: AudioContext,
  out: AudioNode,
  { from, to = from, at = 0, length, gain, type = 'sine' }: Note,
) {
  const start = audio.currentTime + at
  const tone = new OscillatorNode(audio, { type, frequency: from })
  const envelope = new GainNode(audio, { gain: 0 })
  tone.frequency.setValueAtTime(from, start)
  tone.frequency.exponentialRampToValueAtTime(to, start + length)
  envelope.gain.setValueAtTime(0, start)
  envelope.gain.linearRampToValueAtTime(gain, start + 0.006)
  envelope.gain.exponentialRampToValueAtTime(0.0001, start + length)
  tone.connect(envelope).connect(out)
  tone.start(start)
  tone.stop(start + length + 0.02)
}

// Air over folded paper: noise through a band that rises and closes again.
function whoosh(audio: AudioContext, out: AudioNode, length: number, gain: number) {
  const start = audio.currentTime
  const buffer = audio.createBuffer(1, Math.ceil(audio.sampleRate * length), audio.sampleRate)
  const samples = buffer.getChannelData(0)
  for (let i = 0; i < samples.length; i++) samples[i] = Math.random() * 2 - 1
  const air = new AudioBufferSourceNode(audio, { buffer })
  const band = new BiquadFilterNode(audio, { type: 'bandpass', Q: 1.1, frequency: 420 })
  const envelope = new GainNode(audio, { gain: 0 })
  band.frequency.setValueAtTime(420, start)
  band.frequency.exponentialRampToValueAtTime(2900, start + length * 0.7)
  envelope.gain.setValueAtTime(0, start)
  envelope.gain.linearRampToValueAtTime(gain, start + length * 0.35)
  envelope.gain.exponentialRampToValueAtTime(0.0001, start + length)
  air.connect(band).connect(envelope).connect(out)
  air.start(start)
}

const sounds: Record<Sound, (audio: AudioContext, out: AudioNode) => void> = {
  tap(audio, out) {
    note(audio, out, { from: 1150, to: 760, length: 0.045, gain: 0.07 })
  },
  send(audio, out) {
    whoosh(audio, out, 0.42, 0.34)
    note(audio, out, { from: 392, to: 784, length: 0.3, gain: 0.05 })
  },
  reply(audio, out) {
    note(audio, out, { from: 784, length: 0.24, gain: 0.09, type: 'triangle' })
    note(audio, out, { from: 1047, at: 0.1, length: 0.42, gain: 0.09, type: 'triangle' })
  },
  done(audio, out) {
    note(audio, out, { from: 523, length: 0.13, gain: 0.08 })
    note(audio, out, { from: 659, at: 0.07, length: 0.22, gain: 0.08 })
  },
  fail(audio, out) {
    note(audio, out, { from: 311, length: 0.14, gain: 0.11, type: 'triangle' })
    note(audio, out, { from: 233, at: 0.1, length: 0.26, gain: 0.11, type: 'triangle' })
  },
}

export function play(sound: Sound) {
  if (!soundOn()) return
  const mix = mixer()
  if (!mix) return
  const { audio, out } = mix
  if (audio.state === 'running') {
    sounds[sound](audio, out)
    return
  }
  // Browsers hold audio until the first press on the page. A sound that waited for it would come too late to mean anything.
  if (!navigator.userActivation?.isActive) return
  audio.resume().then(
    () => sounds[sound](audio, out),
    () => undefined,
  )
}

// Reads, previews and background traffic stay silent. The other writes tell the person how they ended.
const silent =
  /^(?:presence|auth|billing|system|search|discover\/search|verification\/check|threads\/[^/]+\/read)|(?:preview|callback|authorize|refresh)$/
const departures =
  /^(?:messages|threads\/[^/]+\/(?:reply|forward)|campaigns\/[^/]+\/(?:activate|resume)|integrations\/vicevox\/posts)$/

export function soundFor(method: string, path: string, ok: boolean): Sound | null {
  if (method === 'GET' || method === 'HEAD' || silent.test(path)) return null
  if (!ok) return 'fail'
  return method === 'POST' && departures.test(path) ? 'send' : 'done'
}
