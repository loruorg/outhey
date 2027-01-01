import { depart, trackPress } from './departure'
import { glideTabs } from './glide'
import { play, soundFor } from './sound'
import { onAnswer } from './session'

const toggles =
  '.tabs > :is(button, a), [role="tab"], [role="switch"], [aria-pressed], summary, input:is([type="checkbox"], [type="radio"])'

/** Sound and movement of the workspace. Each one answers something that the person did, or a reply that arrived. */
export function wireFeel() {
  glideTabs()
  trackPress()
  onAnswer((method, path, ok) => {
    const sound = soundFor(method, path, ok)
    if (!sound) return
    play(sound)
    if (sound === 'send') depart()
  })
  document.addEventListener('click', (event) => {
    if (event.isTrusted && event.target instanceof Element && event.target.closest(toggles)) play('tap')
  })
}
