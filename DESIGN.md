# Outhey

The sender needs to see what will go out, what stopped, and what needs a reply.
Use a compact work area with a fixed desktop rail and a mobile drawer. Violet is the action color. Mint is a good result, coral a problem.
Use Geist Sans. Geist Mono is for server answers, DNS values, commands and keys only. Figures use tabular numbers.
The folded paper plane is the brand mark. No mascot.

## Tokens

`web/src/styles/global.css` has every token. Use them, never raw colors or sizes.

- Color: --paper, --surface, --ink, --muted, --rule, --quiet, --soft, --accent, --on-accent, --good, --warn, --bad. Public pages also use --canvas (the page) and --card (a raised block).
- Size: --control (height of a button), --pill (buttons and tabs), --field (inputs), --box (small cards), --title (the heading of a screen).

## Parts

- `.action` is the one main action of a screen, `.secondary` the others, `.plain` an action in a row.
- `.tabs` is each row of views. `lib/glide.ts` moves its pill.
- `.field`, `.bar`, `.heading`, `.sunk` are the input, the row of controls, the section heading and the inset block.
- A block is a filled shape with round corners. An outer card has 8px of padding and an inner sheet with a smaller radius. No borders around blocks and no lines between them. Only table rows have a line.
- Lucide line icons, 14 to 17px.

## Motion

Motion shows a change: a figure that counts, a chart that draws a new period, a pill that slides, a plane that leaves with a sent message, a reply that arrives. It takes 150 to 300 ms in the app. Animate transform, opacity and clip-path. Each screen is complete without motion, and `prefers-reduced-motion` turns it off.

## Sound

`lib/sound.ts` makes five short sounds: tap, send, reply, done, fail. A sound answers something that the person did, or a reply that arrived. Reads and background work are silent, nothing sounds on hover, and the switch in the top bar turns all of it off.

## Words

Use short sentences for the person who sends the email. Say what happened and what to do next. Name no internal parts such as rollups, seeds or handlers.
