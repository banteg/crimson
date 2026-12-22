# Native and web port

How the recovered game plays natively and in the browser: the seam it ports at,
the host below it, and the checks that hold every client build to the
verifier. Open work is in the [roadmap](ROADMAP.md).

## Summary

The whole recovered game is one wasm32 **game module**: every executable and
Grim source file except a small Windows surface. The port replaces only what
lies below Grim: a Direct3D 8 device, DirectInput, DirectSound and a few Win32
calls, implemented over a small host interface. One C host (SDL3 and an owned
OpenGL renderer) runs the module natively and in the browser.

The module runs two ways. **As the original** (`game_start`, `game_frame`), it
is the 2003 executable: its startup, menus, variable timestep and input, one
frame per host callback. **As a session** (`portable_init`,
`portable_step_many`), it is the verifier: fixed ticks fed a recorded input
tuple, where Grim answers input and time queries exactly as the headless
verifier does and gameplay RNG may only be drawn inside run start and ticks.
Everything the module sends the host returns nothing, so presentation cannot
feed back into either.

Python stays the reference port. The web client plays ranked runs too: it
records the `.crd` replays the leaderboard takes and signs their upload as the
Python port does ([Ranked runs](#ranked-runs)); the native host uses the same protocol.

## Architecture

### The seam is below Grim

The first design placed the seam at the Grim2D interface, reimplementing its 84
methods over a modern renderer. Compiling the recovered Grim changed that: all
but a handful of its source files build for wasm32 as recovered (through the
same declaration repairs as the executable), and the rest (`grim_replaced` in
[`game/sources.json`](game/sources.json)) are window, dialog and
device-creation code. The recovered Grim already reproduces the
original's vertex math, text layout, batching, texture slots and render
targets; Python's [`src/grim`](../src/grim) shows how many quirks a
reimplementation has to chase instead (UV insets, rotation origins, blend state
across mode switches, render-target nesting).

So Grim2D stays the interface between the executable and Grim, both inside the
module, and the platform layer ([`game/`](game)) implements the Windows surface
they use:

| Original | Replacement |
| --- | --- |
| Direct3D 8 device, textures, surfaces, vertex and index buffers (about 40 methods) | [`platform.cpp`](game/platform.cpp) forwards draws, state and texels to the host |
| D3DX texture loading (TGA, BMP, JPEG) | [`d3dx.cpp`](game/d3dx.cpp), with the IJG libjpeg 6a and zlib 1.1.3 Grim links |
| DirectInput keyboard, mouse and joystick | [`dinput.cpp`](game/dinput.cpp): device state the host delivers each frame; the SDL gamepad pressed last is the joystick, laid out as the Logitech Dual Action the game's pad schemes are named for ([Gamepads](#gamepads)) |
| Grim's window procedure and run loop | [`frame.cpp`](game/frame.cpp): one loop pass per host frame; window messages as calls |
| `grim.dll`'s embedded font and splash | [`resources.cpp`](game/resources.cpp) reads them from `grim.dll`; without it, the font from `crimson.paq` and a blank splash, which nothing draws |
| Files, registry, threads, WinInet, DLLs | [`win32.cpp`](game/win32.cpp): Windows paths under the game directory, a registry file, threads that run to completion, offline WinInet, no DLLs |
| DirectSound | [`dsound.cpp`](game/dsound.cpp) mixes the buffers inside the module; the host pulls the mix |
| vorbisfile | [`vorbis.cpp`](game/vorbis.cpp) over stb_vorbis |
| The executable's static initializers | Run in the order of its `.CRT$XCU` table ([`game.py`](game.py)) |

Any COM method the platform layer does not implement stops the module with its
name: [`game.py`](game.py) generates the defaults from the Wine headers.
wasm32 keeps the original pointer width, so each image's globals keep their
original layout (`game_data` in [`game.py`](game.py)): aggregates read through
a first symbol, overreads and interior names land on the original bytes.

Compiling the rest of the executable needed more repairs of the kind the
verifier makes, for signatures the recovered files disagree on and wasm32 calls
cannot tolerate: `GAME_PROTOTYPES` in [`game.py`](game.py) and the diffs in
[`abi/`](abi). Where the client's host hooks into the recovered game (a run it
plays, the Ranked row, a replay to watch, the build's name, the main loop, the
repack's entries) and the defaults it picks are diffs in
[`game/changes/`](game/changes); the functions it wraps are listed in
[`game/sources.json`](game/sources.json), and each recovered body keeps a
`_recovered` name.

### Non-blood effect overflow

The game keeps the original 511 usable effect slots and adds up to 2,048
overflow slots ([`game/effect_overflow.cpp`](game/effect_overflow.cpp),
[`game/patches/39-effect-overflow.patch`](game/patches/39-effect-overflow.patch))
reserved for non-blood effects (`effect_id != 7`) that would otherwise be
discarded when blood splatters or corpse shatters fill the base pool. Blood
admission, the original free list and gameplay RNG stay unchanged. Overflow
entries initialize on demand up to a high-water `extent` that resets when the
overflow drains, and bake their expiring decals through a separate overflow
queue so original `fx_queue` entries are never displaced; replay keyframes store
only the active `extent` prefix.

`game_effects_active` exposes the live overflow count for replay seek checks,
and `python crimson-core/checks/effect_overflow.py` exercises allocation,
free-list reuse, expiry and resets against the adapted production code.

### The host interface

[`game/host_abi.h`](game/host_abi.h) is the whole presentation boundary:
textures, render and texture-stage states, draws, present, gamma and message
boxes return nothing. The only query is wall time. Files arrive through WASI,
rooted at the game directory.

The host drives the module through exports: a frame, input state, window
events, and `game_audio`, the next frames of the mix. DirectSound's buffers,
play cursors and voice status live in the module, which the recovered audio
code polls to stream music and pick voices; the host only plays what it pulls,
or pulls it at wall-clock pace into nothing when there is no output. So no
output device, a muted or autoplay-locked one, or a failing one can reach the
game: the original's own no-sound path only follows a disabled sound setting.
CI runs the same Survival session with continuous mixing and with alternating
output stalls. It compares the recorded inputs and final outcome.
Voice stealing draws the C library's `rand`, which never touches the gameplay
`crt_rand` stream.

The client mixes elapsed time before running the next frame, independently of
the device's buffer refills, so refills do not bunch shot attacks together.
During a run, sound cooldowns advance after each simulation tick; menus use
the original frame clock. `python3 crimson-core/checks/audio.py` checks these
clocks, chunked output, device drift at 30 and 60 fps, missing, locked and
unlocking devices, and stalls.

### Native-resolution scene rendering

The shared SDL/OpenGL/WebGL host rasterizes the scene at the physical pixel size
of the fitted game rectangle. A 2560×1440 drawable with the default 1024×768
logical view uses a 1920×1440 scene target. Projection, the D3D8 half-pixel
correction, game configuration and pointer coordinates stay in logical units;
the host does not expand the visible world or change ranked eligibility.
Input and presentation share one integer, top-origin letterbox rectangle,
including odd sizes and fractional display densities.

Full-screen texture and color helpers start at the D3D pixel boundary
(-0.5, -0.5), cancelling that correction for their edges. This covers the
entire physical target at every scale, including terrain, menu backgrounds,
fades and replay preparation, without leaving pixels from the previous frame
along the top or left edge. The textured helper extends its UVs by the same
half pixel, so every pixel samples where the original's quad samples it.
Ordinary sprite coordinates are unchanged.

The scene target is resized before each frame, preserving its previous image
for frames that draw only overlays. Held frames and practice anchors keep their
capture density and scale into the current scene target on restoration without
reallocating it or changing its opaque alpha. Captures read the physical scene
dimensions. The final presentation pass still applies the device gamma ramp.

Ground targets render at a fixed 2× the configured texture density, independent
of window DPI: the default 1024×1024 logical terrain uses 2048×2048 physical
pixels for terrain, blood and corpses. Source artwork keeps its own dimensions,
and ground projection/stamping coordinates stay logical. Replay snapshots copy
the physical ground and its RTX materials. The renderer reports the cost of the
layers it actually keeps. At most eight copies fit within a 256 MiB budget.
Eight classic copies cost 128 MiB at default density. In RTX, the clean initial
copy and two full 32-bit material snapshots cost 240 MiB together.
Compaction releases old copies before allocating the next one. The existing
adaptive spacing preserves the first snapshot and reconstructs every
intervening bake.

Linearly filtered artwork reconstructs in premultiplied-alpha space using the
shared `src/grim/filtering.glsl`. Terrain artwork uses Catmull–Rom during baking;
other artwork uses bilinear reconstruction. Uploads and blend equations retain
straight alpha. Copies and ground presentation keep their existing sampling.
See [terrain filtering measurements](../docs/rewrite/terrain.md#filtering-cost).

Bitmap-font filtering is unchanged; native scene density does not remove
nearest-filtered stroke variation at fractional scales. At a 3840×2160 drawable the 2880×2160 scene
has 7.91 times the default logical pixel count (23.7 MiB for one RGBA8 target);
fragment and blending cost increases with density and overdraw.

`uv run crimson-core/checks/renderer.py` exercises real GPU pixels at 1×,
fractional, Retina and 4K sizes, logical input mapping, smaller/odd viewports,
2× terrain baking and copies, held/anchor restoration and alpha. Linux CI runs it under Xvfb.
`uv run crimson-core/checks/renderer.py --web` builds the same assertions for
WebGL2 in `build/renderer-check/index.html`. The native practice check compares
restored world/HUD pixels at the display's actual density.
`node crimson-core/checks/game_seek.mjs <game directory>` checks shuffled
forward/backward seeks against straight simulation and terrain bake history,
including the peak terrain-copy count through compaction.

The Options panel’s **Reduce shake** checkbox keeps the battlefield and its
aim indicators on an unshaken camera. Input, replay and gameplay still use the
original camera and random sequence. Native and Python share the preference in
`reduce_camera_shake.txt`. The browser saves it with the profile.

### The tick seam

[`host/game.inc`](host/game.inc) wraps the recovered Grim. During
`portable_init` and `portable_step_many`, every input and time query answers as
the verifier's headless Grim does, and the executable's own session-sensitive
functions (`game_state_set`, the run-down timeline, primary input, play time)
take the verifier's behaviour. Outside those scopes the recovered behaviour
runs. In a headless session, `crt_rand` aborts outside run start and ticks.

Headless, a session sets Grim's own `grim_render_disabled` switch and owns a
device that never becomes ready: the recovered state calls run, and draws stop
inside Grim.

### Runs the client plays

A run the client plays is a verifier session inside the running original
([`host/session.inc`](host/session.inc)). The original's menus start it: where
`game_state_set` sets a run up, the session takes over with a fresh seed, the
player's progress and settings (unlocks, weapon usage, detail, hardcore,
violence, friendly fire, retries), and the Python port's policy on the
original's bugs: the [documented fixes](../docs/rewrite/original-bugs.md).
Each pass of the run loop banks wall time, paced to the display so that its
frames run even ticks (one each at 60 Hz), and runs the 60 Hz ticks it covers;
each tick's input is built from the player's bindings and scheme as Python's
recorder builds it ([`local_input.py`](../src/crimson/local_input.py)) and is
recorded before the tick runs. A fire press delivered between frames survives
until a tick records it, even if the button has already been released. Such a
tap fires for one tick. The menus keep their two-frame touchpad click.
On a pass with no tick the host presents the previous scene.

In live absolute-mouse play the native and web clients draw the local spread
ring, reload clock and crosshair into a separate texture on each visible tick.
Every display frame places that texture at the latest mouse sample. Shot
direction, replays and the partner's aim still come from recorded ticks.
To compare at the same refresh rate, use `?displayAim=0` in the browser or set
`CRIMSON_DISPLAY_AIM=0` in the native client.

Runs are single-player Survival, Rush and
Quests at 1024x768, the resolution the verifier simulates; the rest play as the
original. Every run the menus start plays the build the Play Game panel's
**1.9.8** box picks, left of Ranked ([`host/ranked.inc`](host/ranked.inc)):
1.9.93's rules as a launch starts, or the
[1.9.8 rules](../docs/rewrite/rules-1.9.8.md), ranked too. Its sessions record
the build in their config, and a run the original sets up itself (Typ-o, the
tutorial, two players, another resolution) takes it as it starts, with the
perk range the game derives from it and the rest of the player's profile, the
current rules with the documented fixes (`portable_profile_set`), whatever a
replay or the last run played. It starts from a fresh game's state, as every
other run does and as the Python port starts every mode
(`portable_fresh_game`), not from what the last run left: with no Shock Chain
under the fixes
([original bug 32](../docs/rewrite/original-bugs.md#32-projectile-slot-0-cannot-hit-the-player-at-first)),
Lean Mean Exp Machine's tick at 0, and the players' Fire Cough and Hot
Tempered intervals afresh. Its 1.9.8 Fire Bullets reroll reads the weapons'
shot sounds the game works out as it starts (`game_start`). A fresh configuration is the Python port's: windowed, since the host
owns the window, at 1024x768, with violence on (the original turns it off when
it writes a missing `crimson.cfg`). The main menu leaves out Other Games, 10tons'
catalogue of the time, as the Python port does. The console names the build,
the version a replay records, in its corner where the original named its
release, and in its log under its banner.

Between ticks the original keeps its screens. The perk menu opens when a tick
opens it, and its choice reaches the run as a command with the next tick.
Escape runs the pause timeline down by the ticks' time, then the pause menu
opens and the run waits, also through its options and controls screens. The
end of the run shows the original's end screen after the verifier's 500 ms
run-down, which takes no pause, as in the original; leaving any other way, quitting included, ends it unfinished and
keeps its recording. The original's frame draws a gameplay random number every
frame: in a run each tick draws it (`portable_step_many`), and between ticks the
frame and the menus draw from a stream of their own. The console's flag pauses
parts of a tick, so no tick runs with it open: in the player's own run that is
not ranked, the console key opens it on any of the run's screens and the run
waits under it, its world drawn between ticks, until it closes. Its commands
reach nothing a tick reads: between ticks the settings, random numbers and tunes
are the player's, and `generateterrain` resets the camera, which the next tick
recomputes, as the original's next frame does. Ranked and co-op runs and
replays keep it closed. The run's replay goes to `replays/` as
the next numbered `.crd`, `<n>-<mode>.crd`, the replay the Python port records
and the leaderboard takes ([`host/replay.inc`](host/replay.inc)), with how the
run ended, or `incomplete`; the run's high score record keeps its number in the
bytes the original reserved. The high score tables are the Python port's
`scores.jsonl` ([local high scores](../docs/formats/highscores.md)): the
original's loader reads its table from there, a saved score appends its record
with the replay's number, leaderboard id and rules, and the original's `scores5`
tables import as the game starts ([`host/scores.inc`](host/scores.inc)). Each
build keeps tables of its own: a run's screens read and save its build's, and
the high score screen shows the 1.9.8 box's, its title naming 1.9.8's and its
online board 1.9.8's. Typ-o's high score names are its build's: the original
loads them from the Typ-o table at the process's first pick and keeps them,
and the game keeps them while its Typ-o runs stay on that build: a Typ-o run
on another build than the last drops them and loads its own
(`typo_names_start` in [`host/session.inc`](host/session.inc)), as the Python
port's `TypoSession` does. A board request names its build (`"build": "1.9.8"` or
`"1.9.93"`), and the table takes an answer only when it names that build. One
that names none is 1.9.93's: a service from before builds has only 1.9.93's
boards, and answers with them whatever was asked for. A tick takes at most one
perk command, judged by the state it starts from, since a pick can use up the
last perk or kill the player; commands the verifier would refuse (in Rush, once
dead, with no perk left) are dropped, as the original ignores them, and the
perk menu takes one choice per opening.

A tick reads exactly the verifier's state. A run resets the simulation's
globals (the names the verifier's sources and host use) except what the
original loaded or laid out: texture, sound and music handles, the screen
transition, the sprite-sheet cells effects, bonuses and the player draw with,
and the perk prompt's layout (`SESSION_KEEPS` in [`game.py`](game.py)); a name
inside an aggregate the run keeps stays with it. A tick never hit-tests the prompt, as the
verifier lays out none; a click on it opens the perk menu between ticks, as a
command, like the pick key. The settings and progress a tick
reads (the configuration, the status, the corpse-fade cvar, the players' key
codes) are the verifier's, swapped in for each tick; between ticks the
original shows and keeps the player's. What a tick changes carries over: the
counters it advances add to the player's progress, the settings it changes
replace the player's. A tick saves nothing: its save would write the
verifier's settings, and the player's own reach the next save outside a tick.
The world drawn between ticks (behind the perk menu, a paused replay) takes a
guarded weapon away by the quests unlocked, so it draws with the run's settings
swapped in, as a tick would. The verifier's setup assigns its own music ids and
volumes, which only choose and voice tracks; the run plays the original's. The
weapons' sound ids are snapshot fields that hold the original's loaded ids in
a run, and only choose samples.

### Watching replays

A replay the module can play (one or two players in Survival, Rush or the
original's Quests, under the current [rules](../docs/formats/replay.md); custom
quests need the HUD's title and byline first) plays as a run whose ticks come
from its recording ([`host/watch.inc`](host/watch.inc)); the card of one it
cannot play says why ([`host/replay.inc`](host/replay.inc)). Nothing it plays
reaches the player: no settings or progress carry over, nothing is saved, and
the run counts in no statistics. It plays the build it recorded (`run.cl_build`),
whose rules its score card names where it says the score is from ("Local score,
1.9.8 rules", "Internet score, 1.9.8 rules"), as the high score screen's cards do. The [replay viewer](../docs/rewrite/replay-viewer.md)
covers preparing, seeking, the viewer, links and practice
([`host/keyframes.inc`](host/keyframes.inc), [`host/viewer.inc`](host/viewer.inc)).
A host plays a replay file with `game_replay_open` and `game_watch`. Since the
replay plays in the one world the game has, a finished run's end screen is
gone once the scores it opened play one: their Back leaves for the Statistics
menu.

### Ranked runs

The Ranked box, the Profile button and the ranked profile are the Python
port's ([playing a ranked run](../docs/rewrite/ranked-rules.md#playing-a-ranked-run)),
as are the signed outbox, its upload protocol and the high score screen's
board runs ([leaderboard identity](../docs/rewrite/leaderboard-identity.md));
the module shows them when the host takes runs to the leaderboard
([`host/ranked.inc`](host/ranked.inc)). A ranked run's replay is built from the
recording: the canonical msgpack the server reads (`service/src/msgpack.ts`),
with the result the server derives from the verifier's state after the last
tick (`deriveResult`). zstd 1.5.7's compressor and Monocypher 4.0.2, vendored in
[`game/vendor`](game/vendor), pack and sign it.

The web page uploads the outbox at start, when a run is queued and every ten
minutes ([`client/web/shell.html`](client/web/shell.html)). The native client
uses libcurl on worker threads ([`client/network.cpp`](client/network.cpp));
only the main thread reads the module's key, signs its challenge and applies
board and replay responses. Pending runs retry at startup, on Update scores and
every ten minutes, and stay in the outbox on connection failures, rate limits
or service errors; a refused run is saved to `rejected/` with its reason before
its queued entry goes. Shutdown cancels pending work; runs queued while
quitting wait for the next launch. TLS verification stays on, requests never
redirect, and a profile login link must have the configured service's origin
before the host opens it in the browser. An empty `CRIMSON_LEADERBOARD_URL`
disables networking and the Ranked box.

A pinned board run's card fetches its replay into `replays/online/<run>.crd`,
atomically and at most 16 MiB, where the newest few stay, and Watch plays it;
"This run is no longer on the leaderboard" and "Could not download this run"
tell a dropped run from a failed download, which the next pin tries again.

### Custom quests

Custom Quests follows Play Game on the main menu when the leaderboard is
available. It browses the [custom quests](../docs/formats/quest-dsl.md) published
on the leaderboard ([`host/custom_quests.inc`](host/custom_quests.inc)).
The screen is the databases' two panels. The left lists the
quests newest first in the quest list's rows, each title with its author in the
list's grey, ten at a time: the list scrolls (the wheel, the arrow keys, the
pad) and loads the next page as it nears the end. A click or the arrow keys
select a quest, and Play or Enter plays it; Back returns to the main menu. The
right panel shows the selected quest as the weapon database shows a weapon:
how many players cleared it in the corner, its title and author, its start
weapon's icon and name (with no other weapons when none drops), and the
weapons, bonuses and perks it turns off.

The browser and desktop builds embed the [label texture](game/assets/custom-quests.tga)
in the game module. The 144-pixel row gives the full-size lettering room to fit
inside the plate at the stock texture scale. Generate it from the repository
root, then copy the RLE TGA row into the game assets directory. The idle and
hover PNGs preview the label on the menu plate.

```sh
uv run python scripts/generate_menu_buttons.py --font /path/to/ap.ttf --row-width 144 "CUSTOM QUESTS"
cp artifacts/menu-buttons/00-custom-quests.tga crimson-core/game/assets/custom-quests.tga
```

To compare the generated lettering with the stock atlas, render the eight labels
in their original row order at the default 128-pixel width.

```sh
uv run python scripts/generate_menu_buttons.py --font /path/to/ap.ttf --out artifacts/menu-buttons-stock \
  "BUY NOW" "PLAY GAME" "OPTIONS" "STATISTICS" "MODS" "OTHER GAMES" "QUIT" "BACK"
```

The host fetches a page from `POST /api/custom/browse`
(`HOST_LEADERBOARD_CUSTOM`, `game_custom_request`), whose clears are the 1.9.8
box's build's, named in the request and its answer as a board's are, and a quest's table from
`/custom/<id>.bin` into `quests/online/<id>.bin` (`HOST_LEADERBOARD_QUEST`,
`game_quest_download`), which later plays reuse. Play starts the quest as a
link to it does, the player's own menu settings kept for after it. The web page
follows a link to a quest (`/play/?quest=<id>`, from its page) as the game
starts; the link names the build of the page's boards (`&build=1.9.8`, else
1.9.93), whose rules its run plays (`game_custom_quest_play`), and the menus
keep 1.9.93's after it. A failed
first page says the leaderboard can't be reached, and a failed table fetch is
asked for again on the next Play. As with a link, Play waits out co-op and
needs the 1024x768 screen; leaving the screen drops a Play still downloading. `node crimson-core/checks/game_custom.mjs <copy>`
walks the screen as the browser host serves it.

### Gamepads

SDL lays PlayStation, Xbox and Switch Pro pads out alike, the face buttons by
position, natively and through the browser's Gamepad API. The host hands the
pad pressed last to the module as the original's one joystick, the Logitech
Dual Action its pad schemes are named for (left stick X/Y, right stick Z/Rz,
the d-pad as the hat, the triggers as buttons). A pad takes over with a fresh
press or push, not with inputs it only holds; one plugged back in plays again,
and none leaves the joystick at rest.

That layout carries everything a modern pad has, so the original's own `Joys`
and `JoyAxis` codes read what they always read. Its stock bindings do not suit
one, though: the Dual Action axes they name put movement on the wrong stick,
and Fire, Reload and Level Up sit on the mouse. The Python port answers that
with standard controller codes (`0x200` up, [`crimson.cfg`](../docs/formats/crimson-cfg.md#port-only-controller-codes))
and a profile it writes into the shared `crimson.cfg`, so the module reads the
same codes rather than mapping a pad onto the original's on the host: a
configuration either game saved works in both. Grim's key and axis queries
answer the standard codes from the joystick state they already poll
([`game/changes/pad-codes.patch`](game/changes/pad-codes.patch)), and
[`game/pad.cpp`](game/pad.cpp) ports the rest of the Python port's pad support:

- **Profile**: a stock player who picks up a pad gets twin sticks, R2 to fire,
  L1 to reload and Triangle for the perk menu, as the Python port's
  `gamepad_profile.py` decides; the configuration saves at once, and the
  player's input reads the new bindings straight away.
- **Menus**: outside gameplay the pad drives the original's keyboard focus. The
  d-pad or left stick steps the focus to the nearest widget that way, by where
  each widget draws, since the original registers its menu elements bottom up;
  left and right with nothing that way press the arrows, which page the quest
  list and the high scores, and a focused slider takes them. A is Enter, B
  Escape, L1 and R1 page up and down, an open list takes the d-pad, and a
  focused name field takes A as a typed Enter. The right stick steers the
  cursor, which stays where it leaves it until the mouse moves, and A clicks
  there until the focus steps again, so the pad reaches what the focus does
  not. The original's analog cursor, which a bound stick pushes around the
  menus, stays off while a pad is connected, and the quest list's rows take
  the focus, which the original left to the mouse and the number keys
  ([`game/changes/pad-menus.patch`](game/changes/pad-menus.patch)). While a pad leads, the focus stays lit and hovering leaves it alone,
  and each new screen starts on its first widget, as in the Python port. The
  perk menu takes the focused choice, ahead of one under the mouse; the
  original took only the hovered one ([`game/changes/perk-focus.patch`](game/changes/perk-focus.patch)).
  Start is Escape everywhere: it pauses a run, and Start or B resumes it, as in
  the 2014 remake.
- **Back**: B is Escape, and every screen takes Escape as its way out, as in
  the Python port: the original's controls screen, quest list, perk screen
  and secret credits went back only from their buttons, and its end
  screens take Escape as Main Menu once their buttons show, past the name
  entry ([`game/changes/escape-back.patch`](game/changes/escape-back.patch)).
  An open list closes on Escape before the screen takes it, a rebind waiting
  for an axis cancels on B, and B leaves a replay being watched.
- **Controls**: a rebind takes a pad button or stick as its standard code,
  d-pad included.

The Python port's menus ([`src/crimson/ui/focus.py`](../src/crimson/ui/focus.py))
step the focus and steer the cursor by the same rules, so both front ends
behave alike by pad.

A run records a pad as it records any input: each tick's input is the sticks'
move and aim under the pad schemes, so its replay verifies unchanged and the
ranked input is the same tuple. `checks/game_session.mjs --pad` plays the
menus, a Survival run (or with `--quest`, a quest from the quest list) with its
perk picks and pauses, and the end screen's name entry by pad alone,
unplugging it mid-run, while the verifier agrees on every tick, and
`checks/game_pad_back.mjs` presses B on every menu screen and a replay. Local
co-op on several pads follows the single player.

### Evidence

Two gates hold every client build to the verifier: the **simulation** gate,
where every gate stream agrees on every snapshot field after every tick, and
the **session** gate, where play through the menus at uneven frame rates,
pauses, perk picks and a lost window gives the verifier's state and result.
CI fails on any disagreement. Audio interruption, replay seeks and browser
reloads also have regression checks. The [roadmap](ROADMAP.md#client-checks)
lists the remaining device and visual comparisons.

- [`checks/game_check.py`](checks/game_check.py) runs sessions in the game
  module and the verifier through every [gate](README.md#whole-run-gate) stream
  and compares every snapshot field ([`schema.json`](schema.json)) after every
  tick; where a run ends, both must refuse the next tick. The whole executable
  is linked. Fields only presentation reads stay out of the comparison
  (`presentation` in [`schema.json`](schema.json)): `player_weapon_popup_timer`,
  which the restored HUD counts down, and the weapons' sound ids, which hold
  the original's loaded ids in a run inside it. The players' key codes, which
  a live run swaps for the player's own between ticks, are compared here.
- `game_check.py --live <game directory>` runs the same streams back to back
  inside the original booted with its assets, sounds and music, each run
  starting from the state the previous one left.
- [`checks/game_session.mjs`](checks/game_session.mjs) plays a Survival run
  through the menus at frame times from 4 to 50 ms (passes with no tick and
  passes with three) and, after every frame, compares the run with the verifier
  replaying the run's own recording; the run must end on the verifier's tick and
  the saved replay must match. It opens the console mid-run and runs a command
  there: the run must not tick until it closes, and agree from its next tick.
  Each run has a fresh seed; a failing run names its seed, and `--seed` plays
  it again. With `--ranked` it ticks Ranked first (`--quest` plays quest 1.1),
  and the run it queues must be the one it recorded, under the ranked rules,
  signed by the player's key, claiming the result the verifier derives; the
  console key must not pause it. With `--silent` the original starts with sound
  and music off, which leaves its music track ids all 0, and the run must still
  agree through its end tune; with `--tunes` it loads seven in-game tunes, which
  makes its `crimsonquest` the verifier's in-game tune request.
- [`checks/game_rules.mjs`](checks/game_rules.mjs) plays the runs the original
  sets up itself on the 1.9.8 box's build, before any other run and after a
  replay on the other build or with 1.9.8's bugs: the player's own profile (the
  current rules, the fixes), the tutorial's perk range, the one its build's
  perk database numbers (the Python port's `perk_id_max`,
  [`perks/availability.py`](../src/crimson/perks/availability.py)), the perks
  every run holds available (the Python port's `build_perk_availability`), and
  Typ-o's word fragments, which must be the Python port's table for its build
  ([`typo/names.py`](../src/crimson/typo/names.py)), the box ticked by the pad.
  Typ-o's high score names must be those the Python port's `TypoSession`
  ([`typo/state.py`](../src/crimson/typo/state.py)) picks through the same
  runs, a name joining a table between some: on 1.9.8, on 1.9.93 twice, on
  1.9.8 twice with a tutorial on 1.9.93 between them, and on 1.9.93 again. A
  Typ-o run on another build than the last loads its own build's table, and
  one on the same build keeps the names the last loaded. The tutorial must
  start from a fresh game's state, whatever the game held before: its players' Fire Cough and Hot Tempered intervals afresh, no Shock
  Chain under the fixes (original bug 32) and Lean Mean Exp Machine's tick
  at 0. The weapons' shot sounds 1.9.8's Fire Bullets reroll reads must be
  known as the game starts, alike where the Python port's weapons share a
  sound. A Survival run on each build goes to that build's high score table
  alone: with the box set to a build, the table holds that one run, and its
  first row's Watch plays it. The perk database, before any run with the box
  ticked and after the 1.9.8 tutorial with it unticked, must list the box's
  build's perks, whichever build set the table last. The high score screen
  must draw a title that names 1.9.8's table, and a score card's origin line
  the Python port's for the build
  ([`ui/highscore_card.py`](../src/crimson/ui/highscore_card.py)), a replay's
  build while it plays.
  `game_session.mjs --1.9.8` plays its run on the 1.9.8 rules, and
  `game_watch.mjs` watches one.
- [`checks/game_coop.mjs`](checks/game_coop.mjs) plays every co-op stream of the
  corpus through the co-op engine ([`host/coop.inc`](host/coop.inc)), headless,
  with both players local: each stream's perk commands become the players'
  requests (alternating openers, same-tick opens, requests that must drop, a
  sixth choice), and the run must match the plain run word for word. Played
  again with forced rollbacks at several windows, delays and frame budgets
  (either player's records arriving up to 12 ticks late, stood in for or
  guessed, the picker's choice late, restores on their own, some into an open
  perk menu or over the effect overflow), every confirmed tick must have the
  same state hash, terrain bake, terrain and music presented so far, and raw
  state. Corrupting each family of fields the hash covers must change it, every
  byte of the run's state must be hashed or listed as left out with its reason,
  and the corpus must cover what the engine has to get right (both players
  opening, late and picking, a survivor's menu, freed overflow entries and
  overflow decals inside rollbacks, bakes drawn while the next tick's queue
  waits). With `--live <game directory>` it plays a few streams inside the
  original, with seven in-game tunes loaded, and compares what the original
  draws into the terrain and its music after every frame.
- [`checks/game_boot.mjs`](checks/game_boot.mjs) boots the original from a fresh
  game directory under Node's WASI, clicks through the menus into Survival, and
  requires every texture to load, the menus' music to reach the mix, the run to
  keep drawing, and a lost and regained window to suspend and resume it.

The verifier's hand-set cvars differ from the registered defaults for pad aim
distance (verifier 128, original 96; recorded pad aim replaces it). Terrain body
transparency keeps the original's 0: it sets the corpses' alpha in the bakes the
verifier hands out for a run's ground (`portable_bakes`, service/src/ground.ts).

### Packaging

The native client embeds the module through `wasm2c`, so the simulation keeps
wasm32 layout everywhere. The browser build uses the same host through
Emscripten.

The verifier stays its own artifact. The plan was for it to converge onto the
game module once the client played sessions; measured, the game module
verifies a 21,000-tick run about as fast as the verifier (370 against 300 ms
in Node) but is sixteen times larger (1.8 MB against 109 KB gzipped), needs
WASI and host imports, and would change bytes whenever a menu or a texture
loader does. The import-free verifier remains the trust anchor, and every
client build is held to it instead: CI runs every check above, booting the
original on the distributed files ([Assets](#assets)) and playing the session
check on a seed whose run picks perks and pauses.

### Assets

The client reads a game directory: `crimson.paq`, `sfx.paq` and `music.paq`, or
the GOG release's loose `music` folder in its place, and `grim.dll` when it is
there (the configuration files appear on first launch). The executable sets
`music.paq` as its pack and asks it for `music\<name>.ogg`, falling back to
the loose file; the in-game tunes are whatever `music\game_tunes.txt` adds,
which `exec` reads from the folder, or else from the pack (a module change,
[`repack.cpp`](game/repack.cpp)). Nothing runs `grim.dll`: Grim is in the module,
and the DLL only holds two RCDATA images Grim's device loads, its default font
and a splash it never draws. Both `crimson.paq` releases carry the same font as
`load/default_font_courier.tga`, which the module reads when there is no
`grim.dll` ([`resources.cpp`](game/resources.cpp)); the executable sets Grim's
pack only after its device is up, so it reads the file itself.

The project distributes the files from its asset host, by 10tons' permission:
`sfx.paq` as released, `crimson.paq` repacked with the
uncompressed art Tero sent (forward-slash names, each image in its own format,
`game/alien.tga` where the executable asks for `game\alien.jaz`), and
`music.paq` with the release's music and the official music addon, stored
under the names the executable asks for (`music\intro.ogg`), whose
`music\game_tunes.txt` adds the addon tunes. An earlier repack stored bare
names (`intro.ogg`), which the lookup misses; every client renames those in
place (`crimson.assets_fetch.migrate_music_paq`). Grim finds a PAQ entry by its exact
name and decodes it by the name's extension, so the module asks for the stored
name first ([`repack.cpp`](game/repack.cpp)); the release's `crimson.paq`
resolves every name to itself. The native client downloads the PAQs a folder
lacks, as the Python game does.
Python, desktop and browser startup also recognize earlier distributed artwork
by SHA-256 (`src/crimson/assets_version.json`) and download the current pack.
The download is verified before replacement; unknown/custom and original release
packs stay in place. The browser upgrades the copy it keeps in IndexedDB.
[`checks/game_files.py`](checks/game_files.py) lays out a game directory from
the asset host, which CI uses for the checks that boot the original.

## Stack

**SDL3** for windows, input, gamepads, audio output, storage and the main loop
(SDL main callbacks, so the browser build needs no Asyncify). **An owned
OpenGL renderer** ([`client/renderer.cpp`](client/renderer.cpp), GLSL 330
natively, GLSL 300 ES / WebGL2 in the browser) implements the Direct3D 8 subset
the device receives: pre-transformed 28-byte vertices with Direct3D's pixel
centers, two fixed-function texture stages, raw `D3DBLEND` factors, alpha test,
colour-write masks with X8R8G8B8 targets keeping alpha at one, render targets,
per-stage filtering and addressing, and the gamma ramp at present.

Browsers with WebGPU draw through
[`client/renderer_webgpu.cpp`](client/renderer_webgpu.cpp) instead, the same
subset on pipelines and bind groups; the page requests the device before the
module starts, and [`client/renderer_select.cpp`](client/renderer_select.cpp)
picks one renderer for the session, since a canvas keeps its first kind of
context (`?renderer=webgl` forces WebGL2). Both renderers run the same GLSL,
[`client/shaders/`](client/shaders) and the Python port's RTX shaders: OpenGL
compiles it as written, and WebGPU runs it translated to WGSL by
[`client/shaders.py`](client/shaders.py) (glslang, spirv-opt and naga, with
each stage's uniform offsets and bindings). The WGSL is committed as
`client/wgsl_shaders.h`, and the build stops when it no longer matches its GLSL:
regenerate it with `uv run python crimson-core/client/shaders.py --wgsl`.

Neither SDL rendering API fits: SDL_GPU has no WebGL backend (its WebGPU
backend is an [experimental PR](https://github.com/libsdl-org/SDL/pull/16020)),
and SDL_Renderer has no alpha test or write masks. raylib would mean fitting
Grim's device state around rlgl and raudio; keep it for the Python port, where
its workarounds are already solved.

## Freeware 1.0.2 and 1.3.0

Select the edition when building. The builder finds the original install in
`game_bins/crimsonland/<edition>` or accepts `--game-dir`. Both clients use
edition-specific assets and save directories. 1.3.0 needs FFmpeg for its music.

```sh
edition=1.3.0  # or 1.0.2
uv run python crimson-core/client/build.py --edition "$edition" --target native
"./crimson-core/build/freeware-$edition/native/crimson"

uv run python crimson-core/client/build.py --edition "$edition" --target web
uv run python -m http.server 8140 --bind 127.0.0.1 --directory "crimson-core/build/freeware-$edition/web"
```

Open `http://127.0.0.1:8140/` for the browser build. Click the game-mode row
to select Survival, then **Begin game.** Move with WASD, aim with the mouse and
hold the left button to fire. After death, enter a name and press Enter.
1.0.2 returns directly to the title. In 1.3.0, press Escape at the scores.
Choose **Begin game.** for another run. See [how early Crimsonland
changed](../docs/re/static/reference/game-evolution.md) for version differences,
the 1.3.0 Level Test controls and the limits of the recovery.

Compare the shared client against both original executables and exercise the four
numbered maps with `uv run python crimson-core/checks/freeware_early.py game_bins/crimsonland --web`.
The checks cover the frame loop, the last encounter and transition on each numbered map, player and creature movement, Career spawning, weapons, perk drafts and grants, credits draws and corpse queue writes.
Supply `--browser /path/to/chromium` to run the WebAssembly checks in a headless browser.

## Freeware 1.4.0

The 2002 freeware client plays Career and Survival in single-player or local two-player co-op. Both targets compile the recovered 1.4.0 frame dispatcher, player update, reset, wall collision, combat and perk-selection routines. The dispatcher runs the title menu, advances creatures and projectiles before the two player slots, then handles spawning, death, name entry and restart. They use the original graphics, Grim font, sounds and three music tracks. The build converts the MP3s with FFmpeg for the Vorbis decoder.

Install the development dependencies with `uv sync --dev`. The desktop build needs clang++, pkg-config and SDL3. The browser build needs Emscripten with its SDL3 port. Both need FFmpeg. Extract the [original 1.4.0 ZIP](https://paq.crimson.banteg.xyz/freeware/crimsonland_v1.4.0.zip) and give `--game-dir` the folder containing `grim.dll`, `crimson.paq`, `sounds.paq` and `music/`. Worktrees automatically find the main checkout's `game_bins/crimsonland/1.4.0` installation.

```sh
uv run python crimson-core/client/build.py --edition 1.4.0 --target native
./crimson-core/build/freeware-1.4.0/native/crimson

uv run python crimson-core/client/build.py --edition 1.4.0 --target web
uv run python -m http.server 8140 --bind 127.0.0.1 --directory crimson-core/build/freeware-1.4.0/web
```

Choose **Begin game.** for Career. Use **Game mode: career** to switch to Survival, or **Players: one** to add the second player. Career starts with a pistol and progresses through weapon drops, six bonuses, level-ups, shared perk choices and five milestone bosses. Survival locks the AutoRifle and ranks by time. Both modes support death, score entry and restart.

- Player one moves with WASD, aims with the mouse and fires with the left mouse button or Tab. In single-player the arrow keys also move the player. R reloads.
- Player two uses the arrow keys and right Ctrl. In static keyboard aiming, holding fire locks the firing direction. Game options configure and rebind the controls for each player and support local gamepads.
- Press Space or +, or click the level-up badge, to choose a perk. Escape pauses and resumes. The grave key opens the gameplay console. A creature spawned from the console disqualifies that run from the high scores, as in the original.
- Submit a name with Enter after death. Escape returns from Highscores to the main menu. **Begin game.** starts a fresh run.

Scores use the original encrypted `.top` format. Career ranks by XP, Survival by seconds, and each player count has its own file. The browser persists records and control settings in IndexedDB. The desktop client uses SDL's per-user preference directory. Set `CRIMSON_FREEWARE_SAVE_DIR` to use another directory or load original records. The `mergehighs <filename>` console command reads an additional score file from that directory for the selected mode.

The released menu exposes Career and Survival. The executable also contains Level Test and a level editor, though the 1.4.0 archive ships without maps. The recovery includes their frame branches, object layers, triggers and level-file reader and writer. The native and browser clients share the recovered HUD, perk picker, high scores, credits, secret messages and title-menu draw order. SDL renders their submissions using the original artwork and font. Both clients use the recovered 1.4.0 projectile, creature, player, effect, terrain and FX queue renderers. The frame snapshots their draws before advancing the simulation, including pickups collected during player rendering and bomb damage applied during effect rendering. The 2002 online update and high-score services are disconnected. The debug console implements the gameplay commands listed by `cmdlist`.

### Recovery checks

```sh
uv run python crimson-core/checks/freeware_oracle.py game_bins/crimsonland/1.4.0
uv run --with wasmtime==49.0.0 python crimson-core/checks/freeware_combat.py game_bins/crimsonland/1.4.0 --web
uv run crimson match scratch tools/match/scratches/projectile_render --build 1.4.0
uv run crimson match scratch tools/match/scratches/terrain_generate --build 1.4.0
uv run crimson match scratch tools/match/scratches/terrain_render --build 1.4.0
uv run crimson match scratch tools/match/scratches/fx_queue_render --build 1.4.0
uv run crimson match scratch tools/match/scratches/creature_render_all --build 1.4.0
uv run crimson match scratch tools/match/scratches/player_render --build 1.4.0
uv run crimson match scratch tools/match/scratches/effect_render_all --build 1.4.0
uv run crimson match scratch tools/match/scratches/gameplay_render_hud --build 1.4.0
uv run crimson match scratch tools/match/scratches/perk_selection_screen_update --build 1.4.0
uv run crimson match scratch tools/match/scratches/player_update --build 1.4.0
uv run crimson match scratch tools/match/scratches/game_frame_update --build 1.4.0
uv run crimson match scratch tools/match/scratches/projectile_update --build 1.4.0
uv run crimson match scratch tools/match/scratches/weapon_assign_player --build 1.4.0
uv run crimson match scratch tools/match/scratches/player_start_reload --build 1.4.0
uv run crimson match scratch tools/match/scratches/perks_generate_choices --build 1.4.0
```

The oracle executes the original PE and compares menu draws and mouse boundaries, creature records, all twenty weapon IDs, perk choices and RNG consumption, and all four score formats. A seeded input run plays Career through kills, a weapon pickup and a first earned perk. Separate checks exercise co-op, reloading, death and restart.

The combat check runs the pinned x86 executable alongside the native game code and, with `--web`, the same sources compiled by Emscripten. It compares projectile trajectories, impacts, hit and XP counters, random state, homing, particle capture and expiry, creature movement, player firing and perk grants. Player checks compare both 392-byte player records across weapon, movement, aiming and perk cases. Wall checks cover 75 approaches to edges and corners. Reset cases start with distinct bytes in each player slot so untouched fields remain observable.

The frame check calls the original `0x418190` from entry to return. It compares phase changes, camera and timers, random state, reticles, menu text, name entry and the first frame on which a dying creature counts as a frag. A constructed level exercises the disabled editor and checks its saved bytes against the original writer. Draw comparisons use Grim calls before rasterization, including projectile trail vertices, impact sprites and all 1,470 terrain stamps per seed. The UI oracle captures ordered text and textured quads for both HUD layouts, every perk, secret messages, all four score boards and both parts of the scrolling credits. It compares text, position, size, rotation, atlas UVs, filter, blending and tint before rasterization. The full frame cases also cover the seasonal titles, Online menu, key rebinding and joystick calibration. The world oracle exercises both monster sprite banks and corpse retirement, both players and all six pickups, particle and smoke passes, rocket explosions, bomb damage and the four queued terrain scorch marks. It compares ordered Grim draws, both blend factors and the affected game state against the released executable. The projectile checks also cover two-player Sharpshooter sights, all four trail colors and rocket glow rotation. Terrain checks cover sharp and smooth filtering, single-quad and tiled drawing, and the generated target. The generator oracle uses seeded grass and mud, a black base, rectangular arenas and populated level layers to compare every draw, all twenty shadow passes, the clear color, camera and final CRT state. The FX queue cases compare all four writers, including disabled shells, the overflow slots, corpse replacement, and which marks survive a restart. They check the queue storage and CRT state after writes, then compare the ordered screen and terrain draws in both render modes. The VC6 scratch scores measure compiler similarity separately from these behavior checks.

## Running the native client

```sh
just run                                  # build and launch the native client
just run /path/to/game                     # use a specific game directory
just run --watch <run-id-or-replay-link>
just build                                # build without launching
just build --package                      # also produce a distributable
```

It needs wabt's `wasm2c`, SDL3 and libcurl.
The Linux package carries SDL3 and requires the system's `libcurl.so.4`;
macOS uses the OS-provided libcurl. Without a directory the client plays from
the Python game's data folder (`CRIMSON_RUNTIME_DIR`, else `banteg/crimsonland`
in the platform's user data), sharing its config, scores and replays. The
window opens fullscreen or windowed as `crimson.cfg` says, Alt+Enter switches
and saves the mode at once, as in the Python port. Into
either, it downloads the game files the folder lacks from the asset host.
`--package` lays out what ships in `build/dist`:
a macOS app bundle or a Linux folder carrying SDL3, or the web page's files;
[`client.yml`](../.github/workflows/client.yml) builds all three on every
change. Linux CI also boots the packaged executable under Xvfb against a
loopback service, verifies an outbox upload and a linked replay download, and
checks that the viewer advances. The full simulation checks above run the
module before `wasm2c`.

For unattended runs, `CRIMSON_CAPTURE=<dir>` with `CRIMSON_CAPTURE_FRAMES=n,...`
saves those frames' back buffers and quits, and `CRIMSON_INPUT` scripts the
mouse, keys and a virtual gamepad; such a run's clock moves 16 ms a frame, so scripted input lands
on the same frames (a run's seed still differs)
([`client/main.cpp`](client/main.cpp)). With a watched replay (`CRIMSON_WATCH`),
`CRIMSON_CAPTURE_TICK=<tick>` pauses playback on that tick and saves its frame instead, and
`CRIMSON_WATCH_STOP=<tick>` alone ends the run once that tick has drawn. `CRIMSON_WATCH_MOMENTS=<tick>,...` measures
several moments of one prepared replay: playback goes `CRIMSON_WATCH_WINDOW` ticks (240) before each, plays to it,
then goes on to the next, and the run ends after the last; `CRIMSON_CAPTURE` saves each moment's frame.
`CRIMSON_WATCH_CACHE=1` keeps the prepared replay in the game folder's `cache/prepared` for the next run of it
([replay-viewer.md](../docs/rewrite/replay-viewer.md#preparing)). A run any of these drive opens behind the
player's windows and plays on there; it ignores the desktop's mouse and keyboard, draws no cursor until its script
moves one, and reports errors on stderr instead of in a dialog.
`CRIMSON_PROFILE=<file>` records each frame the client shows as a JSON line: the replay tick and the ticks the frame
covered, wall time, live entities, memory, each pass's CPU time, the draws by pass, texture and target, the scene's
sizes and the targets, and on every 8th frame each pass's GPU time (`CRIMSON_PROFILE_GPU=<n>`: every n-th, 0 none, 1
all; OpenGL only, the browser records nothing). On macOS a timer query flushes the driver's command buffer, so a
timed frame drains the GPU and runs slow, and the frames after it make that up: `tools/profile.py` takes GPU times
from the timed frames and wall and CPU times as means over runs of 8 frames, within a few percent of an untimed run,
and slices a recording (`summary`, `worst`, `compare`, `timeline`). A scripted run it records keeps the unattended
clock and does not wait on vsync, and a watched replay with no tick to stop at plays to its end and quits. Compare
runs taken back to back. `CRIMSON_MUTE=1` silences the output
device and nothing else: the game still mixes its sounds and music, so a muted
run plays the same game ([`client/audio.cpp`](client/audio.cpp)).

`--watch` accepts a run id or a service link such as
`https://crimson.land/play/?watch=<run-id>`; links must name the configured
leaderboard's origin. The replay downloads while startup runs, then opens in
the same viewer as Watch from the high scores, with the run's card details.

The transport's loopback HTTP/TLS checks run on Linux and macOS in client CI:

```sh
python3 crimson-core/checks/native_network.py
```

## Running the web client

```sh
uv run python crimson-core/client/build.py --target web   # Emscripten, SDL3 port
```

`build/web/index.html` runs the same host on WebGPU, or WebGL2 without it. The game directory is
`/game` in IndexedDB: on first launch the page fetches the game files from
`?assets=<url>` (default `game/` beside the page) with a progress bar; when that
fails, it retries or takes the player's own game folder, either layout; and settings, saves and
high scores sync back a few seconds after the game writes them, when the tab is
hidden, and when the game quits ([`client/web/shell.html`](client/web/shell.html)).
One tab at a time owns the directory (a Web Lock), since IndexedDB takes each
sync as the whole tree and a stale tab would write over newer saves; another
tab's Play here asks the owner to quit, finalize its recording and sync before
handing over the lock. A failed sync keeps the original tab open. A waiting
player can force a takeover if the owner never answers.

On the start and quit screens, **Backups and recordings** exports and restores
the local progress, settings, score tables, recordings and queued or rejected
ranked uploads. Restoring replaces those files together. Download an individual
recording as a standard `.crd` for desktop playback. The separate private key
signs leaderboard runs and authorizes account access. A profile restore keeps
the current key. Settings changed in Options reach disk when the game quits.
It needs a secure context (HTTPS or localhost) for the lock, and no threads, so
no cross-origin isolation. A fullscreen icon shows when the pointer reaches its
corner, holding Escape for the game where the browser allows it. The page wears
the site's font and game buttons (`service/public/game.css`).

crimson.land serves the page at [`/play/`](https://crimson.land/play/): the
site's Worker answers `/play/game/<file>` from the asset bucket, same-origin,
for the three distributed files only ([`service/src/index.ts`](../service/src/index.ts)),
and `npm run play` in `service` stages the packaged web build for deploy. `npm run freeware`
then stages the 2002 freeware pages, which `npm run play` clears.
