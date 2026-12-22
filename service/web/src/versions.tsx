import { For, type JSX } from "solid-js";
import { GameButton } from "./button";
import { DOCS, type Screen } from "./pages";

// The versions you can play here: the 2002 freeware games (src/freeware.json), oldest first, then the main game.
// public/versions/ holds a screenshot of each.
const FREEWARE: { version: string; date: string; text: () => JSX.Element }[] = [
  {
    version: "1.0.2",
    date: "May 2002",
    text: () => (
      <>
        <p>The oldest version we could find. One player, sixteen perks and no music. Hum something!</p>
        <p>Survival has a trick of its own: hold Space to slow down time.</p>
      </>
    ),
  },
  {
    version: "1.3.0",
    date: "July 2002",
    text: () => (
      <>
        <p>Now with music and a two-player mode for sharing a keyboard. In Survival the aliens arrive from both sides, so watch your back!</p>
        <p>
          There are four secret levels. On the title screen hold left Ctrl and type <em>LEVELS</em>, then click the game mode until it
          says <em>Level Test</em>.
        </p>
      </>
    ),
  },
  {
    version: "1.4.0",
    date: "September 2002",
    text: () => (
      <>
        <p>The last freeware version, with new perks to pick from. Are you brave enough for Fatal Lottery?</p>
        <p>They say something strange happens if you die with exactly 666 experience points.</p>
      </>
    ),
  },
];

function Version(props: { version: string; date: string; href: string; image: string; children: JSX.Element }) {
  return (
    <article class="version">
      <a href={props.href} data-native tabIndex={-1} aria-hidden="true">
        <img src={props.image} width="240" height="180" alt="" loading="lazy" />
      </a>
      <div>
        <div class="news-bar">
          <h3>Crimsonland {props.version}</h3>
          <span>{props.date}</span>
        </div>
        {props.children}
        <GameButton label={`Play ${props.version}`} href={props.href} native />
      </div>
    </article>
  );
}

export const VERSIONS: Screen = {
  title: "Versions",
  quest: null,
  panels: [
    () => (
      <>
        <h2>Before 2003</h2>
        <p>
          Crimsonland started out as a freeware game. We've dug up three of the old versions and got them running again, right in your
          browser. Each one plays differently, so try them all!
        </p>
        <For each={FREEWARE}>
          {(game) => (
            <Version version={game.version} date={game.date} href={`/play/${game.version}/`} image={`/versions/${game.version}.jpg`}>
              {game.text()}
            </Version>
          )}
        </For>
        <p class="muted">
          You'll need a keyboard and mouse. These versions keep their own high scores in your browser and don't use the Internet high
          score lists. Curious? Read about{" "}
          <a href={`${DOCS}re/static/reference/game-evolution/`}>what changed between them</a>.
        </p>
      </>
    ),
    () => (
      <>
        <h2>The full game</h2>
        <Version version="1.9.93" date="June 2010" href="/play/" image="/versions/1.9.93.jpg">
          <p>
            28 weapons, 57 perks and 50 quests. This is the one with Internet high scores, replays, custom quests and online co-op.
          </p>
          <p>
            Tick <em>1.9.8</em> in the Play Game menu to play by the{" "}
            <a href={`${DOCS}rewrite/rules-1.9.8/`}>August 2003 rules</a>.
          </p>
        </Version>
      </>
    ),
  ],
};
