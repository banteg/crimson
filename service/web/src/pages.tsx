import { type Accessor, createSignal, For, type JSX, Show } from "solid-js";
import {
  type Board,
  BOARDS,
  type BoardView,
  type Build,
  BUILDS,
  type CustomQuest,
  type CustomQuestDetailView,
  type CustomQuestsListView,
  type FlagsView,
  type JoinView,
  type LoginView,
  type ModerationAction,
  type PlayAnalyticsView,
  type ProfileView,
  type QuestMenuView,
  type Role,
  type RunDetailView,
  DEFAULT_BUILD,
  FIXED_WEAPON_BONUSES,
  FIXED_WEAPON_PERKS,
} from "../../src/api-types";
import {
  boardFor,
  boardPath,
  buildTitle,
  pageBuild,
  type QuestBoard,
  questPage,
  type QuestPage,
  questPlayPath,
  questsPath,
  type SurvivalBoard,
  survivalPage,
  withBuild,
} from "../../src/paths";
import { get, moderate, post } from "./api";
import NEWS from "virtual:news";
import { formatLongDuration, formatPostDate, formatScore, quantity } from "./format";
import { GameButton } from "./button";
import { playerLabel, runLabel } from "./names";
import { gameplayPreference, setGameplayPreference } from "./analytics-preference";
import perkNames from "./perks.json";
import { PilotName, PlayerName, PROVIDER_LABELS, RunPlayers } from "./players";
import { runPanels, SIGNAL_LABELS } from "./run";
import { CoopAnalytics } from "./coop-analytics";
import { questTokens } from "./quest-source";
import { VERSIONS } from "./versions";
import weaponData from "./weapons.json";

// What a route shows once its data has arrived: the page title, the quest whose terrain the ground shows (null for
// the game's random terrain), and its panels, which slide in one after another.
export interface Screen {
  title: string | null;
  quest: string | null;
  panels: Panel[];
}

// A keyed panel stays on screen when the next screen has it in the same place, and adopts that panel's data, so its
// elements update in place: the quest menu holds still while its stage, hardcore box or quest changes.
export type Panel = (() => JSX.Element) & { key?: string; adopt?: (next: Panel) => void };

function keep<D>(key: string, data: D, view: (data: Accessor<D>) => JSX.Element): Panel {
  const [current, setCurrent] = createSignal(data);
  const panel = Object.assign(() => view(current), {
    key,
    data,
    adopt: (next: Panel) => setCurrent(() => (next as typeof panel).data),
  });
  return panel;
}

export interface Navigator {
  go(path: string, replace?: boolean): void;
  reload(): void;
}

const STAGES = ["I", "II", "III", "IV", "V"];
export const DOCS = "https://crimson.banteg.xyz/";
const RULES = `${DOCS}rewrite/ranked-rules/`;
const RULES_1_9_8 = `${DOCS}rewrite/rules-1.9.8/`;
const BUGS = `${DOCS}rewrite/original-bugs/`;
const BOTS = `${DOCS}rewrite/bots/`;


// The signed-in account and its role.
async function me(): Promise<{ account: number | null; role: Role }> {
  return (await get<{ account: number | null; role: Role }>("/api/me"))!;
}


const BOARD_NAMES: Record<Board, string> = {
  survival: "Survival",
  quests: "Quests",
  "quests-hardcore": "Quests, hardcore",
  "survival-coop": "Survival, co-op",
  "quests-coop": "Quests, co-op",
  "quests-hardcore-coop": "Quests, hardcore, co-op",
};
const WEAPONS: Record<string, { name: string; icon_index: number }> = weaponData;
const PERKS: Record<string, string> = perkNames;
const BONUS_NAMES: Record<number, string> = {
  2: "Energizer",
  3: "Weapon",
  4: "Weapon Power Up",
  5: "Nuke",
  6: "Double XP",
  7: "Shock Chain",
  8: "Fireblast",
  9: "Reflex Boost",
  10: "Shield",
  11: "Freeze",
  12: "MediKit",
  13: "Speed",
  14: "Fire Bullets",
};

function formatDuration(ms: number): string {
  const seconds = Math.floor(ms / 1000);
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

function Weapon(props: { id: number }) {
  const weapon = () => WEAPONS[props.id];
  return (
    <span class="weapon">
      <Show when={weapon() && weapon()!.icon_index < 32}>
        <span
          class="weapon-icon"
          aria-hidden="true"
          style={{ "background-position": `${-(weapon()!.icon_index % 4) * 32}px ${-Math.floor(weapon()!.icon_index / 4) * 16}px` }}
        />
      </Show>
      {weapon()?.name ?? "Unknown"}
    </span>
  );
}

// A run's replay, watched in the browser game; a compact row keeps the icon. A retired run no longer plays as recorded,
// so it has none here, and its file downloads from the run's page.
function WatchLink(props: { run: string; retired?: string | null; compact?: boolean }) {
  return (
    <Show when={!props.retired}>
      <a class="watch" href={`/play/?watch=${props.run}`} data-native title="Watch replay" aria-label="Watch replay">
        <svg viewBox="0 0 10 10" aria-hidden="true">
          <path d="M2 1l7 4-7 4z" fill="currentColor" />
        </svg>
        <Show when={!props.compact}>Watch</Show>
      </a>
    </Show>
  );
}

// A board's rows; a compact table, for the home page, keeps the rank, player and score, and Watch. A bot board names
// each run's bot, as its replay declares it.
function BoardTable(props: { view: BoardView; compact?: boolean }) {
  const bots = () => props.view.category === "bot";
  const full = () => !props.compact;
  return (
    <Show when={props.view.rows.length} fallback={<p class="muted">No scores yet.</p>}>
      <div class="board-table" classList={{ "board-compact": props.compact }}>
        <table>
          <thead>
            <tr>
              <th class="n">Rank</th>
              <th>Player</th>
              <Show when={bots() && full()}>
                <th>Bot</th>
              </Show>
              <th class="n">Score</th>
              <Show when={full()} fallback={<th />}>
                <th>Run</th>
                <th class="n" title="The time the game lasted">Game time</th>
                <th title="Most used weapon during the game">Weapon</th>
                <th>Replay</th>
              </Show>
            </tr>
          </thead>
          <tbody>
            <For each={props.view.rows}>
              {(row) => (
                <tr>
                  <td class="n">{row.rank}</td>
                  <td class="board-player">
                    <RunPlayers player={row.player} team={row.team} tag={false} />
                    <Show when={props.compact && row.pilot}>
                      {(pilot) => (
                        <span class="board-pilot muted">
                          <PilotName pilot={pilot()} />
                        </span>
                      )}
                    </Show>
                  </td>
                  <Show when={bots() && full()}>
                    <td>
                      <Show when={row.pilot} fallback={<span class="muted" title="The replay names no bot">-</span>}>
                        {(pilot) => <PilotName pilot={pilot()} />}
                      </Show>
                    </td>
                  </Show>
                  <td class="n">
                    <a class="run" href={`/runs/${row.run}`}>
                      {formatScore(props.view.board, row.score)}
                    </a>
                  </td>
                  <Show when={full()}>
                    <td>
                      <a class="run-details" href={`/runs/${row.run}`}>Details →</a>
                    </td>
                    <td class="n">{formatDuration(row.elapsed_ms)}</td>
                    <td>
                      <Weapon id={row.most_used_weapon_id} />
                    </td>
                    <td>
                      <WatchLink run={row.run} />
                    </td>
                  </Show>
                  <Show when={!full()}>
                    <td>
                      <WatchLink run={row.run} compact />
                    </td>
                  </Show>
                </tr>
              )}
            </For>
          </tbody>
        </table>
      </div>
    </Show>
  );
}

// How a bot gets onto the bot boards.
const BotInvite = () => (
  <p class="muted">
    Written a bot? This list is for computer-controlled and tool-assisted games. We check the same <a href={RULES}>rules</a>.
    Set <code>CRIMSON_PILOT_NAME</code> before recording in Python to give your bot a name. <a href={BOTS}>How to enter a bot</a>
  </p>
);

// The game's quest screen: its layout and colors (quest_select_menu_update), red rows on hardcore. The hardcore box
// keeps to one player's or the co-op boards, and every link to the menu's build.
function QuestMenu(props: { view: QuestMenuView; current?: string }) {
  const hardcore = () => BOARDS[props.view.board].hardcore;
  const toggle = () =>
    questsPath(
      boardFor(true, !hardcore(), BOARDS[props.view.board].players > 1) as QuestMenuView["board"],
      props.current ?? props.view.stage,
      props.view.build,
    );
  return (
    <div class="quest-menu" classList={{ "hardcore-on": hardcore() }}>
      <span class="label">Quest:</span>
      <nav class="stages">
        <For each={STAGES}>
          {(numeral, i) => (
            <a classList={{ on: i() + 1 === props.view.stage }} style={{ left: `${88 + i() * 36}px` }} href={questsPath(props.view.board, i() + 1, props.view.build)}>
              <img src={`/ui/stage${i() + 1}.png`} alt={numeral} />
            </a>
          )}
        </For>
      </nav>
      <a class="hardcore" href={toggle()}>
        <img src={`/ui/check-${hardcore() ? "on" : "off"}.png`} alt="" />
        Hardcore
      </a>
      <ol class="quests">
        <For each={props.view.quests}>
          {(quest) => (
            <li>
              <a classList={{ on: quest.quest === props.current }} href={questsPath(props.view.board, quest.quest, props.view.build)}>
                <span class="n">{quest.quest}</span>
                {quest.title}
              </a>
              <Show when={quest.players}>
                <span class="count">{quest.players}</span>
              </Show>
            </li>
          )}
        </For>
      </ol>
    </div>
  );
}

// As in the game's main menu, draw each label twice, the second time additively.
function MenuItem(props: { label: string; image: string; href: string; native?: boolean; wide?: boolean }) {
  return (
    <a class="menu-item" classList={{ wide: props.wide }} href={props.href} data-native={props.native ? "" : undefined} aria-label={props.label}>
      <img src={props.image} alt="" />
      <img src={props.image} alt="" />
    </a>
  );
}

// A command to type, in the game console's colors; a click copies it.
function Command(props: { children: string; label?: string }) {
  const [copied, setCopied] = createSignal(false);
  const copy = async () => {
    await navigator.clipboard.writeText(props.children);
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  };
  return (
    <button type="button" class="command" classList={{ copied: copied() }} title="Copy" onClick={copy}>
      {props.label ?? props.children}
    </button>
  );
}

async function runPage(id: string, nav: Navigator): Promise<Screen> {
  const detail = await get<RunDetailView>(`/api/runs/${id}`);
  if (!detail) return notFound();
  const quest = detail.custom_slots ? `slots:${detail.custom_slots.join(",")}` : detail.quest.includes(".") ? detail.quest : null;
  return { title: `${runLabel(detail)} · ${buildTitle(detail.title, detail.build)}`, quest, panels: runPanels(detail, nav.reload) };
}

function notFound(): Screen {
  return { title: "Not found", quest: null, panels: [() => <p>We couldn't find that page. <a href="/">Back to the main menu</a></p>] };
}

const NOTICES: Record<string, (provider: string) => string> = {
  linked: (p) => `Linked ${p}.`,
  cancelled: (p) => `${p} sign-in was cancelled.`,
  failed: (p) => `Could not link ${p}. Please try again.`,
  joined: () => "Your game now uses this account.",
  switched: () => "You signed in from another tab. Check the profile name before linking your login.",
  deleted: () => "Your account has been deleted.",
};

function notice(url: URL): string | null {
  const kind = url.searchParams.get("notice");
  const make = kind ? NOTICES[kind] : undefined;
  return make ? make(PROVIDER_LABELS[url.searchParams.get("provider") ?? ""] ?? "") : null;
}

function withNotice(url: URL, screen: Screen): Screen {
  const text = notice(url);
  return text ? { ...screen, panels: [() => <p class="notice">{text}</p>, ...screen.panels] } : screen;
}

async function home(): Promise<Screen> {
  const [humans, bots] = await Promise.all([
    get<BoardView>("/api/survival?limit=10"),
    get<BoardView>("/api/survival?limit=10&category=bot"),
  ]);
  return {
    title: null,
    quest: null,
    panels: [
      () => (
        <div class="welcome">
          <div>
            <h2>Welcome to Crimsonland!</h2>
            <p>
              The object of the game is to stay alive as long as possible. To make things a little more difficult,
              we have included several thousand monsters.
            </p>
            <p>You get 28 weapons and 57 perks. For a two-player game, please supply your own friend.</p>
            <p>Play in your browser. No installation required!</p>
          </div>
          <nav aria-label="Game menu">
            <MenuItem label="Play Game" image="/ui/play-game.png" href="/play/" native />
            <MenuItem label="Custom Quests" image="/ui/custom-quests.png" href="/custom" wide />
          </nav>
        </div>
      ),
      () => (
        <>
          <h2>Latest News</h2>
          <For each={NEWS.slice(0, HOME_NEWS)}>{(post) => <NewsPost post={post} />}</For>
          <p><a href="/news">News archive</a></p>
        </>
      ),
      () => (
        <>
          <h2>Before 2003</h2>
          <p>
            Crimsonland started out as a freeware game in 2002. Three of the old versions are <a href="/versions">ready to play</a> in your
            browser. No download required!
          </p>
        </>
      ),
      () => (
        <>
          <h2>Survival Top 10</h2>
          <p>
            Think you can do better? Tick <em>Ranked</em> in the Play Game menu before you start.
            Click the arrow next to a score to watch the replay.
          </p>
          <div class="home-boards">
            <div>
              <h3>Humans</h3>
              <BoardTotals view={humans!} />
              <BoardTable view={humans!} compact />
            </div>
            <div>
              <h3>Bots</h3>
              <BoardTotals view={bots!} />
              <BoardTable view={bots!} compact />
            </div>
          </div>
          <p>
            <a href="/survival">All Survival scores</a> · <a href="/quests">Quest times</a> · <a href="/custom">Custom Quests</a>
          </p>
        </>
      ),
    ],
  };
}

const HOME_NEWS = 2;

// A post as the original crimsonland.com set its news: the title and the date on a bar, then the text.
function NewsPost(props: { post: (typeof NEWS)[number] }) {
  return (
    <article class="news">
      <div class="news-bar">
        <h3>{props.post.title}</h3>
        <time datetime={props.post.date}>{formatPostDate(props.post.date)}</time>
      </div>
      <div innerHTML={props.post.html} />
    </article>
  );
}

// Every post in one panel, as the original's news ran down one column; a panel each would stagger leaving the page.
const NEWS_SCREEN: Screen = {
  title: "News",
  quest: null,
  panels: [
    () => (
      <>
        <h2>News Archive</h2>
        <For each={NEWS}>{(post) => <NewsPost post={post} />}</For>
      </>
    ),
  ],
};

// Every ranked run on a board together, under its heading; Survival counts the time survived, a quest the time played.
function BoardTotals(props: { view: BoardView }) {
  const totals = () => props.view.totals;
  return (
    <Show when={totals().runs}>
      <p class="board-totals muted">
        {quantity(totals().runs, "run")} · {quantity(totals().kills, "frag")} · {formatLongDuration(totals().elapsed_ms)}{" "}
        {BOARDS[props.view.board].quests ? "played" : "survived"}
      </p>
    </Show>
  );
}

// A board's human runs, then its bot runs.
function rulesQuery(): string {
  const rules = new URLSearchParams(window.location.search).get("rules");
  return rules === "1" || rules === "2" ? `&rules=${rules}` : "";
}

function RulesFilter() {
  return <nav aria-label="Replay rules">
    <a data-native href={window.location.pathname}>All rules</a>{" · "}
    <a data-native href={`${window.location.pathname}?rules=1`}>Rules 1</a>{" · "}
    <a data-native href={`${window.location.pathname}?rules=2`}>Rules 2</a>
  </nav>;
}

function boardPanels(humans: BoardView, bots: BoardView): Panel[] {
  return [
    () => (
      <>
        <h2>{humans.title}</h2>
        {/* Only 1.9.93's boards have rules to filter: 1.9.8 rules arrived with rules 2 (validateReplay). */}
        <Show when={humans.build === DEFAULT_BUILD}>
          <RulesFilter />
        </Show>
        <BoardTotals view={humans} />
        <BoardTable view={humans} />
      </>
    ),
    () => (
      <>
        <h2>{bots.title} · bots</h2>
        <BoardTotals view={bots} />
        <BotInvite />
        <BoardTable view={bots} />
      </>
    ),
  ];
}

// The builds' boards of the page at `path`: 1.9.93's, or 1.9.8's, whose runs rank apart.
function BuildSwitch(props: { path: string; build: Build }) {
  return (
    <span class="buttons">
      <For each={Object.keys(BUILDS) as Build[]}>
        {(build) => <GameButton label={build} href={withBuild(props.path, build)} on={build === props.build} />}
      </For>
    </span>
  );
}

// What a 1.9.8 board holds.
const BuildNote = (props: { build: Build }) => (
  <Show when={props.build !== DEFAULT_BUILD}>
    <p class="muted">These scores use the <a href={RULES_1_9_8}>1.9.8 rules</a>. Choose 1.9.93 for the other list.</p>
  </Show>
);

// The leaderboards' switch: Survival or the quests, one player's boards or a co-op pair's, 1.9.93's boards or 1.9.8's.
// Each switch keeps the others, and on the quests the stage or quest and the hardcore box too.
function BoardSwitch(props: { board: Board; build: Build; at?: number | string }) {
  const quests = BOARDS[props.board].quests, coop = BOARDS[props.board].players > 1;
  const to = (inQuests: boolean, inCoop: boolean) =>
    inQuests
      ? questsPath(boardFor(true, BOARDS[props.board].hardcore, inCoop) as QuestBoard, quests ? (props.at ?? 1) : 1, props.build)
      : boardPath(boardFor(false, false, inCoop), "", props.build);
  const here = quests ? questsPath(props.board as QuestBoard, props.at ?? 1) : boardPath(props.board, "");
  return (
    <>
      <nav class="board-switch">
        <span class="buttons">
          <GameButton label="Survival" href={to(false, coop)} on={!quests} />
          <GameButton label="Quests" href={to(true, coop)} on={quests} />
        </span>
        <span class="buttons">
          <GameButton label="1 player" href={to(quests, false)} on={!coop} />
          <GameButton label="2 players" href={to(quests, true)} on={coop} />
        </span>
        <BuildSwitch path={here} build={props.build} />
      </nav>
      <Show when={coop}>
        <p class="muted">Teams of two rank together. Choose <em>Play co-op</em> on the <a href="/play/" data-native>Play page</a> to invite a friend.</p>
      </Show>
      <BuildNote build={props.build} />
    </>
  );
}

async function survival(board: SurvivalBoard, build: Build): Promise<Screen> {
  const path = boardPath(board, "");
  const [humans, bots] = await Promise.all([
    get<BoardView>(`/api${path}?category=human&build=${build}${rulesQuery()}`),
    get<BoardView>(`/api${path}?category=bot&build=${build}${rulesQuery()}`),
  ]);
  return { title: buildTitle(humans!.title, build), quest: null, panels: [() => <BoardSwitch board={board} build={build} />, ...boardPanels(humans!, bots!)] };
}

// A stage's quest menu, and with a quest, its boards.
async function quests(page: QuestPage, build: Build): Promise<Screen> {
  const api = (at: number | string) => `/api${questsPath(page.board, at)}?build=${build}`;
  const [menu, humans, bots] = await Promise.all([
    get<QuestMenuView>(api(page.stage)),
    page.quest && get<BoardView>(`${api(page.quest)}&category=human${rulesQuery()}`),
    page.quest && get<BoardView>(`${api(page.quest)}&category=bot${rulesQuery()}`),
  ]);
  const menuPanel = keep("quest-menu", { menu: menu!, quest: page.quest ?? undefined }, (data) => <QuestMenu view={data().menu} current={data().quest} />);
  const coop = BOARDS[page.board].players > 1;
  const panel = [() => <BoardSwitch board={page.board} build={build} at={page.quest ?? page.stage} />, menuPanel];
  if (!humans || !bots) return { title: buildTitle(`Quests ${STAGES[page.stage - 1]}${coop ? " · co-op" : ""}`, build), quest: `${page.stage}.1`, panels: panel };
  return { title: buildTitle(humans.title, build), quest: page.quest, panels: [...panel, ...boardPanels(humans, bots)] };
}

function spawnColor(spawnId: number): string {
  if (spawnId >= 0x07 && spawnId <= 0x10 && spawnId !== 0x0e && spawnId !== 0x0f) return "#e8a838";
  if (spawnId >= 0x11 && spawnId <= 0x19) return "#c084fc";
  if (spawnId === 0x00 || spawnId >= 0x41) return "#a3e635";
  if (spawnId === 0x04 || spawnId === 0x1c || (spawnId >= 0x2e && spawnId <= 0x31)) return "#34d399";
  if (spawnId === 0x01 || spawnId === 0x03 || spawnId === 0x05 || spawnId === 0x1b || (spawnId >= 0x32 && spawnId <= 0x40 && spawnId !== 0x36)) return "#60a5fa";
  return "#f87171";
}

function QuestPreviewSvg(props: { quest: CustomQuest }) {
  const entries = () => props.quest.entries;
  const totalCopies = () => entries().reduce((sum, e) => sum + e.count, 0);
  const lastSpawnMs = () => Math.max(0, ...entries().map((e) => e.trigger_ms));
  const maxTriggerMs = () => Math.max(1000, lastSpawnMs());
  const toMap = (coord: number) => 32 + ((coord + 256) / 1536) * 256;
  const arenaStart = toMap(0);
  const arenaSize = toMap(1024) - arenaStart;
  return (
    <div class="quest-preview" style={{ display: "flex", gap: "20px", "flex-wrap": "wrap", "align-items": "center", margin: "12px 0" }}>
      <svg viewBox="0 0 320 320" width="240" height="240" style={{ background: "rgba(0,0,0,0.35)", "border-radius": "6px", border: "1px solid rgba(255,255,255,0.12)" }}>
        <rect x={arenaStart} y={arenaStart} width={arenaSize} height={arenaSize} fill="rgba(255,255,255,0.03)" stroke="rgba(255,255,255,0.28)" stroke-width="1" />
        <line x1={toMap(512)} y1={arenaStart} x2={toMap(512)} y2={arenaStart + arenaSize} stroke="rgba(255,255,255,0.08)" stroke-dasharray="3 3" />
        <line x1={arenaStart} y1={toMap(512)} x2={arenaStart + arenaSize} y2={toMap(512)} stroke="rgba(255,255,255,0.08)" stroke-dasharray="3 3" />
        <circle cx={toMap(512)} cy={toMap(512)} r="3" fill="#fff" opacity="0.7" />
        <For each={entries()}>
          {(entry) => (
            <circle
              cx={Math.max(8, Math.min(312, toMap(entry.pos.x)))}
              cy={Math.max(8, Math.min(312, toMap(entry.pos.y)))}
              r={Math.min(9, 2.5 + Math.log2(entry.count + 1) * 1.4)}
              fill={spawnColor(entry.spawn_id)}
              opacity="0.78"
            />
          )}
        </For>
      </svg>
      <div style={{ flex: "1", "min-width": "240px" }}>
        <p class="muted" style={{ margin: "0 0 6px" }}>
          Spawns: <b>{entries().length} / 256</b> entries · <b>{totalCopies().toLocaleString("en-US")}</b> template {totalCopies() === 1 ? "copy" : "copies"} · last spawn at{" "}
          <b>{formatDuration(lastSpawnMs())}</b>
        </p>
        <svg viewBox="0 0 400 44" width="100%" height="44" style={{ background: "rgba(0,0,0,0.35)", "border-radius": "4px", border: "1px solid rgba(255,255,255,0.12)" }}>
          <For each={entries()}>
            {(entry) => {
              const x = 12 + (entry.trigger_ms / maxTriggerMs()) * 376;
              const h = Math.min(32, 6 + Math.log2(entry.count + 1) * 6);
              return <line x1={x} y1={38 - h} x2={x} y2={38} stroke={spawnColor(entry.spawn_id)} stroke-width="2" opacity="0.8" />;
            }}
          </For>
        </svg>
        <p class="muted" style={{ "font-size": "12px", margin: "4px 0 0" }}>
          <span style={{ color: "#f87171" }}>●</span> Aliens · <span style={{ color: "#60a5fa" }}>●</span> Spiders ·{" "}
          <span style={{ color: "#34d399" }}>●</span> Lizards · <span style={{ color: "#a3e635" }}>●</span> Zombies ·{" "}
          <span style={{ color: "#e8a838" }}>●</span> Nests · <span style={{ color: "#c084fc" }}>●</span> Formations
        </p>
      </div>
    </div>
  );
}

function QuestRestrictions(props: { quest: CustomQuest }) {
  const fixedWeapon = () => props.quest.no_weapons.length === 32 && FIXED_WEAPON_BONUSES.every((id) => props.quest.no_bonuses.includes(id));
  // A fixed weapon already says no Weapon bonus, weapon perks or weapon drops; the lists name only the rest.
  const unless = (ids: number[], implied: number[]) => (fixedWeapon() ? ids.filter((id) => !implied.includes(id)) : ids);
  const bonuses = () => unless(props.quest.no_bonuses, FIXED_WEAPON_BONUSES).map((id) => BONUS_NAMES[id] ?? `Bonus ${id}`);
  const perks = () => unless(props.quest.no_perks, FIXED_WEAPON_PERKS).map((id) => PERKS[id] ?? `Perk ${id}`);
  const weapons = () => (fixedWeapon() ? [] : props.quest.no_weapons.map((id) => WEAPONS[id]?.name ?? `Weapon ${id}`));
  const lists = () => [
    ...(bonuses().length ? [`No bonuses: ${bonuses().join(", ")}`] : []),
    ...(perks().length ? [`No perks: ${perks().join(", ")}`] : []),
    ...(weapons().length ? [`No weapon drops: ${weapons().join(", ")}`] : []),
  ];
  return (
    <Show when={fixedWeapon() || lists().length}>
      <p class="muted">
        <Show when={fixedWeapon()}>
          <b>Fixed weapon</b> (no weapon drops, Weapon bonus or weapon perks)
          <Show when={lists().length}> · </Show>
        </Show>
        {lists().join(" · ")}
      </p>
    </Show>
  );
}

// The custom quests, with their best times and players on a build's boards.
async function customQuests(build: Build): Promise<Screen> {
  const list = (await get<CustomQuestsListView>(`/api/custom?build=${build}`))!;
  return {
    title: buildTitle("Custom Quests", build),
    quest: null,
    panels: [
      () => (
        <>
          <nav class="board-switch">
            <BuildSwitch path="/custom" build={build} />
          </nav>
          <BuildNote build={build} />
        </>
      ),
      () => (
        <>
          <h2>Custom Quests</h2>
          <p>
            Finished all 50 quests? Here are a few more, made by other players. Click a title for the map and high scores,
            or click <em>Play</em> to try it yourself.
          </p>
          <p>Every quest here comes with a replay of somebody finishing it. Handy if you think one is impossible!</p>
          <Show when={list.quests.length} fallback={<p class="muted">No custom quests published yet.</p>}>
            <div class="board-table">
              <table>
                <thead>
                  <tr>
                    <th>Quest</th>
                    <th>Author</th>
                    <th>Weapon</th>
                    <th class="n">Entries</th>
                    <th class="n">Best</th>
                    <th class="n">Players</th>
                    <th>Play</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={list.quests}>
                    {(q) => (
                      <tr>
                        <td>
                          <a href={withBuild(`/custom/${q.id}`, build)}>{q.title}</a>
                        </td>
                        <td>
                          {q.creator ? <PlayerName player={q.creator} tag={false} /> : (q.author ?? "-")}
                        </td>
                        <td>
                          <Weapon id={q.start_weapon_id} />
                        </td>
                        <td class="n">{q.entry_count}</td>
                        <td class="n">{q.top_score !== null ? formatScore("quests", q.top_score) : "-"}</td>
                        <td class="n">{q.players}</td>
                        <td>
                          <a class="watch" href={questPlayPath(q.id, build)} data-native>
                            Play →
                          </a>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
          </Show>
        </>
      ),
      () => (
        <>
          <h3>Make your own quest</h3>
          <p>
            <a href="https://docs.astral.sh/uv/getting-started/installation/">Install uv</a> and save your quest as <code>my.quest</code>.
            See the <a href={`${DOCS}formats/quest-dsl/`}>quest writing guide</a> or give the{" "}
            <a href="/custom/llm.txt" data-native>plain text reference</a> to an AI.
          </p>
          <p>First, play your quest and finish it.</p>
          <Command>uvx --from 'crimsonland[quests]' crimson quest play my.quest</Command>
          <p>Then send us your quest and the winning replay.</p>
          <Command>uvx --from 'crimsonland[quests]' crimson quest publish my.quest</Command>
          <p class="muted">Click either command to copy it.</p>
        </>
      ),
    ],
  };
}

async function customQuestPage(id: string, build: Build): Promise<Screen> {
  const [detail, bots] = await Promise.all([
    get<CustomQuestDetailView>(`/api/custom/${id}?category=human&build=${build}${rulesQuery()}`),
    get<CustomQuestDetailView>(`/api/custom/${id}?category=bot&build=${build}${rulesQuery()}`),
  ]);
  if (!detail || !bots) return notFound();
  const def = detail.definition;
  const slots = `slots:${def.terrain_slots.join(",")}`;
  return {
    title: buildTitle(detail.title, build),
    quest: slots,
    panels: [
      () => (
        <>
          <h2>{detail.title}</h2>
          <p class="muted">
            <Show when={detail.creator}>
              {(creator) => (
                <>
                  Published by <PlayerName player={creator()} tag={false} /> ·{" "}
                </>
              )}
            </Show>
            <Show when={detail.author && detail.author !== detail.creator?.name}>recipe by {detail.author} · </Show>
            {new Date(detail.created_at).toISOString().slice(0, 10)} · ID <code>{detail.id}</code>
          </p>
          <p>
            Starting weapon: <Weapon id={def.start_weapon_id} />
          </p>
          <QuestRestrictions quest={def} />
          <QuestPreviewSvg quest={def} />
          <p class="buttons">
            <GameButton label="Play quest" href={questPlayPath(detail.id, build)} native />
            <GameButton label="Watch replay" href={`/play/?watch=${detail.first_run_id}`} native />
          </p>
        </>
      ),
      () => (
        <>
          <nav class="board-switch">
            <BuildSwitch path={`/custom/${detail.id}`} build={build} />
          </nav>
          <BuildNote build={build} />
        </>
      ),
      ...boardPanels(detail.board, bots.board),
      ...(detail.source_state === "pending" ? [() => <p class="muted">We're checking that the recipe matches the quest in the replay.</p>] : []),
      ...(detail.source_state === "rejected" ? [() => <p class="muted">This recipe produced a different quest. The author can send the recipe and seed again.</p>] : []),
      ...(detail.source
        ? [
            () => (
              <>
                <h3>Recipe (.quest)</h3>
                <p class="muted">
                  Construction seed: <code>{detail.seed}</code> · <a href="/custom/llm.txt" data-native>Quest reference (plain text)</a>
                </p>
                <pre class="quest-source" tabIndex={0} aria-label="Quest recipe source">
                  <code><For each={questTokens(detail.source!)}>{(token) => token.kind
                    ? <span class={`syntax-${token.kind}`}>{token.text}</span> : token.text}</For></code>
                </pre>
                <p>
                  <Command label="Copy recipe">{detail.source!}</Command>
                </p>
              </>
            ),
          ]
        : []),
    ],
  };
}

function AccountControls(props: { profile: ProfileView; nav: Navigator }) {
  // Each change names this page's account, which the service refuses once the browser signed in to another one.
  const account = props.profile.player.id;
  const act = async (path: string, then: () => void) => {
    const result = await post(path, { account });
    if (result.ok) then();
    else {
      alert(result.reason);
      props.nav.reload();
    }
  };
  return (
    <>
      <h2>Your account</h2>
      <Show when={props.profile.account!.providers.length}>
        <p class="muted">
          Link a login to show your handle on the high score lists. To add scores from another computer,
          link the same login there. <a href="/privacy">What we store</a>
        </p>
        <p class="buttons">
          <For each={props.profile.account!.providers}>
            {(provider) => (
              <Show
                when={provider.linked}
                fallback={<GameButton label={`Link ${provider.label}`} href={`/auth/${provider.name}/start?account=${account}`} native />}
              >
                <GameButton label={`Unlink ${provider.label}`} onClick={() => act(`/api/account/unlink/${provider.name}`, props.nav.reload)} />
              </Show>
            )}
          </For>
        </p>
      </Show>
      <p>
        <GameButton label="Sign out" onClick={() => act("/api/logout", () => props.nav.go("/"))} />
      </p>
      <h3>Delete account</h3>
      <p class="muted">
        This deletes your runs, replay files, names, links, keys and sessions from the site. Your partner keeps
        your co-op runs, which list you as a deleted player. The game keeps its key. Playing ranked again starts a new account.
      </p>
      <p>
        <GameButton
          label="Delete account"
          danger
          onClick={() => confirm("Delete this account and all its runs?") && act("/api/account/delete", () => props.nav.go("/?notice=deleted"))}
        />
      </p>
    </>
  );
}

// A moderator's view of an account: its role, its overlapping runs, and the bot mark.
function AccountModerationPanel(props: { profile: ProfileView; viewer: Role; nav: Navigator }) {
  const id = props.profile.player.id;
  const moderation = props.profile.moderation!;
  const act = async (path: string, body: Record<string, unknown>) => (await moderate(path, body)) && props.nav.reload();
  return (
    <>
      <h3>Moderation</h3>
      <p class="muted">
        Role: {moderation.role || "player"} · {moderation.overlapping_runs} runs accepted sooner after the previous one than their own game time
      </p>
      <p class="buttons">
        <Show
          when={props.profile.player.bot}
          fallback={<GameButton label="Mark as bot" onClick={() => act(`/api/mod/accounts/${id}`, { bot: true })} />}
        >
          <GameButton label="Unmark bot" onClick={() => act(`/api/mod/accounts/${id}`, { bot: false })} />
        </Show>
        <Show when={props.viewer === "admin" && moderation.role !== "admin"}>
          <Show
            when={moderation.role === "mod"}
            fallback={<GameButton label="Make moderator" onClick={() => act(`/api/mod/roles/${id}`, { role: "mod" })} />}
          >
            <GameButton label="Revoke moderator" onClick={() => act(`/api/mod/roles/${id}`, { role: "" })} />
          </Show>
        </Show>
      </p>
    </>
  );
}

async function profile(id: number, nav: Navigator): Promise<Screen> {
  const [view, viewer] = await Promise.all([get<ProfileView>(`/api/players/${id}`), me()]);
  if (!view) return notFound();
  // The typed names, where they say more than the shown one.
  const history = view.names.some((name) => name !== view.player.name);
  return {
    title: playerLabel(view.player),
    quest: null,
    panels: [
      () => (
        <>
          <h2 class="player">
            <PlayerName player={view.player} heading />
            <Show when={view.player.name !== null}>
              <span class="muted fingerprint"> {view.player.fingerprint}</span>
            </Show>
          </h2>
          <Show when={history}>
            <p class="muted">Names: {view.names.join(", ")}</p>
          </Show>
          <h3>Runs</h3>
          <Show when={view.runs.length} fallback={<p class="muted">No scores yet.</p>}>
            <div class="board-table">
              <table>
                <thead>
                  <tr>
                    <th>Board</th>
                    <th class="n">Score</th>
                    <th>Run</th>
                    <th>Version</th>
                    <th>Accepted</th>
                    <th>Replay</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={view.runs}>
                    {(run) => (
                      <tr>
                        <td>
                          <a href={boardPath(run.board, run.quest, run.build)}>
                            {BOARD_NAMES[run.board]} {run.quest}
                          </a>
                          <Show when={run.team?.filter((seat) => seat.player?.id !== view.player.id)}>
                            {(partners) => (
                              <Show when={partners().length}>
                                <span class="muted">
                                  {" with "}
                                  <RunPlayers player={view.player} team={partners()} tag={false} />
                                </span>
                              </Show>
                            )}
                          </Show>
                          <Show when={run.category === "bot"}>
                            <span class="tag">bot</span>
                          </Show>
                          <Show when={run.build !== DEFAULT_BUILD}>
                            <span class="tag">{run.build} rules</span>
                          </Show>
                          <Show when={run.retired}>
                            {(reason) => <span class="tag" title={reason()}>retired</span>}
                          </Show>
                        </td>
                        <td class="n">
                          <a class="run" href={`/runs/${run.id}`}>
                            {formatScore(run.board, run.score)}
                          </a>
                        </td>
                        <td>
                          <a class="run-details" href={`/runs/${run.id}`}>Details →</a>
                        </td>
                        <td>R{run.rules} · {run.game_version.split("+", 1)[0]}</td>
                        <td>{new Date(run.accepted_at).toISOString().slice(0, 10)}</td>
                        <td>
                          <WatchLink run={run.id} retired={run.retired} />
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
          </Show>
        </>
      ),
      ...(view.moderation ? [() => <AccountModerationPanel profile={view} viewer={viewer.role} nav={nav} />] : []),
      ...(view.account ? [() => <AccountControls profile={view} nav={nav} />] : []),
    ],
  };
}

// A log entry's account or run, linked to its page.
function LogSubject(props: { subject: string }) {
  const [kind, id] = props.subject.split(" ");
  const href = kind === "account" ? `/players/${id}` : kind === "run" ? `/runs/${id}` : null;
  return href ? <a href={href}>{kind === "run" ? `run ${id!.slice(0, 12)}` : props.subject}</a> : <>{props.subject}</>;
}

// The flagged human runs, the runs left to measure, and the moderation log.
async function moderation(nav: Navigator): Promise<Screen> {
  const response = await fetch("/api/mod/flags");
  if (!response.ok) return { title: "Moderation", quest: null, panels: [() => <p>Moderators only.</p>] };
  const flags = (await response.json()) as FlagsView;
  const { actions } = (await get<{ actions: ModerationAction[] }>("/api/mod/log"))!;
  const measure = async () => {
    const result = await post("/api/mod/measure");
    if (result.ok) nav.reload();
  };
  return {
    title: "Moderation",
    quest: null,
    panels: [
      () => (
        <>
          <h2>Flagged runs</h2>
          <p class="muted">
            These games are on the human lists but have input patterns that resemble bot play. Flags alone leave scores in place. To move them, mark the account or change the category on a run's page.
            See <a href={BOTS}>bots</a>.
          </p>
          <Show when={flags.unmeasured}>
            <p class="buttons">
              <span class="muted">{flags.unmeasured} runs not measured yet. </span>
              <GameButton label="Measure more" onClick={measure} />
            </p>
          </Show>
          <Show when={flags.runs.length} fallback={<p class="muted">No flagged runs.</p>}>
            <div class="board-table">
              <table>
                <thead>
                  <tr>
                    <th>Player</th>
                    <th>Board</th>
                    <th class="n">Score</th>
                    <th>Flags</th>
                    <th>Accepted</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={flags.runs}>
                    {(run) => (
                      <tr>
                        <td>
                          <RunPlayers player={run.player} team={run.team} />
                        </td>
                        <td>
                          {BOARD_NAMES[run.board]} {run.quest}
                          <Show when={run.build !== DEFAULT_BUILD}>
                            <span class="tag">{run.build} rules</span>
                          </Show>
                        </td>
                        <td class="n">
                          <a class="run" href={`/runs/${run.id}`}>
                            {formatScore(run.board, run.score)}
                          </a>
                        </td>
                        <td class="flag">{run.flagged.map((name) => SIGNAL_LABELS[name]).join(", ")}</td>
                        <td>{new Date(run.accepted_at).toISOString().slice(0, 10)}</td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </div>
          </Show>
        </>
      ),
      () => (
        <>
          <h3>Log</h3>
          <Show when={actions.length} fallback={<p class="muted">Nothing yet.</p>}>
            <table>
              <tbody>
                <For each={actions}>
                  {(action) => (
                    <tr>
                      <td class="muted">{new Date(action.at).toISOString().slice(0, 16).replace("T", " ")}</td>
                      <td>
                        <LogSubject subject={action.actor} />
                      </td>
                      <td>{action.action}</td>
                      <td>
                        <LogSubject subject={action.target} />
                      </td>
                      <td class="muted">{action.note}</td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </Show>
        </>
      ),
    ],
  };
}

async function playAnalytics(): Promise<Screen> {
  const response = await fetch("/api/analytics");
  if (!response.ok) return { title: "Gameplay analytics", quest: null, panels: [() => <p>Administrators only.</p>] };
  const { days, coop } = await response.json() as PlayAnalyticsView;
  const daily = days.filter((row) => row.mode === "all");
  const byMode = new Map<string, { mode: string; runs: number; seconds: number }>();
  for (const row of days) {
    if (row.mode === "all") continue;
    let total = byMode.get(row.mode);
    if (!total) byMode.set(row.mode, (total = { mode: row.mode, runs: 0, seconds: 0 }));
    total.runs += row.runs;
    total.seconds += row.active_seconds;
  }
  const modes = [...byMode.values()];
  return { title: "Gameplay analytics", quest: null, panels: [() => <>
    <h2>Gameplay analytics</h2>
    <p>Browser gameplay only, for the last 30 UTC days. Replay watching and embedded players are excluded; practice takeover counts as play.</p>
    <p class="muted">Unique browsers are counted separately each day, not across days. Clearing storage or using another browser can count again; a shared browser counts once. These unverified client reports are approximate.</p>
    <Show when={daily.length} fallback={<p>No gameplay counts yet.</p>}>
      <div class="board-table"><table><thead><tr>
        <th>UTC day</th><th class="n">Unique browsers</th><th class="n">Loaded</th><th class="n">Play sessions</th><th class="n">5+ minutes</th>
      </tr></thead><tbody><For each={daily}>{(row) => <tr>
        <td>{row.day}</td><td class="n">{row.unique_browsers}</td><td class="n">{row.ready}</td><td class="n">{row.sessions}</td><td class="n">{row.engaged}</td>
      </tr>}</For></tbody></table></div>
    </Show>
    <p class="muted">Loaded means the game reached its first frame. A session starts with live gameplay and reaches 5+ minutes after five accumulated active minutes in that page. Counts can be missing when storage, the network or privacy preferences prevent reporting.</p>
  </>, () => <>
    <h3>Play by mode</h3>
    <table><thead><tr><th>Mode</th><th class="n">Runs</th><th class="n">Active minutes</th></tr></thead>
      <tbody><For each={modes}>{(row) => <tr><td>{row.mode}</td><td class="n">{row.runs}</td><td class="n">{(row.seconds / 60).toFixed(1)}</td></tr>}</For></tbody>
    </table>
    <p class="muted">Visible, focused, unpaused wall time, sampled about once a second. Long stalls are capped. Anonymous totals are separate from unique-count tokens and are not retried.</p>
  </>, () => <CoopAnalytics rows={coop} />] };
}

function GameplayAnalyticsPreference() {
  const [preference, setPreference] = createSignal(gameplayPreference());
  const [failed, setFailed] = createSignal(false);
  return <>
    <label><input type="checkbox" checked={preference().enabled} disabled={preference().forced || !preference().available}
      onChange={(event) => {
        const saved = setGameplayPreference(event.currentTarget.checked);
        setFailed(!saved);
        setPreference(gameplayPreference());
      }} /> Send anonymous gameplay counts</label>
    <Show when={preference().forced}><p>Your browser's Do Not Track or Global Privacy Control preference disables gameplay counts.</p></Show>
    <Show when={!preference().available || failed()}><p>Browser storage is unavailable, so this preference could not be saved.</p></Show>
    <p>This setting only affects gameplay counts in this browser. Cloudflare Web Analytics and existing totals stay the same.
      Turning it off stops future reports and clears any token from an earlier day. We keep today's token to avoid counting this
      browser twice if you switch reports back on today.</p>
  </>;
}

const SIGN_IN = () => (
  <p>
    To sign in, <a href="/play/" data-native>start the game</a> and press <em>Profile</em> in the Play Game menu.
  </p>
);

async function account(nav: Navigator): Promise<Screen> {
  const me = await get<{ account: number | null }>("/api/me");
  if (me?.account) {
    nav.go(`/players/${me.account}`, true);
    return { title: null, quest: null, panels: [] };
  }
  return { title: "Sign in from the game", quest: null, panels: [SIGN_IN] };
}

// A login link from the game's Profile button: the browser signs in as the link's account only once the player
// confirms here, so a link someone else sends cannot switch it to their account unseen.
async function login(token: string, nav: Navigator): Promise<Screen> {
  const view = await get<LoginView>(`/api/login/${token}`).catch(() => null);
  if (!view) return { title: "Sign in", quest: null, panels: [() => <p>This sign-in link has expired. Open your profile from the game again.</p>] };
  const signIn = async () => {
    const result = await post<{ account: number }>("/api/login", { token });
    if (result.ok) nav.go(`/players/${result.data.account}`, true);
    else alert(result.reason);
  };
  return {
    title: "Sign in",
    quest: null,
    panels: [
      () => (
        <>
          <h2>Sign in to this profile?</h2>
          <p>
            <PlayerName player={view.account} /> <span class="muted">· {quantity(view.runs, "run")}</span>
          </p>
          <Show when={view.current}>
            {(current) => (
              <p>
                This browser is signed in as <PlayerName player={current()} />. Signing in switches it to the profile above.
              </p>
            )}
          </Show>
          <p class="muted">Only continue if you just pressed Profile in your own game. Someone else's sign-in link will log your browser into their profile.</p>
          <p class="buttons">
            <GameButton label="Sign in" onClick={signIn} />
            <GameButton label="Cancel" href="/" />
          </p>
        </>
      ),
    ],
  };
}

async function join(token: string, nav: Navigator): Promise<Screen> {
  const response = await fetch(`/api/join/${token}`);
  if (!response.ok) return { title: "Join account", quest: null, panels: [response.status === 401 ? SIGN_IN : () => <p>That request expired. Link your login again to join the accounts.</p>] };
  const view = (await response.json()) as JoinView;
  const confirmJoin = async () => {
    const result = await post<{ account: number }>("/api/join", { token, account: view.source.id });
    if (!result.ok) alert(result.reason);
    nav.go(result.ok ? `/players/${result.data.account}?notice=joined` : "/account");
  };
  return {
    title: "Join account",
    quest: null,
    panels: [
      () => (
        <>
          <h2>This {view.provider} login belongs to another account</h2>
          <p>
            <PlayerName player={view.destination} /> <span class="muted">· {view.destination.fingerprint} · {quantity(view.destination_runs, "run")}</span>
          </p>
          <p>
            You're signed in as <PlayerName player={view.source} />. Joining moves {quantity(view.moving.keys, "key")},{" "}
            {quantity(view.moving.runs, "run")} and {quantity(view.moving.names, "name")} to the profile above.
            We'll remove your current profile. From then on, your game will sign in to the profile above.
          </p>
          <p>
            Only join if you played as <PlayerName player={view.source} tag={false} /> yourself.
            If you don't recognise that profile, cancel and sign out.
          </p>
          <p class="buttons">
            <GameButton label={`Join ${playerLabel(view.destination)}`} onClick={confirmJoin} />
            <GameButton label="Cancel" href="/account" />
          </p>
        </>
      ),
    ],
  };
}

const ABOUT: Screen = {
  title: "About",
  quest: null,
  panels: [
    () => (
      <>
        <h2>About Crimsonland</h2>
        <p>
          Crimsonland was one of my favourite games as a kid. As the years went by it got harder to get the old game running.
          I still had <code>crimsonland.exe</code>, though. <a href="https://banteg.xyz/posts/crimsonland/">Here's what happened next.</a>
        </p>
        <p>
          We worked backwards from Crimsonland Classic 1.9.93 to C and C++ source code. Compile the game and engine with Visual C++ 6
          and you get the original machine instructions back. We used that source to make the{" "}
          <a href="/play/" data-native>browser version</a>, with a few <a href={BUGS}>bug fixes</a> and some new toys.
          Thanks to 10tons for letting us use the original graphics and sound!
        </p>
      </>
    ),
    () => (
      <>
        <h3>How do I play?</h3>
        <p>
          Click <a href="/play/" data-native>Play Game</a>. The first time you play, your browser downloads the game files.
          Use the keyboard and mouse or plug in a gamepad. On a phone you'll need the gamepad.
        </p>
        <p>
          Start with <em>Quests</em> to unlock weapons and perks. In <em>Survival</em> you're after experience points.
          In <em>Rush</em> you're after a few more seconds.
        </p>
        <p>
          Have a fast computer? Try <em>RTX lighting</em> in Options and see what an Ion beam does to a screenful of smoke.
          You'll need a browser with WebGPU.
        </p>
        <h3>Can two people play?</h3>
        <p>
          Yes, and you can have a keyboard each. Choose <em>Play co-op</em> on the <a href="/play/" data-native>Play page</a>.
          Send the invitation link to a friend and have them press <em>Join</em>.
        </p>
        <p>
          You share experience, levels and perks. Each of you has your own weapon and health.
          You both sign the replay and your names go on the <a href="/survival/coop">two-player list</a> together.
        </p>
      </>
    ),
    () => (
      <>
        <h3>How do I get on the Internet high score list?</h3>
        <p>
          Tick <em>Ranked</em> in the Play Game menu. Play Survival or finish a quest. When you see{" "}
          <em>"State your name, trooper!"</em> enter your name. The game sends your replay when you close the results screen.
          If you're offline it'll wait until you're back online.
        </p>
        <p>
          In <a href="/survival">Survival</a> the highest experience score wins. In <a href="/quests">Quests</a> the fastest time wins.
          We take 50 milliseconds off for each hit point left and one second for each unused perk. Only your best result on each list counts.
        </p>
        <p>
          Everybody on a list starts with the same unlocks. Hardcore and two-player games have separate lists.
          Tick <em>1.9.8</em> to play under the <a href={RULES_1_9_8}>August 2003 rules</a> and compete on those lists.
        </p>
        <p>
          The server plays each replay to check the score. A replay alone can't tell us who was at the keyboard.
          If you've written a <a href={BOTS}>bot</a>, please enter it on the bot lists. See the <a href={RULES}>ranked rules</a>.
        </p>
      </>
    ),
    () => (
      <>
        <h3>Can I see how they did it?</h3>
        <p>
          Click <em>Watch</em> beside a score. Found a particularly narrow escape? Click <em>Share from here</em> to copy a link
          starting at that very moment. You can also play the replay inside a post on X.
        </p>
        <p>
          Click the score to see the tracks each player left behind, experience, frags per minute, weapons and bonuses.
          To check the score yourself, use <em>Download replay</em> and run{" "}
          <Command>uvx crimsonland@latest replay verify run.crd</Command> with the name of the file you saved.
        </p>
      </>
    ),
    () => (
      <>
        <h3>Do I have to register?</h3>
        <p>
          No. Your game makes a key the first time you play. Press <em>Profile</em> in the Play Game menu to see your scores
          and all the names you've used. We show your latest name unless you link an account.
        </p>
        <p>
          Link GitHub, Discord, X or Twitch to use your handle on the lists. Link the same login on another computer
          to keep your scores together.
        </p>
        <h3>Where are my saved games?</h3>
        <p>
          Your browser keeps your progress on this computer. Before clearing your browser data or moving to another computer,
          open <em>Backups and recordings</em> on the Play page and choose <em>Download backup</em>.
          Your high score key has its own separate backup under <em>Leaderboard identity key</em>. Keep it private.
        </p>
      </>
    ),
    () => (
      <>
        <h3>Where can I get the source?</h3>
        <p>
          The <a href="https://github.com/banteg/crimson">source code</a> includes the browser game, a desktop version and a Python port.
          For the figures behind the weapons and perks, or a long read about how it all works, try the <a href={DOCS}>game guide</a>.
        </p>
      </>
    ),
  ],
};

const PRIVACY: Screen = {
  title: "Privacy",
  quest: null,
  panels: [
    () => (
      <>
        <h2>Privacy</h2>
        <p>Here's what crimson.land keeps when you play, enter a high score or link an account.</p>
        <h3>What we store</h3>
        <ul>
          <li>
            <em>Your game's public key</em> and a four-character fingerprint of it. Your game creates a pair of keys the first time you play. The private key stays on your computer.
          </li>
          <li>
            <em>Each ranked run you upload:</em> the replay file, the name you typed for it, its result and score, the game version, the
            program that recorded it and the bot that played it if the replay names one, and when it was accepted. The service also measures
            a few input statistics from the replay, which only moderators see. Your profile shows the name of your latest run and lists every
            name you have used.
          </li>
          <li>
            <em>Linked accounts</em>, if you link one: the GitHub, Discord, X or Twitch account's numeric ID, handle and avatar URL. We ask for the
            least access each offers (GitHub: none; Discord: identify; X: users.read and tweet.read; Twitch: none), use the access token once to read
            your profile, and do not keep it.
          </li>
          <li>
            <em>Sessions:</em> opening your profile from the game signs you in with a random token in a cookie, which we keep only as a hash,
            for 30 days or until you sign out. Sign-in links and challenges expire after five minutes, and account-linking
            requests after ten.
          </li>
        </ul>
        <h3>What is public</h3>
        <p>
          Anyone can see your names, key fingerprint, linked handles and avatars, and game results on the high score lists and profiles.
          Anyone can download a ranked replay. It includes the name you typed for that game, even if a moderator hides the name on the site.
        </p>
        <h3>Where we store your data</h3>
        <p>
          Cloudflare hosts the site and stores the data (Workers, D1 for the database, R2 for replay files). Cloudflare handles the service's
          request logs, including IP addresses, and keeps them for up to seven days under{" "}
          <a href="https://www.cloudflare.com/privacypolicy/">its privacy policy</a>. We do not store IP addresses ourselves or use ads.
          Profile pages load linked avatars straight from GitHub, Discord, X or Twitch.
        </p>
        <h3>How long we keep your data</h3>
        <p>
          We remove expired sessions, sign-in links and challenges. We keep your account data until you delete your account.
          Use <em>Unlink</em> to remove a linked login. Choose <em>Delete account</em> on your profile to remove your runs,
          replay files, names, links, keys and sessions at once. Signing in again from the game starts a new account.
        </p>
        <p>
          Your partner keeps your co-op runs. They show you as a deleted player. Until the last of those runs is gone,
          we keep only a number to tell your partner's teams apart and any moderation decisions on your account.
          We remove your name, keys and links. For anything else,{" "}
          <a href="https://github.com/banteg/crimson/issues">open an issue</a>.
        </p>
        <h3>Site analytics</h3>
        <p>
          We use <a href="https://developers.cloudflare.com/web-analytics/about/">Cloudflare Web Analytics</a> to measure visits, page
          views and page loading performance. Cloudflare's beacon does not use analytics cookies, browser storage or fingerprinting to identify visitors.
          Analytics are separate from your game key and leaderboard account, and are kept by Cloudflare for up to six months.
        </p>
        <h3>Gameplay counts</h3>
        <p>
          The browser game also counts loading, play sessions, sessions reaching five active minutes, runs and active time by mode.
          It sends these as anonymous daily totals, without your name, account, game key, replay, URL or IP address. The service does not store IP addresses for these counters.
          Co-op reports connection quality when its route changes and when the session ends. For each route it counts
          play time, confirmed game ticks, corrections and waits for input or a perk choice. The route can be direct,
          through TURN or through the room relay. The last report includes the round-trip range and whether the games
          diverged. Reports name no room or partner. The service keeps daily totals by route.
        </p>
        <p>
          To count a browser once per UTC day of actual play, it keeps a random daily token in first-party browser storage. The token changes on
          the next playing day and is sent separately from gameplay totals. We keep only the day and token for deduplication, with no activity history.
          An hourly cleanup removes tokens for days older than the current day and the two previous days; daily totals remain. Cloudflare D1 backups can retain deleted data for up to 30 days.
          Clearing browser storage or using another browser can count you again. Daily counts cannot identify returning players across days.
        </p>
        <GameplayAnalyticsPreference />
      </>
    ),
  ],
};

const TERMS: Screen = {
  title: "Terms",
  quest: null,
  panels: [
    () => (
      <>
        <h2>Terms</h2>
        <ul>
          <li>
            crimson.land hosts free, unofficial high score lists for an open-source port of Crimsonland. We have no affiliation with
            10tons. They own Crimsonland and its assets and have given permission to distribute the assets with the port.
          </li>
          <li>
            Only upload games you or your own program played. If a program played any part of a game, declare it in the replay.
            Those games belong on the bot lists. Moderators move undeclared bot runs there. See the{" "}
            <a href={RULES}>ranked rules</a> and the <a href={BOTS}>guide to bot entries</a>.
          </li>
          <li>
            Do not submit someone else's game, exploit a flaw in the replay verifier or use a name that impersonates another person.
          </li>
          <li>Uploading a run lets us store and show it and lets anyone download its replay.</li>
          <li>We may hide or remove runs, names and accounts, move runs and accounts to the bot boards, and ban keys, when these terms are broken.</li>
          <li>The service comes as is, without guarantees. It may change, go down or lose data.</li>
          <li>Changes to these terms appear on this page.</li>
        </ul>
      </>
    ),
  ],
};

// The screen for a URL, with its data loaded.
export async function resolve(url: URL, nav: Navigator): Promise<Screen> {
  const path = url.pathname.replace(/\/+$/, "") || "/";
  let match: RegExpExecArray | null;
  let page: QuestPage | null;
  let board: SurvivalBoard | null;
  let screen: Screen;
  if (path === "/") screen = await home();
  else if ((board = survivalPage(path))) screen = await survival(board, pageBuild(url));
  else if ((page = questPage(path))) screen = await quests(page, pageBuild(url));
  else if (path === "/custom") screen = await customQuests(pageBuild(url));
  else if ((match = /^\/custom\/([0-9a-f]{12})$/.exec(path))) screen = await customQuestPage(match[1]!, pageBuild(url));
  else if (path === "/mod") screen = await moderation(nav);
  else if (path === "/analytics") screen = await playAnalytics();
  else if ((match = /^\/players\/(\d+)$/.exec(path))) screen = await profile(Number(match[1]), nav);
  else if ((match = /^\/join\/([0-9a-f]{64})$/.exec(path))) screen = await join(match[1]!, nav);
  else if ((match = /^\/login\/([0-9a-f]{64})$/.exec(path))) screen = await login(match[1]!, nav);
  else if (path === "/account") screen = await account(nav);
  else if ((match = /^\/runs\/([0-9a-f]{64})$/.exec(path))) screen = await runPage(match[1]!, nav);
  else if (path === "/versions") screen = VERSIONS;
  else if (path === "/news") screen = NEWS_SCREEN;
  else if (path === "/about") screen = ABOUT;
  else if (path === "/privacy") screen = PRIVACY;
  else if (path === "/terms") screen = TERMS;
  else screen = notFound();
  return withNotice(url, screen);
}
