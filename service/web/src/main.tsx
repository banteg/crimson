import { type Accessor, createSignal, For, type Setter, Show, untrack } from "solid-js";
import { render } from "solid-js/web";
import type { Role } from "../../src/api-types";
import { questPage, survivalPage } from "../../src/paths";
import { get } from "./api";
import { GameButton } from "./button";
import { DOCS, type Navigator, type Panel, resolve, type Screen } from "./pages";
import "./style.css";
import { drawGround } from "./terrain/draw";

// The game's menu timeline (src/crimson/ui/animation.py ui_element_anim): each panel slides in from the left over
// 300 ms, starting 100 ms after the one before, and the timeline runs backwards to slide them out first.
const SLIDE_MS = 300;
const STAGGER_MS = 100;
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const motion = () => !window.matchMedia("(prefers-reduced-motion: reduce)").matches;

interface Layer {
  id: number;
  url: string;
  height: number;
}

// A panel on screen: its content, its place in the slide-in order, and its place in the slide-out order while it leaves.
interface Shown {
  panel: Panel;
  enter: number;
  out: Accessor<number | null>;
  setOut: Setter<number | null>;
}

function shown(panel: Panel, enter: number): Shown {
  const [out, setOut] = createSignal<number | null>(null);
  return { panel, enter, out, setOut };
}

// Slide panels out, the last one first, and resolve once the last of them is gone.
function slideOut(panels: Shown[]): number {
  panels.forEach((panel, i) => panel.setOut(panels.length - 1 - i));
  return panels.length ? SLIDE_MS + (panels.length - 1) * STAGGER_MS : 0;
}

// A leaderboard page: Survival's or the quests', one player's or a co-op pair's.
const boardPage = (path: string) => survivalPage(path) !== null || questPage(path) !== null;

// Play leaves the site's app for the game's own page. High scores opens the last list viewed.
const MENU: { label: string; href: (board: string) => string; native?: boolean; on: (path: string) => boolean }[] = [
  { label: "Play", href: () => "/play/", native: true, on: () => false },
  { label: "High scores", href: (board) => board, on: boardPage },
  { label: "Custom Quests", href: () => "/custom", on: (path) => path === "/custom" || path.startsWith("/custom/") },
  { label: "Versions", href: () => "/versions", on: (path) => path === "/versions" },
  { label: "News", href: () => "/news", on: (path) => path === "/news" },
  { label: "About", href: () => "/about", on: (path) => path === "/about" },
];

function App() {
  const [panels, setPanels] = createSignal<Shown[]>([]);
  const [grounds, setGrounds] = createSignal<Layer[]>([]);
  const [path, setPath] = createSignal(location.pathname);
  // The board last looked at, with its build.
  const [board, setBoard] = createSignal(boardPage(location.pathname) ? location.pathname + location.search : "/survival");
  const [me, setMe] = createSignal<{ account: number | null; role: Role }>({ account: null, role: "" });
  let navigation = 0;
  let groundKey: string | null = null;
  // Pages without a quest keep one random ground for the visit; a reload rolls a new one, as the game does.
  let randomGround: ReturnType<typeof drawGround> | null = null;

  // A quest's board shows a fresh ground of that quest; the new ground fades in over the old one.
  async function showGround(quest: string | null) {
    const key = quest ?? "random";
    if (key === groundKey) return;
    groundKey = key;
    const ground = await (quest ? drawGround(quest) : (randomGround ??= drawGround(null)));
    if (groundKey !== key) return;
    setGrounds((layers) => [...layers.slice(-1), { id: navigation * 1000 + layers.length, ...ground }]);
  }

  // Unkeyed panels start leaving at once; a keyed one waits for the next screen, and stays if it is there in the same
  // place.
  async function go(path: string, history_: "push" | "replace" | "none", animate = true) {
    const id = ++navigation;
    const url = new URL(path, location.href);
    if (history_ === "push") history.pushState(null, "", url);
    else if (history_ === "replace") history.replaceState(null, "", url);
    setPath(url.pathname);
    if (boardPage(url.pathname)) setBoard(url.pathname + url.search);
    void get<{ account: number | null; role: Role }>("/api/me").then((answer) => setMe(answer!));
    const moving = animate && motion();
    const old = panels();
    const started = performance.now();
    const early = moving ? slideOut(old.filter((shown) => shown.panel.key === undefined)) : 0;
    const next = await resolve(url, nav).catch(
      (): Screen => ({ title: "Error", quest: null, panels: [() => <p>Could not load this page. Please try again in a moment.</p>] }),
    );
    if (id !== navigation) return;
    const stays = (shown: Shown, i: number) => shown.panel.key !== undefined && next.panels[i]?.key === shown.panel.key;
    const late = moving ? slideOut(old.filter((shown, i) => shown.panel.key !== undefined && !stays(shown, i))) : 0;
    await sleep(Math.max(early - (performance.now() - started), late));
    if (id !== navigation) return;
    document.title = next.title ? `${next.title} · crimson.land` : "crimson.land";
    if (animate) window.scrollTo(0, 0);
    let entering = 0;
    setPanels(
      next.panels.map((panel, i) => {
        const kept = old[i];
        if (!kept || !stays(kept, i)) return shown(panel, entering++);
        kept.panel.adopt!(panel);
        kept.setOut(null);
        return kept;
      }),
    );
    void showGround(next.quest);
  }

  const here = () => location.pathname + location.search;
  const nav: Navigator = {
    go: (path, replace) => void go(path, replace ? "replace" : "push"),
    reload: () => void go(here(), "none", false),
  };

  document.addEventListener("click", (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const link = (event.target as Element).closest("a");
    if (!link || link.target || link.hasAttribute("data-native") || link.origin !== location.origin) return;
    event.preventDefault();
    if (link.pathname + link.search !== here()) void go(link.pathname + link.search, "push");
  });
  window.addEventListener("popstate", () => void go(here(), "none"));
  void go(here(), "none");

  return (
    <div class="screen">
      <For each={grounds()}>
        {(layer) => <div class="ground" style={{ "background-image": `url(${layer.url})`, "background-size": `1024px ${layer.height}px` }} />}
      </For>
      <header>
        <nav class="menu" aria-label="Main menu">
          <For each={MENU}>{(item) => <GameButton label={item.label} href={item.href(board())} native={item.native} on={item.on(path())} />}</For>
          <Show when={me().account}>{(id) => <GameButton label="Profile" href={`/players/${id()}`} on={path() === `/players/${id()}`} />}</Show>
        </nav>
        <a class="sign" href="/">
          <img src="/ui/sign.png" width="512" height="128" alt="Crimsonland" />
        </a>
      </header>
      <main>
        <For each={panels()}>
          {(shown) => (
            <section class="panel" classList={{ leaving: shown.out() !== null }} style={{ "--in": shown.enter, "--out": shown.out() ?? 0 }}>
              {untrack(shown.panel)}
            </section>
          )}
        </For>
      </main>
      <footer>
        <p>
          <a href={DOCS}>Game Guide</a> · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a> · <a href="https://github.com/banteg/crimson">Source Code</a> ·{" "}
          <a href="https://t.me/+NEHzXtv5_fphZDYy">Telegram</a>
        </p>
        <Show when={me().role}>
          <p class="staff">
            <a href="/mod">Moderation</a>
            <Show when={me().role === "admin"}>
              {" · "}
              <a href="/analytics">Analytics</a>
            </Show>
          </p>
        </Show>
        <p class="credit">
          A fan site by <a href="https://banteg.xyz">banteg</a>. Unofficial and independent of 10tons.
        </p>
      </footer>
    </div>
  );
}

render(() => <App />, document.getElementById("app")!);
