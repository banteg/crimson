// Exercise the shell's startup and handoff without needing SDL or the game assets.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const html = readFileSync(new URL("shell.html", import.meta.url), "utf8");
const script = html.split("<script>")[1].split("</script>")[0];
const settle = () => new Promise((resolve) => setImmediate(resolve));
// The download settles over several turns of the event loop.
const settled = async (page) => {
  for (let turn = 0; turn < 50 && !page.Module.getPreloadedPackage && page.elements.again.hidden; turn++) await settle();
  await settle();
};

const served = () => new Response("assets", { headers: { "Content-Length": "6" } });

// `script` answers the loader's script element, whose load starts the game.
function tab(locks, { root = "/freeware", data = async () => served(), script: run = (element) => element.onload() } = {}) {
  const window = new EventTarget();
  const elements = {};
  for (const [tag, id] of html.matchAll(/<[^>]+ id="([^"]+)"[^>]*>/g)) {
    elements[id] = { hidden: tag.includes(" hidden"), focus() {}, addEventListener() {}, classList: { add() {}, remove() {} }, firstElementChild: { style: {} } };
  }
  const document = {
    getElementById: (id) => elements[id],
    importNode: () => ({ querySelector: () => ({}) }),
    body: { append: run },
  };
  const context = vm.createContext({
    document, navigator: { locks }, fetch: data, Response, TransformStream, console: { ...console, error() {} },
    setTimeout() {}, clearTimeout() {}, matchMedia: () => ({ matches: false }),
    addEventListener: window.addEventListener.bind(window),
  });
  vm.runInContext(script.replace("@SAVE_ROOT@", root), context);
  const { Module } = context;
  const mount = { idbPersistState: 0 };
  const reads = [];
  Module.IDBFS = {};
  Module.FS = {
    mkdir() {},
    mount: () => ({ mount }),
    syncfs(populate, done) { reads.push(populate); done(); },
  };
  return { window, elements, Module, mount, reads };
}

test("an edition reads saves only after the previous tab's last write completes", async () => {
  const queues = new Map();
  const locks = {
    request(name, run) {
      const next = (queues.get(name) ?? Promise.resolve()).then(run);
      queues.set(name, next);
      return next;
    },
  };
  const first = tab(locks), second = tab(locks), other = tab(locks, { root: "/freeware-1.3.0" });
  for (const page of [first, second, other]) page.Module.onRuntimeInitialized();
  await settle();
  assert.deepEqual(first.reads, [true]);
  assert.deepEqual(other.reads, [true]);
  assert.deepEqual(second.reads, []);
  assert.equal(second.elements.ready.hidden, true);
  first.mount.idbPersistState = "idb";
  first.Module.ended();
  await settle();
  assert.deepEqual(second.reads, []);
  first.Module.IDBFS.onAutoPersistStateChanged(false);
  await settle();
  assert.deepEqual(second.reads, [true]);
  assert.equal(second.elements.ready.hidden, false);
  second.Module.ended();
  other.Module.ended();
});

test("without Web Locks the game can play but never syncs a shared directory", () => {
  const page = tab();
  page.Module.onRuntimeInitialized();
  assert.deepEqual(page.reads, []);
  assert.equal(page.elements.ready.hidden, false);
  assert.match(page.elements.scores.textContent, /can't keep high scores/);
});

test("failed data, script and wasm loads offer a retry", async () => {
  const dropped = new ReadableStream({ pull(controller) { controller.error(new TypeError("network error")); } });
  for (const [failure, after] of [
    [{ data: async () => { throw new TypeError("Failed to fetch"); } }],
    [{ data: async () => new Response("missing", { status: 404 }) }],
    [{ data: async () => new Response(dropped) }],
    [{ script: (element) => element.onerror() }],
    [{}, (page) => page.Module.onAbort("both async and sync fetching of the wasm failed")],
  ]) {
    const page = tab(undefined, failure);
    await settled(page);
    after?.(page);
    assert.equal(page.elements.ready.hidden, true);
    assert.equal(page.elements.again.hidden, false);
    assert.match(page.elements.status.textContent, /could not load/);
  }
});

test("errors from extensions and other scripts leave the game loading", async () => {
  const page = tab();
  page.window.dispatchEvent(Object.assign(new Event("unhandledrejection"), { reason: new Error("wallet: not connected") }));
  page.window.dispatchEvent(new Event("error"));
  await settled(page);
  assert.equal(page.elements.again.hidden, true);
  assert.equal(new TextDecoder().decode(page.Module.getPreloadedPackage()), "assets");
  page.Module.onRuntimeInitialized();
  assert.equal(page.elements.ready.hidden, false);
});

test("a crash during play is not a failed load", () => {
  const page = tab();
  page.Module.onRuntimeInitialized();
  page.Module.callMain = () => {};
  page.elements.play.onclick();
  page.Module.onAbort("unreachable");
  assert.match(page.elements.status.textContent, /stopped/);
  assert.equal(page.elements.again.hidden, false);
});
