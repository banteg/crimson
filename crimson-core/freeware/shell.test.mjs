// Exercise the shell's startup and handoff without needing SDL or the game assets.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const html = readFileSync(new URL("shell.html", import.meta.url), "utf8");
const script = html.split("<script>")[1].split("</script>")[0];
const settle = () => new Promise((resolve) => setImmediate(resolve));
class HTMLScriptElement extends EventTarget {}

function tab(locks, root = "/freeware") {
  const window = new EventTarget();
  const elements = {};
  for (const [tag, id] of html.matchAll(/<[^>]+ id="([^"]+)"[^>]*>/g)) {
    elements[id] = { hidden: tag.includes(" hidden"), focus() {}, addEventListener() {}, classList: { add() {} } };
  }
  const document = { getElementById: (id) => elements[id] };
  const context = vm.createContext({
    document, navigator: { locks }, AbortController, HTMLScriptElement, matchMedia: () => ({ matches: false }),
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
  const first = tab(locks), second = tab(locks), other = tab(locks, "/freeware-1.3.0");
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

test("failed script, data and wasm loads offer a retry even if initialization finishes later", () => {
  for (const fail of [
    () => Object.defineProperty(new Event("error"), "target", { value: new HTMLScriptElement() }),
    () => new Event("unhandledrejection"),
    (page) => page.Module.onAbort(),
  ]) {
    const page = tab();
    const event = fail(page);
    if (event) page.window.dispatchEvent(event);
    page.Module.onRuntimeInitialized();
    assert.equal(page.elements.ready.hidden, true);
    assert.equal(page.elements.again.hidden, false);
    assert.match(page.elements.status.textContent, /try again/);
  }
});
