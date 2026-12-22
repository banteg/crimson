import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
import { FILES, FREEWARE } from "./freeware.mjs";

const FREEWARE_FILES = FREEWARE.flatMap((version) => FILES.map((name) => `play/${version}/${name}`));

export function requireMigrations(local, remote) {
  assert.ok(Array.isArray(remote) && remote.length === 1 && remote[0].success === true, "Invalid migration query result");
  const applied = new Set(remote[0].results.map((row) => row.name));
  const pending = local.filter((name) => !applied.has(name));
  assert.equal(pending.length, 0, `Apply reviewed production migrations separately before deploying: ${pending.join(", ")}`);
  const unknown = [...applied].filter((name) => !local.includes(name));
  assert.equal(unknown.length, 0, `Production contains migrations absent from this commit: ${unknown.join(", ")}`);
}

export function packageFiles(directory) {
  return readdirSync(directory).sort().flatMap((name) => {
    const path = join(directory, name);
    return statSync(path).isDirectory() ? packageFiles(path) : [path];
  });
}

// Match Python's canonical build-input JSON; provenance and artifact hashes are outside the identity.
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))).map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}

export function requireBuildIdentity(build, kind) {
  assert.equal(build.schema, 1, "Unknown build identity schema");
  assert.equal(build.kind, kind, "Wrong build kind");
  const expected = kind === "wasm" ? ["core.wasm"] : kind === "game" ? ["game.wasm"] : ["index.html", "index.js", "index.wasm"];
  assert.deepEqual(Object.keys(build.artifacts).sort(), expected, "Incomplete build artifact manifest");
  const inputs = Object.fromEntries(["schema", "kind", "recipe", "inputs"].map((key) => [key, build[key]]));
  assert.equal(createHash("sha256").update(canonical(inputs)).digest("hex"), build.fingerprint, "Changed build identity");
  const version = build.recipe.version;
  assert.equal(build.version, `${version}${version.includes("+") ? "." : "+"}build.${build.fingerprint.slice(0, 24)}`, "Wrong build label");
  assert.match(build.origin.commit, /^[a-f0-9]{40}$/, "Missing source commit provenance");
  assert.equal(build.origin.dirty, false, "Production build has modified inputs");
}

function builds() {
  const verifier = JSON.parse(readFileSync("../crimson-core/build/wasm/core.wasm.build.json", "utf8"));
  const client = JSON.parse(readFileSync("dist/play/build.json", "utf8"));
  requireBuildIdentity(verifier, "wasm");
  requireBuildIdentity(client, "client");
  requireBuildIdentity(client.game, "game");
  assert.equal(client.recipe.game, client.game.artifacts["game.wasm"], "Wrong game module in client provenance");
  for (const [build, directory] of [[verifier, "../crimson-core/build/wasm"], [client, "dist/play"]]) {
    for (const [name, hash] of Object.entries(build.artifacts)) {
      assert.ok(name && name !== "." && name !== ".." && !name.includes("/") && !name.includes("\\"), "Invalid build artifact path");
      assert.equal(createHash("sha256").update(readFileSync(join(directory, name))).digest("hex"), hash, `Changed build artifact: ${name}`);
    }
  }
  return { verifier, client };
}

function releaseFiles() {
  return [...packageFiles("dist"), ...packageFiles("release-worker"), "../crimson-core/build/wasm/core.wasm", "../crimson-core/build/wasm/core.wasm.build.json", "wrangler.jsonc"];
}

export function packageManifest() {
  for (const path of ["dist/index.html", "dist/play/index.html", "dist/play/index.js", "dist/play/index.wasm", "dist/ui/small.ttf", "dist/ui/small.woff2", "release-worker/index.js", ...FREEWARE_FILES.map((path) => `dist/${path}`)]) {
    assert.ok(statSync(path).size > 0, `Missing or empty deployment file: ${path}`);
  }
  const release = JSON.parse(readFileSync("../release.json", "utf8"));
  writeFileSync("dist/deployment.txt", `${release.sha}\n`);
  const files = releaseFiles();
  const manifest = JSON.parse(readFileSync("../release.json", "utf8"));
  manifest.builds = builds();
  manifest.files = Object.fromEntries(files.map((path) => [path, createHash("sha256").update(readFileSync(path)).digest("hex")]));
  writeFileSync("../release.json", `${JSON.stringify(manifest, null, 2)}\n`);
}

export function verifyManifest(sha = process.env.GITHUB_SHA) {
  const manifest = JSON.parse(readFileSync("../release.json", "utf8"));
  assert.equal(manifest.sha, sha, "Release belongs to another commit");
  const expected = releaseFiles().sort();
  assert.deepEqual(Object.keys(manifest.files).sort(), expected, "Release file list changed");
  assert.deepEqual(manifest.builds, builds(), "Build provenance changed");
  for (const [path, hash] of Object.entries(manifest.files)) {
    assert.equal(createHash("sha256").update(readFileSync(path)).digest("hex"), hash, `Changed release file: ${path}`);
  }
}

const POLLING = { timeoutMs: 60000, intervalMs: 2000, now: Date.now, pause: delay };

// Retry a check until it passes, or fail with its last error once `deadline` has passed. It always runs once.
async function retry(what, check, deadline, { intervalMs, now, pause }) {
  for (;;) {
    try {
      return await check();
    } catch (error) {
      const remaining = deadline - now();
      if (remaining <= 0) throw new Error(`Timed out waiting for ${what}: ${error.message}`, { cause: error });
      await pause(Math.min(intervalMs, remaining));
    }
  }
}

// Wait for the uploaded release to reach the public route before checking its assets.
export async function waitForRelease(origin, sha, request = fetch, polling = {}) {
  const schedule = { ...POLLING, ...polling };
  const deadline = schedule.now() + schedule.timeoutMs;
  await retry(`production release ${sha}`, async () => {
    const response = await request(`${origin}/deployment.txt`, {
      headers: { "Cache-Control": "no-cache" },
      signal: AbortSignal.timeout(Math.max(1, Math.min(10000, deadline - schedule.now()))),
    });
    assert.equal(response.status, 200, `/deployment.txt: HTTP ${response.status}`);
    assert.equal((await response.text()).trim(), sha, "Production is serving another release");
  }, deadline, schedule);
  console.log("GET /deployment.txt: ok");
}

async function checkPath(path, artifacts, origin, request) {
  const head = path.endsWith(".paq");
  const response = await request(`${origin}${path}`, { method: head ? "HEAD" : "GET", headers: { "Cache-Control": "no-cache" }, signal: AbortSignal.timeout(30000) });
  assert.equal(response.status, 200, `${path}: HTTP ${response.status}`);
  // The Worker rewrites the head and returns the site shell with HTTP 200 for unknown routes.
  const edition = FREEWARE.find((version) => path === `/play/${version}/`);
  if (edition) {
    const html = await response.text();
    assert.ok(html.includes(`<title>Crimsonland ${edition} · crimson.land</title>`), `${path}: wrong game page`);
    assert.match(html, /<canvas\b[^>]*\bid=["']?canvas["']?(?=[\s>])/, `${path}: missing game canvas`);
    assert.match(html, /<script\b[^>]*\bsrc=["']?index\.js["']?(?=[\s>])/, `${path}: missing game loader`);
  }
  if (path.endsWith(".js")) assert.match(response.headers.get("content-type") || "", /javascript/, "Game JS is not JavaScript");
  if (path.startsWith("/api/")) assert.ok((await response.json()).board, "Leaderboard did not return board JSON");
  if (/\.(?:wasm|js|data)$/.test(path)) {
    const name = path.slice("/play/".length);
    const digest = createHash("sha256").update(new Uint8Array(await response.arrayBuffer())).digest("hex");
    assert.equal(digest, artifacts[name], `Production serves different ${name} bytes than the tested package`);
  }
  console.log(`${head ? "HEAD" : "GET"} ${path}: ok`);
}

export async function smoke(artifacts, origin = "https://crimson.land", sha = process.env.GITHUB_SHA, request = fetch, polling = {}) {
  await waitForRelease(origin, sha, request, polling);
  // One answer from the new release doesn't mean every Cloudflare server has it: others can still serve the previous
  // one, so the pages share a deadline of their own.
  const schedule = { ...POLLING, ...polling };
  const deadline = schedule.now() + schedule.timeoutMs;
  for (const path of ["/", "/api/survival", "/play/", "/play/index.js", "/play/index.wasm", "/play/game/crimson.paq", "/play/game/sfx.paq", "/play/game/music.paq",
    ...FREEWARE_FILES.map((file) => `/${file.replace(/index\.html$/, "")}`)]) {
    await retry(path, () => checkPath(path, artifacts, origin, request), deadline, schedule);
  }
}

async function main() {
  switch (process.argv[2]) {
    case "package": return packageManifest();
    case "verify": return verifyManifest();
    case "migrations": {
      const remote = JSON.parse(execFileSync("npx", ["--no-install", "wrangler", "d1", "execute", "crimson-land", "--remote", "--json", "--command", "SELECT name FROM d1_migrations ORDER BY id"], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }));
      return requireMigrations(readdirSync("migrations").filter((name) => name.endsWith(".sql")), remote);
    }
    case "smoke": {
      const { builds: { client }, files } = JSON.parse(readFileSync("../release.json", "utf8"));
      const freeware = Object.fromEntries(FREEWARE_FILES.map((file) => [file.slice("play/".length), files[`dist/${file}`]]));
      return smoke({ ...client.artifacts, ...freeware });
    }
    default: throw Error("Expected package, verify, migrations or smoke");
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
