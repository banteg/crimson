// Builds the 2002 freeware games' pages (crimson-core/freeware) from their original installs in
// game_bins/crimsonland/<version> and stages them at public/play/<version>/. `npm run play` clears public/play, so it
// goes first.
import { execFile } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";

const root = join(import.meta.dirname, "../..");
export const FREEWARE = JSON.parse(readFileSync(new URL("../src/freeware.json", import.meta.url), "utf8"));
export const FILES = ["index.html", "index.js", "index.wasm", "index.data"];

if (import.meta.main) {
  await Promise.all(FREEWARE.map(async (version) => {
    await promisify(execFile)("uv", ["run", "python", "crimson-core/client/build.py", "--edition", version, "--target", "web"], { cwd: root });
    const page = join(root, "service/public/play", version);
    rmSync(page, { recursive: true, force: true });
    mkdirSync(page, { recursive: true });
    for (const file of FILES) copyFileSync(join(root, `crimson-core/build/freeware-${version}/web`, file), join(page, file));
    console.log(`staged ${page}`);
  }));
}
