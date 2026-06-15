#!/usr/bin/env bun
// Builds the publishable package into dist/:
//   1. Bundles the ESM JavaScript with Bun (seek-bzip kept external).
//   2. Emits .d.ts declarations with tsc.
//   3. Rewrites ".ts" import specifiers to ".js" in the declarations so they
//      resolve in consumer projects that don't enable allowImportingTsExtensions.

import { Glob } from "bun";
import { rm } from "node:fs/promises";

const DIST = "dist";

await rm(DIST, { recursive: true, force: true });

// 1. JavaScript bundle.
const jsResult = await Bun.build({
  entrypoints: ["src/index.ts"],
  outdir: DIST,
  target: "node",
  format: "esm",
  external: ["seek-bzip"],
});
if (!jsResult.success) {
  console.error(jsResult.logs.join("\n"));
  throw new Error("JS bundle failed");
}

// 2. Type declarations.
const tsc = Bun.spawnSync(["bunx", "tsc", "-p", "tsconfig.build.json"], {
  stdout: "inherit",
  stderr: "inherit",
});
if (tsc.exitCode !== 0) {
  throw new Error("tsc declaration emit failed");
}

// 3. Rewrite ".ts" extensions in declaration imports to ".js".
let rewritten = 0;
for await (const file of new Glob("**/*.d.ts").scan(DIST)) {
  const path = `${DIST}/${file}`;
  const original = await Bun.file(path).text();
  const fixed = original.replace(/(from\s+["'][^"']+?)\.ts(["'])/g, "$1.js$2");
  if (fixed !== original) {
    await Bun.write(path, fixed);
    rewritten += 1;
  }
}

console.log(`build: dist/index.js + ${rewritten} declaration file(s) ready`);
