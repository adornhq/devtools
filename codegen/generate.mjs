// Forge supplies command names, operations and media types. Keep the original
// schema for precise parameter locations, constraints and discriminated bodies.
import { generate } from "./contract.mjs";
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const snapshot = new URL("../openapi/platform.json", import.meta.url);
const output = new URL("../crates/adorn-api/src/generated.rs", import.meta.url);
const [mode, source, ...extra] = process.argv.slice(2);
assert(
  [undefined, "--check", "--sync"].includes(mode) &&
    !extra.length &&
    (!source || mode === "--sync"),
  "Use npm run generate, npm run check, or npm run sync -- [file]",
);
async function readSource() {
  if (mode !== "--sync") return readFile(snapshot, "utf8");
  if (source) return readFile(source, "utf8");
  const response = await fetch("https://docs.adornhq.com/openapi.json", { redirect: "error" });
  if (!response.ok) throw Error("Could not load published platform contract: " + response.status);
  return response.text();
}

const text = await readSource();
const { generated, count, groups } = generate(text);
if (mode === "--check") {
  assert.equal(
    await readFile(output, "utf8").then((file) => file === generated),
    true,
    "Stale " + fileURLToPath(output),
  );
} else {
  if (mode === "--sync") await writeFile(snapshot, text);
  await writeFile(output, generated);
}
console.log(count + " operations in " + groups + " groups");
