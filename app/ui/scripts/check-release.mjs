import { existsSync } from "node:fs";
import { join } from "node:path";

import { checkBinary, checkDist } from "./release.mjs";

const ui = join(import.meta.dirname, "..");
const name = process.platform === "win32" ? "the-net.exe" : "the-net";
const binaries = process.argv.slice(2);
if (binaries.length === 0) {
  binaries.push(join(ui, "..", "target", "release", name));
}

const problems = checkDist(join(ui, "dist"));
for (const binary of binaries) {
  if (existsSync(binary)) {
    problems.push(...checkBinary(binary));
  } else {
    problems.push(`${binary}: no release binary, build it first`);
  }
}

if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`release check passed: ${binaries.join(", ")}`);
