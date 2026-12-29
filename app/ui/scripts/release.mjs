import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

export const BINARY_BANS = ["NET_TEST_SMALL_RECOVERY", "localhost:1420"];

const FILE_BANS = [/\.map$/, /\.test\.[a-z]+$/, /\.tsx?$/, /(^|\/)tests?\//];
const TEXT = /\.(html|js|css|svg|json)$/;
const TEXT_BANS = ["sourceMappingURL", "__vitest", "localhost:1420"];

function bytesOf(text, wide) {
  return wide ? Buffer.from(text, "utf16le") : Buffer.from(text, "utf8");
}

export function foundInBinary(binary, bans = BINARY_BANS) {
  return bans.filter(
    (ban) => binary.includes(bytesOf(ban, false)) || binary.includes(bytesOf(ban, true)),
  );
}

export function badNames(names) {
  return names.filter((name) => FILE_BANS.some((ban) => ban.test(name)));
}

export function badText(name, text) {
  return TEXT.test(name) ? TEXT_BANS.filter((ban) => text.includes(ban)) : [];
}

export function filesOf(dir, prefix = "") {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory()
      ? filesOf(join(dir, entry.name), `${prefix}${entry.name}/`)
      : [`${prefix}${entry.name}`],
  );
}

export function checkDist(dist) {
  const names = filesOf(dist);
  const problems = badNames(names).map((name) => `${name}: not a file of a release`);
  for (const name of names) {
    for (const ban of badText(name, readFileSync(join(dist, name), "utf8"))) {
      problems.push(`${name}: holds "${ban}"`);
    }
  }
  for (const licence of [
    "Marcellus-OFL.txt",
    "IBM-Plex-Sans-OFL.txt",
    "IBM-Plex-Mono-OFL.txt",
    "libopus-BSD-3-Clause.txt",
    "llama.cpp-MIT.txt",
  ]) {
    if (!names.includes(`licenses/${licence}`)) {
      problems.push(`licenses/${licence}: missing`);
    }
  }
  return problems;
}

export function checkBinary(path) {
  return foundInBinary(readFileSync(path)).map((ban) => `${path}: holds "${ban}"`);
}
