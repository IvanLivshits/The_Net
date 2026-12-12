import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { remoteUrls } from "./remote";

const DIST = join(import.meta.dirname, "..", "dist");
const TEXT = /\.(html|js|css|svg|json|map)$/;
const REACT_ERRORS = "https://react.dev/errors/";

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory() ? files(join(dir, entry.name)) : [join(dir, entry.name)],
  );
}

describe("the check for remote addresses", () => {
  it("finds an address with a scheme and one without", () => {
    expect(remoteUrls('src="https://cdn.example.com/a.js"')).toEqual([
      "https://cdn.example.com/a.js",
    ]);
    expect(remoteUrls("url(//fonts.example.com/a.woff2)")).toEqual([
      "//fonts.example.com/a.woff2",
    ]);
    expect(remoteUrls("wss://live.example.org/socket")).toEqual(["wss://live.example.org/socket"]);
  });

  it("passes local paths and the names of XML namespaces", () => {
    expect(remoteUrls('href="/assets/index.css" src="./fonts/a.woff2"')).toEqual([]);
    expect(remoteUrls('xmlns="http://www.w3.org/2000/svg"')).toEqual([]);
  });

  it("passes an allowed address and nothing that only looks like it", () => {
    expect(remoteUrls(`${REACT_ERRORS}418`, [REACT_ERRORS])).toEqual([]);
    expect(remoteUrls("https://react.dev.example.com/errors/", [REACT_ERRORS])).toHaveLength(1);
  });
});

describe("the built front end", () => {
  const built = files(DIST);

  it("references no remote address", () => {
    const text = built.filter((file) => TEXT.test(file));

    expect(text.length).toBeGreaterThanOrEqual(3);
    for (const file of text) {
      expect({ file, remote: remoteUrls(readFileSync(file, "utf8"), [REACT_ERRORS]) }).toEqual({
        file,
        remote: [],
      });
    }
  });

  it("carries its four fonts and their licences", () => {
    const names = built.map((file) => file.slice(DIST.length + 1).replaceAll("\\", "/"));

    expect(names.filter((name) => name.endsWith(".woff2"))).toHaveLength(4);
    expect(names).toEqual(
      expect.arrayContaining([
        "licenses/Marcellus-OFL.txt",
        "licenses/IBM-Plex-Sans-OFL.txt",
        "licenses/IBM-Plex-Mono-OFL.txt",
      ]),
    );
  });
});
