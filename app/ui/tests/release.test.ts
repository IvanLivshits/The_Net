import { describe, expect, it } from "vitest";

// @ts-expect-error The release check is a plain script of Node.
import { BINARY_BANS, badNames, badText, foundInBinary } from "../scripts/release.mjs";

describe("the check of a release", () => {
  it("finds the test switch in a binary, as plain text and as wide text", () => {
    const plain = Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from("NET_TEST_SMALL_RECOVERY")]);
    const wide = Buffer.from("xNET_TEST_SMALL_RECOVERYx", "utf16le");

    expect(foundInBinary(plain)).toEqual(["NET_TEST_SMALL_RECOVERY"]);
    expect(foundInBinary(wide)).toEqual(["NET_TEST_SMALL_RECOVERY"]);
    expect(foundInBinary(Buffer.from("NET_KEY_FILE NET_TEST_SMALL"))).toEqual([]);
    expect(BINARY_BANS).toContain("localhost:1420");
  });

  it("refuses source maps, tests and sources among the files", () => {
    const names = [
      "index.html",
      "assets/index-abc.js",
      "assets/index-abc.js.map",
      "assets/flow.test.js",
      "src/App.tsx",
      "tests/dist.test.ts",
      "licenses/Marcellus-OFL.txt",
    ];

    expect(badNames(names)).toEqual([
      "assets/index-abc.js.map",
      "assets/flow.test.js",
      "src/App.tsx",
      "tests/dist.test.ts",
    ]);
  });

  it("refuses a script that points to a source map or to the development server", () => {
    expect(badText("a.js", "x();\n//# sourceMappingURL=a.js.map")).toEqual(["sourceMappingURL"]);
    expect(badText("index.html", '<script src="http://localhost:1420/a.js">')).toEqual([
      "localhost:1420",
    ]);
    expect(badText("a.js", "x();")).toEqual([]);
    expect(badText("font.woff2", "sourceMappingURL")).toEqual([]);
  });
});
